"""Preserved originals, separately stored working copies and verifiable custody records."""
import hashlib
import json
import os
import re
import stat
import uuid
from datetime import datetime
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import select,update
from ..config import ROOT_DIR
from ..models import (EvidenceArtifact,EvidenceCustody,EvidenceVerification,EvidenceNote,EvidenceWorkingCopy,CaseEvidence)
from ..services import cases
from ..services.serialization import serialize
from ..security.auth import audit
from .timeline import record_event

MAX_BYTES=20_000_000


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,
                      default=lambda d:d.isoformat(timespec="microseconds"))


def digest(value):
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def storage_path(evidence_id,copy_id=None):
    if not re.fullmatch(r"[a-f0-9]{32}",evidence_id) or copy_id is not None and not re.fullmatch(r"[a-f0-9]{32}",copy_id):
        raise HTTPException(409,"Invalid evidence storage identifier.")
    root=Path(os.getenv("EVIDENCE_VAULT_DIR",str(ROOT_DIR/"data"/"evidence"))).resolve()
    path=root/evidence_id/("original.bin" if copy_id is None else f"working/{copy_id}.bin")
    resolved=path.resolve()
    if root not in resolved.parents or path.is_symlink() or any(p.is_symlink() for p in [path.parent,path.parent.parent]):
        raise HTTPException(409,"Evidence storage path validation failed.")
    return resolved


def get_artifact(db,evidence_id):
    row=db.get(EvidenceArtifact,evidence_id)
    if not row:raise HTTPException(404,"Evidence record not found.")
    return row


def metadata(row):
    return {**serialize(row),"storage_reference":f"evidence://{row.id}/original"}


def baseline(row):
    return {key:metadata(row)[key] for key in ("id","incident_id","original_filename","source","collected_at","collector_id","collector_name","sha256","file_size","storage_reference")}


def custody_rows(db,row):
    return db.scalars(select(EvidenceCustody).where(EvidenceCustody.evidence_id==row.id).order_by(EvidenceCustody.sequence)).all()


def entry_payload(entry):
    return {"evidence_id":entry.evidence_id,"sequence":entry.sequence,"actor_id":entry.actor_id,"action":entry.action,
            "detail":json.loads(entry.detail_json),"created_at":entry.created_at,"previous_hash":entry.previous_hash}


def chain_status(db,row):
    previous="0"*64
    entries=custody_rows(db,row)
    try:
        for sequence,entry in enumerate(entries,1):
            if entry.sequence!=sequence or entry.previous_hash!=previous or digest(entry_payload(entry))!=entry.entry_hash:
                return {"valid":False,"entries":len(entries),"detail":"Custody sequence/hash validation failed."}
            previous=entry.entry_hash
        if not entries or entries[0].action!="collected" or canonical(json.loads(entries[0].detail_json))!=canonical(baseline(row)):
            return {"valid":False,"entries":len(entries),"detail":"Collection metadata does not match its custody baseline."}
        if row.custody_sequence!=len(entries) or row.custody_head!=previous:
            return {"valid":False,"entries":len(entries),"detail":"Stored custody head/sequence does not match the recorded history."}
    except (ValueError,TypeError,KeyError):
        return {"valid":False,"entries":len(entries),"detail":"Custody record is malformed."}
    return {"valid":True,"entries":len(entries),"head_sha256":previous,
            "detail":"Internal hash chain validated; it is not externally anchored or proof of off-platform custody."}


def lock_artifact(db,row,expected_version=None):
    expected=row.version if expected_version is None else expected_version
    if not chain_status(db,row)["valid"]:raise HTTPException(409,"Custody history is inconsistent. Export the diagnostic manifest for review.")
    result=db.execute(update(EvidenceArtifact).where(EvidenceArtifact.id==row.id,EvidenceArtifact.version==expected)
                      .values(version=EvidenceArtifact.version+1))
    if result.rowcount!=1:
        db.rollback();raise HTTPException(409,"Evidence changed. Refresh and retry.")


def append_custody(db,row,user,action,detail):
    last=db.scalar(select(EvidenceCustody).where(EvidenceCustody.evidence_id==row.id).order_by(EvidenceCustody.sequence.desc()))
    event=EvidenceCustody(evidence_id=row.id,sequence=last.sequence+1 if last else 1,actor_id=user.id,action=action,
        detail_json=canonical(detail),created_at=datetime.utcnow(),previous_hash=last.entry_hash if last else "0"*64,entry_hash="")
    event.entry_hash=digest(entry_payload(event));row.custody_head=event.entry_hash;row.custody_sequence=event.sequence
    db.add(event);db.flush()
    return event


def read_bytes(row,copy_id=None):
    try:
        with storage_path(row.id,copy_id).open("rb") as handle:data=handle.read(MAX_BYTES+1)
        if len(data)>MAX_BYTES:return None,"oversized",None
        observed=hashlib.sha256(data).hexdigest()
        return data,"verified" if observed==row.sha256 else "mismatch",observed
    except FileNotFoundError:return None,"missing",None
    except OSError:return None,"unreadable",None


def verify(db,row,user):
    data,status,observed=read_bytes(row)
    check=EvidenceVerification(evidence_id=row.id,actor_id=user.id,status=status,observed_sha256=observed)
    db.add(check)
    append_custody(db,row,user,"integrity_verified",{"status":status,"expected_sha256":row.sha256,"observed_sha256":observed})
    return data,status


def exclusive_write(path,data,readonly=False):
    path.parent.mkdir(parents=True,exist_ok=True)
    flags=os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)
    descriptor=os.open(path,flags,0o600)
    with os.fdopen(descriptor,"wb") as handle:
        handle.write(data);handle.flush();os.fsync(handle.fileno())
    if readonly:path.chmod(stat.S_IRUSR|stat.S_IRGRP)


def collect(db,incident,user,filename,data,body):
    actual=hashlib.sha256(data).hexdigest()
    if body.expected_sha256 and actual!=body.expected_sha256.lower():raise HTTPException(422,"Submitted SHA-256 does not match the uploaded bytes.")
    cases.claim_version(db,incident,body.expected_case_version)
    row=EvidenceArtifact(id=uuid.uuid4().hex,incident_id=incident.id,original_filename=filename,source=body.source,
        collected_at=body.collected_at,collector_id=user.id,collector_name=user.username,custodian_id=user.id,sha256=actual,file_size=len(data))
    try:exclusive_write(storage_path(row.id),data,readonly=True)
    except OSError:
        db.rollback();raise HTTPException(507,"Evidence storage failed. Any incomplete storage object requires administrator review.")
    db.add(row);db.flush()
    append_custody(db,row,user,"collected",baseline(row))
    _,status=verify(db,row,user)
    if status!="verified":
        audit(db,user.id,"evidence_collection_integrity_failed",row.id)
        raise HTTPException(409,"Stored evidence failed initial integrity verification; record retained for investigation.")
    db.add(CaseEvidence(incident_id=incident.id,kind="vault",reference=row.id,label=row.original_filename,sha256=row.sha256,
        snapshot_json=canonical(baseline(row)),added_by=user.id))
    record_event(db,incident.id,user.id,"evidence_collected",filename,{"evidence_id":row.id,"sha256":actual})
    audit(db,user.id,"evidence_collected",row.id)
    return row


def detail(db,row):
    checks=db.scalars(select(EvidenceVerification).where(EvidenceVerification.evidence_id==row.id).order_by(EvidenceVerification.id.desc()).limit(100)).all()
    notes=db.scalars(select(EvidenceNote).where(EvidenceNote.evidence_id==row.id).order_by(EvidenceNote.id.desc()).limit(200)).all()
    copies=db.scalars(select(EvidenceWorkingCopy).where(EvidenceWorkingCopy.evidence_id==row.id).order_by(EvidenceWorkingCopy.created_at)).all()
    custody=[]
    for entry in custody_rows(db,row):
        try:custody.append({**entry_payload(entry),"entry_hash":entry.entry_hash})
        except (ValueError,TypeError):
            custody.append({"sequence":entry.sequence,"actor_id":entry.actor_id,"action":entry.action,
                "created_at":entry.created_at,"raw_detail_json":entry.detail_json,"entry_hash":entry.entry_hash,"error":"Malformed custody detail; chain is inconsistent."})
    return {**metadata(row),"chain_validation":chain_status(db,row),"custody":custody,
        "integrity_verifications":[serialize(c) for c in checks],"notes":[serialize(n) for n in reversed(notes)],
        "working_copies":[{**serialize(c),"analysis":json.loads(c.analysis_json) if c.analysis_json else None,
                           "storage_reference":f"evidence://{row.id}/working/{c.id}"} for c in copies]}


def analyze_copy(db,row,user,expected_version):
    incident=cases.get_incident(db,row.incident_id);cases.claim_version(db,incident)
    lock_artifact(db,row,expected_version)
    data,status=verify(db,row,user)
    if status!="verified":
        audit(db,user.id,"evidence_analysis_refused",row.id)
        raise HTTPException(409,"Original evidence did not verify. Analysis was refused.")
    copy=EvidenceWorkingCopy(id=uuid.uuid4().hex,evidence_id=row.id,sha256=row.sha256,created_by=user.id)
    try:exclusive_write(storage_path(row.id,copy.id),data)
    except OSError:
        audit(db,user.id,"evidence_copy_failed",row.id);raise HTTPException(507,"Could not create an analysis working copy.")
    db.add(copy)
    append_custody(db,row,user,"working_copy_created",{"copy_id":copy.id,"sha256":copy.sha256})
    copied,copy_status,_=read_bytes(row,copy.id)
    if copy_status!="verified":
        audit(db,user.id,"evidence_copy_integrity_failed",row.id);raise HTTPException(409,"Working copy failed verification; original was preserved.")
    from ..malware.static_analyzer import inspect_file
    try:result=inspect_file(row.original_filename,copied)
    except Exception:
        copy.analysis_json=canonical({"status":"error","detail":"Static parser failed; original evidence was preserved."})
        append_custody(db,row,user,"static_analysis_failed",{"copy_id":copy.id,"detail":"Static parser failed."})
        audit(db,user.id,"evidence_analysis_failed",row.id)
        raise HTTPException(409,"Static analysis failed; the original and working-copy record were preserved.")
    copy.analysis_json=canonical(result)
    append_custody(db,row,user,"static_analysis_completed",{"copy_id":copy.id,"tools":result["inspection"]["tools"],"score":result["threat_score"]})
    record_event(db,incident.id,user.id,"evidence_analyzed","Static analysis performed on a verified working copy.",{"evidence_id":row.id,"copy_id":copy.id})
    audit(db,user.id,"evidence_working_copy_analyzed",row.id)
    return copy


def manifest(db,row,user):
    valid=chain_status(db,row)["valid"]
    if valid:
        lock_artifact(db,row);verify(db,row,user)
        append_custody(db,row,user,"manifest_exported",{"format":"CyberSentinel evidence manifest v1"})
    audit(db,user.id,"evidence_manifest_exported",row.id)
    payload=json.loads(canonical({"schema_version":1,"exported_at":datetime.utcnow(),"evidence":detail(db,row),
        "export_recorded_in_custody":valid,"limitations":"Application hash chain and read-only originals are not externally anchored/WORM storage. Source authenticity and off-platform custody require independent validation."}))
    return {"manifest":payload,"manifest_sha256":digest(payload),"digest_method":"SHA-256 of manifest JSON with sorted keys, ASCII escaping and separators comma/colon; excludes this envelope."}


def case_summaries(db,incident_id):
    rows=db.scalars(select(EvidenceArtifact).where(EvidenceArtifact.incident_id==incident_id).order_by(EvidenceArtifact.received_at)).all()
    result=[]
    for row in rows:
        check=db.scalar(select(EvidenceVerification).where(EvidenceVerification.evidence_id==row.id).order_by(EvidenceVerification.id.desc()))
        result.append({**metadata(row),"latest_verification":serialize(check) if check else None,"chain_validation":chain_status(db,row)})
    return result
