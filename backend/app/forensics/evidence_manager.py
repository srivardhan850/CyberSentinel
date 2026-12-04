"""Case evidence references and snapshots; this is not an original-file evidence vault."""
import hashlib
import json
from fastapi import HTTPException
from sqlalchemy import select
from ..models import Finding,FileAnalysis,CollectedEvent,CaseEvidence,IncidentFinding
from ..services.serialization import serialize
from .timeline import record_event


def resolve_reference(db,kind,reference_id=None,reference=None,sha256=None):
    if kind=="external":
        return reference,sha256.lower() if sha256 else None,{"reference":reference,"integrity":"analyst_supplied_unverified"}
    model={"finding":Finding,"file":FileAnalysis,"event":CollectedEvent}[kind]
    record=db.get(model,reference_id)
    if not record:
        raise HTTPException(404,"Referenced evidence record not found.")
    snapshot=serialize(record)
    raw=json.dumps(snapshot,sort_keys=True,default=str)
    checksum=record.sha256 if kind=="file" else hashlib.sha256(record.raw_json.encode() if kind=="event" else raw.encode()).hexdigest()
    return str(reference_id),checksum,snapshot


def link_reference(db,incident,user,kind,label,reference_id=None,reference=None,sha256=None):
    reference,checksum,snapshot=resolve_reference(db,kind,reference_id,reference,sha256)
    existing=db.scalar(select(CaseEvidence).where(CaseEvidence.incident_id==incident.id,CaseEvidence.kind==kind,CaseEvidence.reference==reference))
    if existing:
        raise HTTPException(409,"This evidence reference is already linked.")
    row=CaseEvidence(incident_id=incident.id,kind=kind,reference=reference,label=label,sha256=checksum,
                     snapshot_json=json.dumps(snapshot,default=str),added_by=user.id)
    db.add(row)
    if kind=="finding" and not db.scalar(select(IncidentFinding.id).where(IncidentFinding.incident_id==incident.id,IncidentFinding.finding_id==int(reference))):
        db.add(IncidentFinding(incident_id=incident.id,finding_id=int(reference)))
    record_event(db,incident.id,user.id,"evidence_linked",label,{"kind":kind,"reference":reference,"sha256":checksum})
    return row


def evidence(db,incident_id):
    rows=db.scalars(select(CaseEvidence).where(CaseEvidence.incident_id==incident_id).order_by(CaseEvidence.id)).all()
    return [{"id":row.id,"kind":row.kind,"reference":row.reference,"label":row.label,"sha256":row.sha256,
             "snapshot":json.loads(row.snapshot_json),"added_by":row.added_by,"added_at":row.added_at} for row in rows]
