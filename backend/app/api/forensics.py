import json
from pathlib import Path
from urllib.parse import quote
from fastapi import APIRouter,Depends,File,Form,HTTPException,Query,Response,UploadFile
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..database import get_db
from ..security.auth import require,audit
from ..models import EvidenceArtifact,EvidenceNote
from ..schemas.forensics import EvidenceCollection,EvidenceMutation,EvidenceNoteRequest,CustodyTransfer
from ..services import cases
from ..services.uploads import read_limited
from ..forensics import vault

router=APIRouter(prefix="/api",tags=["evidence vault"])


@router.post("/incidents/{incident_id}/evidence/upload",status_code=201)
async def upload(incident_id: int,source: str=Form(...),collected_at: str=Form(...),expected_case_version: int=Form(...),
    expected_sha256: str | None=Form(None),file: UploadFile=File(...),user=Depends(require("operate")),db: Session=Depends(get_db)):
    try:body=EvidenceCollection(source=source,collected_at=collected_at,expected_case_version=expected_case_version,expected_sha256=expected_sha256)
    except ValidationError:raise HTTPException(422,"Provide a source, valid collection time with UTC offset, case version and optional SHA-256.")
    filename=Path((file.filename or "").replace("\\","/")).name
    if not filename or len(filename)>255 or any(ord(c)<32 or ord(c)==127 for c in filename):raise HTTPException(422,"Provide an original filename of at most 255 characters without control characters.")
    data=await read_limited(file,vault.MAX_BYTES,"Evidence exceeds the 20 MB lab limit.")
    row=vault.collect(db,cases.get_incident(db,incident_id),user,filename,data,body)
    return vault.detail(db,row)


@router.get("/evidence-vault",dependencies=[Depends(require("operate"))])
def list_artifacts(incident_id: int | None=None,limit: int=Query(100,ge=1,le=200),db: Session=Depends(get_db)):
    query=select(EvidenceArtifact)
    if incident_id is not None:query=query.where(EvidenceArtifact.incident_id==incident_id)
    return [vault.metadata(r) for r in db.scalars(query.order_by(EvidenceArtifact.received_at.desc()).limit(limit)).all()]


@router.get("/evidence-vault/{evidence_id}",dependencies=[Depends(require("operate"))])
def artifact(evidence_id: str,db: Session=Depends(get_db)):
    return vault.detail(db,vault.get_artifact(db,evidence_id))


@router.post("/evidence-vault/{evidence_id}/verify")
def verify(evidence_id: str,body: EvidenceMutation,user=Depends(require("operate")),db: Session=Depends(get_db)):
    row=vault.get_artifact(db,evidence_id);vault.lock_artifact(db,row,body.expected_version)
    vault.verify(db,row,user);audit(db,user.id,"evidence_integrity_checked",row.id)
    return vault.detail(db,row)


@router.get("/evidence-vault/{evidence_id}/original")
def download(evidence_id: str,user=Depends(require("operate")),db: Session=Depends(get_db)):
    row=vault.get_artifact(db,evidence_id);vault.lock_artifact(db,row)
    data,status=vault.verify(db,row,user)
    if status!="verified":
        audit(db,user.id,"evidence_download_refused",row.id);raise HTTPException(409,"Original did not verify; download refused. Review verification history.")
    vault.append_custody(db,row,user,"original_downloaded",{"sha256":row.sha256})
    audit(db,user.id,"evidence_original_downloaded",row.id)
    return Response(data,media_type="application/octet-stream",headers={"Content-Disposition":"attachment; filename*=UTF-8''"+quote(row.original_filename,safe=""),
        "X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'","Cache-Control":"no-store"})


@router.post("/evidence-vault/{evidence_id}/analyze")
def analyze(evidence_id: str,body: EvidenceMutation,user=Depends(require("operate")),db: Session=Depends(get_db)):
    row=vault.get_artifact(db,evidence_id);vault.analyze_copy(db,row,user,body.expected_version)
    return vault.detail(db,row)


@router.post("/evidence-vault/{evidence_id}/notes",status_code=201)
def note(evidence_id: str,body: EvidenceNoteRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    row=vault.get_artifact(db,evidence_id);cases.claim_version(db,cases.get_incident(db,row.incident_id))
    vault.lock_artifact(db,row,body.expected_version)
    record=EvidenceNote(evidence_id=row.id,actor_id=user.id,content=body.content);db.add(record);db.flush()
    vault.append_custody(db,row,user,"note_added",{"note_id":record.id,"content":body.content})
    audit(db,user.id,"evidence_note_added",row.id)
    return vault.detail(db,row)


@router.post("/evidence-vault/{evidence_id}/transfer")
def transfer(evidence_id: str,body: CustodyTransfer,user=Depends(require("operate")),db: Session=Depends(get_db)):
    row=vault.get_artifact(db,evidence_id)
    if user.id!=row.custodian_id and user.role!="administrator":raise HTTPException(403,"Only the recorded custodian or an administrator can transfer custody.")
    cases.validate_analyst(db,body.recipient_id);cases.claim_version(db,cases.get_incident(db,row.incident_id))
    vault.lock_artifact(db,row,body.expected_version)
    previous=row.custodian_id;row.custodian_id=body.recipient_id
    vault.append_custody(db,row,user,"custody_transfer",{"from_user":previous,"to_user":body.recipient_id,"reason":body.reason,"recipient_acknowledgement":"not_recorded"})
    audit(db,user.id,"evidence_custody_transferred",row.id)
    return vault.detail(db,row)


@router.get("/evidence-vault/{evidence_id}/manifest")
def manifest(evidence_id: str,user=Depends(require("operate")),db: Session=Depends(get_db)):
    row=vault.get_artifact(db,evidence_id)
    result=vault.manifest(db,row,user)
    return Response(json.dumps(result,indent=2),media_type="application/json",headers={"Content-Disposition":f'attachment; filename="evidence-{row.id}-manifest.json"',"Cache-Control":"no-store"})
