"""Source-attributed IOC context, local curation and explicit external enrichment."""
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..security.auth import audit, require
from ..database import get_db
from ..models import FileAnalysis, LocalIOC, IntelligenceRecord
from ..threat_intelligence import provider_configuration

from ..intelligence.ioc_manager import normalize, serialize_record, serialize_ioc, local_context, enrich, CONTEXT_NOTE
from ..schemas.intelligence import Kind, Enrichment, FileReputation, IOCCreate
router = APIRouter(prefix="/api",tags=["threat intelligence"])

@router.get("/threat-intelligence/providers",dependencies=[Depends(require("read"))])
def providers():
    return provider_configuration()



@router.get("/threat-intelligence/lookup",dependencies=[Depends(require("read"))])
def lookup(value: str = Query(max_length=2048),kind: Kind="auto",db: Session=Depends(get_db)):
    value,kind = normalize(value,kind)
    cached = db.scalars(select(IntelligenceRecord).where(IntelligenceRecord.indicator==value,IntelligenceRecord.kind==kind,
        IntelligenceRecord.source!="local",IntelligenceRecord.expires_at>datetime.utcnow()).order_by(IntelligenceRecord.id.desc()).limit(50)).all()
    latest = {}
    for row in cached:
        latest.setdefault(row.source,serialize_record(row,True))
    return {"indicator":value,"type":kind,"reputation":"unknown","risk_score":None,"source":"offline local and cached context",
            "results":[local_context(db,value,kind),*latest.values()],"note":CONTEXT_NOTE+" This read-only lookup performs no network requests."}



@router.post("/threat-intelligence/enrich")
def request_enrichment(body: Enrichment,user=Depends(require("operate")),db: Session=Depends(get_db)):
    return enrich(body,user,db)



@router.post("/files/{file_id}/reputation")
def file_reputation(file_id: int,body: FileReputation,user=Depends(require("operate")),db: Session=Depends(get_db)):
    record = db.get(FileAnalysis,file_id)
    if not record:
        raise HTTPException(404,"File analysis not found.")
    return enrich(Enrichment(value=record.sha256,kind="hash",providers=body.providers,incident_id=body.incident_id),user,db)



@router.get("/threat-intelligence/history",dependencies=[Depends(require("read"))])
def history(incident_id: int | None=None,limit: int=Query(100,ge=1,le=200),db: Session=Depends(get_db)):
    query = select(IntelligenceRecord)
    if incident_id is not None:
        query = query.where(IntelligenceRecord.incident_id==incident_id)
    return [serialize_record(r) for r in db.scalars(query.order_by(IntelligenceRecord.id.desc()).limit(limit)).all()]



@router.get("/threat-intelligence/iocs",dependencies=[Depends(require("read"))])
def list_iocs(db: Session=Depends(get_db)):
    return [serialize_ioc(r) for r in db.scalars(select(LocalIOC).order_by(LocalIOC.id.desc()).limit(200)).all()]



@router.post("/threat-intelligence/iocs",status_code=201)
def create_ioc(body: IOCCreate,user=Depends(require("admin")),db: Session=Depends(get_db)):
    value,kind = normalize(body.value,body.kind)
    record = LocalIOC(indicator=value,kind=kind,source=body.source,description=body.description,confidence=body.confidence,
                      expires_at=body.expires_at,created_by=user.id)
    db.add(record)
    db.flush()
    audit(db,user.id,"local_ioc_created",str(record.id))
    return serialize_ioc(record)



@router.post("/threat-intelligence/iocs/{ioc_id}/disable")
def disable_ioc(ioc_id: int,user=Depends(require("admin")),db: Session=Depends(get_db)):
    record = db.get(LocalIOC,ioc_id)
    if not record:
        raise HTTPException(404,"IOC not found.")
    record.active = False
    audit(db,user.id,"local_ioc_disabled",str(ioc_id))
    return serialize_ioc(record)
