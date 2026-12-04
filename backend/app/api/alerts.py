from fastapi import APIRouter,Depends,Query,HTTPException
from sqlalchemy import select,func
from sqlalchemy.orm import Session
from ..security.auth import require
from ..database import get_db
from ..models import Finding,FindingOrigin,AlertReview,AlertReviewEvent,AdditionalTechnique
from ..services.alerts import result,review_alert
from ..services.serialization import serialize
from ..services.realtime import manager
from ..schemas.soc import AlertState,AlertReviewRequest
from typing import Literal
router=APIRouter()

def filtered(q=None,severity=None,status=None,source=None,technique=None):
    query=select(Finding).outerjoin(AlertReview).outerjoin(FindingOrigin)
    if q:
        escaped=q.replace("\\","\\\\").replace("%","\\%").replace("_","\\_")
        query=query.where((Finding.title.ilike("%"+escaped+"%",escape="\\")) | (Finding.evidence.ilike("%"+escaped+"%",escape="\\")))
    if severity:query=query.where(Finding.severity==severity)
    if status:query=query.where(func.coalesce(AlertReview.status,"new")==status)
    if source:query=query.where(func.coalesce(FindingOrigin.source,"local_rules")==source)
    if technique:query=query.where((Finding.mitre_id==technique.upper()) | Finding.id.in_(select(AdditionalTechnique.finding_id).where(AdditionalTechnique.technique_id==technique.upper())))
    return query

@router.get("/api/findings",dependencies=[Depends(require("read"))])
def list_findings(limit: int=Query(50,ge=1,le=200),db: Session=Depends(get_db)):
    return [result(db,row) for row in db.scalars(select(Finding).order_by(Finding.created_at.desc(),Finding.id.desc()).limit(limit)).all()]

@router.get("/api/alerts/search",dependencies=[Depends(require("read"))])
def search_alerts(limit: int=Query(50,ge=1,le=200),offset: int=Query(0,ge=0),q: str | None=Query(None,max_length=200),
    severity: Literal["low","medium","high","critical"] | None=None,status: AlertState | None=None,source: Literal["local_rules","wazuh"] | None=None,
    technique: str | None=Query(None,max_length=32),db: Session=Depends(get_db)):
    query=filtered(q,severity,status,source,technique)
    total=db.scalar(select(func.count()).select_from(query.subquery()))
    rows=db.scalars(query.order_by(Finding.created_at.desc(),Finding.id.desc()).offset(offset).limit(limit)).all()
    return {"items":[result(db,row) for row in rows],"total":total,"limit":limit,"offset":offset}

@router.get("/api/alerts/{finding_id}",dependencies=[Depends(require("read"))])
def alert_detail(finding_id: int,db: Session=Depends(get_db)):
    finding=db.get(Finding,finding_id)
    if not finding:raise HTTPException(404,"Alert not found.")
    return {**result(db,finding,include_raw=True),"triage_history":[serialize(r) for r in db.scalars(select(AlertReviewEvent).where(AlertReviewEvent.finding_id==finding_id).order_by(AlertReviewEvent.id)).all()]}

@router.post("/api/alerts/{finding_id}/triage")
async def triage(finding_id: int,body: AlertReviewRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    response=review_alert(db,finding_id,user,body)
    await manager.broadcast({"type":"alert_triaged","id":finding_id})
    return response
