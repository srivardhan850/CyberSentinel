"""Incident case routes; lifecycle rules live in services.cases."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..database import get_db
from ..security.auth import require, audit
from ..models import Incident, Finding, IncidentResponse, IncidentFinding, IncidentAssignment, IncidentNote
from ..schemas.incidents import IncidentRequest, CorrelationRequest, TransitionRequest, NoteRequest, MetadataRequest, Stage
from ..services import cases
from ..services.serialization import serialize
from ..services.realtime import manager
from ..soar.playbook_engine import trigger_playbook
from ..detection.correlation import correlate
from ..forensics.timeline import timeline

router = APIRouter(prefix="/api/incidents", tags=["incident cases"])

@router.get("/workflow", dependencies=[Depends(require("read"))])
def workflow():
    return {"transitions":cases.TRANSITIONS,"containment":"Administrator-approved simulation required.",
            "closure":"Final disposition, report summary and lessons learned required; confirmed cases also require recovery documentation."}

@router.post("")
def create_incident(body: IncidentRequest, user=Depends(require("operate")), db: Session=Depends(get_db)):
    incident=Incident(title=body.title,severity=body.severity,description=body.description,status="new",
                      response_action="Review required; containment requires an administrator-approved simulation.")
    cases.initialize(db,incident,user,body.finding_ids,body.assigned_analyst_id)
    responses=trigger_playbook(incident,[],db,user)
    audit(db,user.id,"incident_created",str(incident.id))
    return {**cases.summary(db,incident),"playbook":[serialize(r) for r in responses]}

@router.get("", dependencies=[Depends(require("read"))])
def list_incidents(status: Stage | None=None, assigned_analyst_id: int | None=Query(None,gt=0),
                   limit: int=Query(100,ge=1,le=200),offset: int=Query(0,ge=0),db: Session=Depends(get_db)):
    query=select(Incident)
    if status:
        query=query.where(Incident.status.in_(["new","open"]) if status=="new" else Incident.status==status)
    if assigned_analyst_id:
        query=query.join(IncidentAssignment).where(IncidentAssignment.user_id==assigned_analyst_id)
    return [cases.summary(db,row) for row in db.scalars(query.order_by(Incident.created_at.desc(),Incident.id.desc()).offset(offset).limit(limit)).all()]

@router.post("/correlate")
async def correlate_findings(body: CorrelationRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    query=select(Finding).order_by(Finding.created_at.asc())
    if body.finding_ids:query=query.where(Finding.id.in_(body.finding_ids))
    findings=[serialize(row) for row in db.scalars(query.limit(100)).all()]
    if body.finding_ids and len(findings)!=len(set(body.finding_ids)):
        raise HTTPException(404,"One or more selected findings were not found.")
    if not findings:raise HTTPException(404,"No findings are available to correlate.")
    chain=correlate(findings)
    incident=None
    if body.create_incident and chain["correlation_status"]=="attack_chain_detected":
        incident=Incident(title="Correlated attack chain",severity=chain["severity"],description=chain["summary"],status="new",
                          response_action="Review required; containment requires an administrator-approved simulation.")
        cases.initialize(db,incident,user,[f["id"] for f in findings])
        responses=trigger_playbook(incident,findings,db,user)
        audit(db,user.id,"incident_created_from_alerts",str(incident.id))
        incident={**cases.summary(db,incident),"playbook":[serialize(r) for r in responses]}
    await manager.broadcast({"type":"correlation_complete","status":chain["correlation_status"]})
    return {"attack_chain":chain,"incident":incident}

@router.get("/{incident_id}", dependencies=[Depends(require("operate"))])
def get_case(incident_id: int,db: Session=Depends(get_db)):
    return cases.detail(db,cases.get_incident(db,incident_id))

@router.post("/{incident_id}/transition")
def transition_case(incident_id: int,body: TransitionRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    incident=cases.get_incident(db,incident_id)
    cases.transition(db,incident,user,body)
    return cases.detail(db,incident)

@router.post("/{incident_id}/notes",status_code=201)
def add_note(incident_id: int,body: NoteRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    incident=cases.get_incident(db,incident_id)
    cases.add_note(db,incident,user,body)
    return cases.detail(db,incident)

@router.get("/{incident_id}/notes", dependencies=[Depends(require("operate"))])
def list_notes(incident_id: int,offset: int=Query(0,ge=0),limit: int=Query(200,ge=1,le=500),db: Session=Depends(get_db)):
    cases.get_incident(db,incident_id)
    return [serialize(row) for row in db.scalars(select(IncidentNote).where(IncidentNote.incident_id==incident_id)
            .order_by(IncidentNote.id).offset(offset).limit(limit)).all()]

@router.get("/{incident_id}/timeline", dependencies=[Depends(require("operate"))])
def case_timeline(incident_id: int,offset: int=Query(0,ge=0),limit: int=Query(200,ge=1,le=500),db: Session=Depends(get_db)):
    return timeline(db,cases.get_incident(db,incident_id),offset,limit)

@router.post("/{incident_id}/metadata")
def update_metadata(incident_id: int,body: MetadataRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    incident=cases.get_incident(db,incident_id)
    cases.update_metadata(db,incident,user,body)
    return cases.detail(db,incident)

@router.get("/{incident_id}/responses", dependencies=[Depends(require("operate"))])
def incident_responses(incident_id: int,db: Session=Depends(get_db)):
    cases.get_incident(db,incident_id)
    return [serialize(r) for r in db.scalars(select(IncidentResponse).where(IncidentResponse.incident_id==incident_id)
            .order_by(IncidentResponse.created_at,IncidentResponse.id)).all()]

@router.get("/{incident_id}/analysis", dependencies=[Depends(require("operate"))])
def incident_analysis(incident_id: int,db: Session=Depends(get_db)):
    incident=cases.get_incident(db,incident_id)
    ids=db.scalars(select(IncidentFinding.finding_id).where(IncidentFinding.incident_id==incident_id)).all()
    findings=[serialize(r) for r in db.scalars(select(Finding).where(Finding.id.in_(ids)).order_by(Finding.created_at)).all()]
    return {"incident":cases.summary(db,incident),"attack_chain":correlate(findings)}
