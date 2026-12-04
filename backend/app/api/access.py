"""Role-controlled incident operations and detection rule configuration."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..security.auth import require, audit
from ..database import get_db
from ..models import User, Incident, ResponseApproval, DetectionRule
from ..services import cases
from ..soar import approvals
from ..schemas.incidents import CaseInput

router = APIRouter(prefix="/api")


class Assignment(CaseInput):
    user_id: int = Field(gt=0)
    expected_version: int | None = Field(None,ge=1)


class ResponseRequest(CaseInput):
    reason: str = Field(min_length=3, max_length=2000)


class RuleRequest(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    enabled: bool


def incident_or_404(db, incident_id):
    if not db.get(Incident, incident_id):
        raise HTTPException(404, "Incident not found.")


@router.post("/incidents/{incident_id}/assign")
def assign(incident_id: int, body: Assignment, user=Depends(require("operate")), db: Session = Depends(get_db)):
    incident=cases.get_incident(db,incident_id)
    cases.assign(db,incident,user,body.user_id,body.expected_version)
    return {"incident_id":incident_id,"user_id":body.user_id,"version":cases.summary(db,incident)["version"]}


@router.get("/analysts")
def analysts(user=Depends(require("operate")), db: Session = Depends(get_db)):
    return [{"id": u.id, "username": u.username} for u in db.scalars(select(User).where(User.active == True, User.role.in_(["administrator", "soc_analyst"]))).all()]


@router.post("/incidents/{incident_id}/response-requests", status_code=201)
def request_response(incident_id: int, body: ResponseRequest, user=Depends(require("operate")), db: Session = Depends(get_db)):
    incident=cases.get_incident(db,incident_id)
    record=approvals.request_response(db,incident,user,body.reason)
    return {"id":record.id,"status":record.status}


@router.get("/response-requests")
def response_requests(incident_id: int | None = None, user=Depends(require("operate")), db: Session = Depends(get_db)):
    query = select(ResponseApproval)
    if incident_id is not None:
        query = query.where(ResponseApproval.incident_id == incident_id)
    return [{c.name: getattr(r, c.name) for c in r.__table__.columns} for r in db.scalars(query.order_by(ResponseApproval.id.desc()).limit(200)).all()]


@router.post("/response-requests/{request_id}/approve")
def approve(request_id: int, user=Depends(require("admin")), db: Session = Depends(get_db)):
    approvals.approve(db,request_id,user)
    return {"status":"approved_simulated","detail":"Simulation recorded. No host action executed."}


@router.get("/rules")
def rules(user=Depends(require("admin")), db: Session = Depends(get_db)):
    return [{"id": r.id, "title": r.title, "enabled": r.enabled} for r in db.scalars(select(DetectionRule)).all()]


@router.post("/rules")
def configure_rule(body: RuleRequest, user=Depends(require("admin")), db: Session = Depends(get_db)):
    record = db.scalar(select(DetectionRule).where(DetectionRule.title == body.title))
    if record:
        record.enabled = body.enabled
    else:
        record = DetectionRule(**body.model_dump())
        db.add(record)
    audit(db, user.id, "rule_configured", f"{body.title}; enabled={body.enabled}")
    return {"title": record.title, "enabled": record.enabled}
