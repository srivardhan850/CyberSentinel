from fastapi import APIRouter,Depends,Response
from sqlalchemy.orm import Session
from ..database import get_db
from ..security.auth import require
from ..services import cases
from ..services.reporting import render_case_report
from ..services.reporting import report_snapshot
from ..models import ReportNarrative
from ..services.serialization import serialize
from ..security.auth import audit
from ..forensics.timeline import record_event
from pydantic import BaseModel,Field,model_validator
from typing import Literal
from datetime import datetime


class NarrativeRequest(BaseModel):
    expected_version: int=Field(ge=1)
    executive_summary: str=Field(default="",max_length=10000)
    business_impact: str=Field(default="",max_length=10000)
    root_cause: str=Field(default="",max_length=10000)
    root_cause_status: Literal["unknown","hypothesis","confirmed"]="unknown"
    recommendations: str=Field(default="",max_length=10000)
    limitations: str=Field(default="",max_length=10000)

    @model_validator(mode="after")
    def require_basis(self):
        if self.root_cause_status!="unknown" and not self.root_cause.strip():
            raise ValueError("Record supporting findings or a hypothesis before setting root-cause status.")
        return self

router=APIRouter(prefix="/api/incidents",tags=["reports"])

@router.post("/{incident_id}/report-narrative")
def save_narrative(incident_id: int,body: NarrativeRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    incident=cases.get_incident(db,incident_id)
    cases.claim_version(db,incident,body.expected_version)
    row=db.get(ReportNarrative,incident_id)
    if not row:
        row=ReportNarrative(incident_id=incident_id,updated_by=user.id)
        db.add(row)
    for key,value in body.model_dump(exclude={"expected_version"}).items():setattr(row,key,value.strip())
    row.updated_by,row.updated_at=user.id,datetime.utcnow()
    db.flush()
    record_event(db,incident_id,user.id,"report_narrative_updated","Analyst report narrative recorded.",{"narrative":serialize(row)})
    audit(db,user.id,"report_narrative_updated",str(incident_id))
    return cases.detail(db,incident)

@router.get("/{incident_id}/report.json")
def structured_report(incident_id: int,user=Depends(require("read")),db: Session=Depends(get_db)):
    return report_snapshot(db,cases.get_incident(db,incident_id),user.role!="viewer")

@router.get("/{incident_id}/report.pdf")
def incident_report(incident_id: int,user=Depends(require("read")),db: Session=Depends(get_db)):
    incident=cases.get_incident(db,incident_id)
    include_details=user.role in {"administrator","soc_analyst"}
    case=report_snapshot(db,incident,include_details)
    return Response(render_case_report(case,include_details),media_type="application/pdf",
                    headers={"Content-Disposition":f'attachment; filename="cybersentinel-{case["case_id"]}.pdf"'})
