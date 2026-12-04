"""Role-controlled case evidence associations, not file custody or acquisition."""
from fastapi import APIRouter,Depends
from sqlalchemy.orm import Session
from ..database import get_db
from ..security.auth import require
from ..schemas.incidents import EvidenceRequest
from ..services import cases
from ..forensics.evidence_manager import evidence
from ..forensics.chain_of_custody import reference_history
import json

router=APIRouter(prefix="/api/incidents",tags=["case evidence"])


@router.get("/{incident_id}/evidence/history",dependencies=[Depends(require("operate"))])
def association_history(incident_id: int,db: Session=Depends(get_db)):
    cases.get_incident(db,incident_id)
    return [{"actor_id":row.actor_id,"created_at":row.created_at,"detail":row.detail,"data":json.loads(row.data_json)}
            for row in reference_history(db,incident_id)]


@router.get("/{incident_id}/evidence",dependencies=[Depends(require("operate"))])
def list_evidence(incident_id: int,db: Session=Depends(get_db)):
    cases.get_incident(db,incident_id)
    return evidence(db,incident_id)


@router.post("/{incident_id}/evidence",status_code=201)
def add_evidence(incident_id: int,body: EvidenceRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    incident=cases.get_incident(db,incident_id)
    cases.add_evidence(db,incident,user,body)
    return cases.detail(db,incident)
