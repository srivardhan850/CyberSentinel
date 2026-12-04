"""Administrator approvals remain simulations and are recorded on the case timeline."""
from fastapi import HTTPException
from sqlalchemy import update
from ..models import ResponseApproval,IncidentResponse
from ..security.auth import audit
from ..services import cases
from ..forensics.timeline import record_event


def response_allowed(incident):
    cases.writable(incident)
    if cases.stage(incident)=="false_positive":
        raise HTTPException(409,"A false-positive case cannot request or approve containment.")


def request_response(db,incident,user,reason):
    response_allowed(incident)
    cases.claim_version(db,incident)
    record=ResponseApproval(incident_id=incident.id,requested_by=user.id,reason=reason)
    db.add(record);db.flush()
    record_event(db,incident.id,user.id,"response_requested",reason,{"request_id":record.id})
    audit(db,user.id,"response_requested",f"incident={incident.id}; request={record.id}")
    return record


def approve(db,request_id,user):
    record=db.get(ResponseApproval,request_id)
    if not record or record.status!="pending":
        raise HTTPException(409,"Request is missing or has already been processed.")
    incident=cases.get_incident(db,record.incident_id)
    response_allowed(incident)
    cases.claim_version(db,incident)
    result=db.execute(update(ResponseApproval).where(ResponseApproval.id==request_id,ResponseApproval.status=="pending")
                      .values(status="approved_simulated",approved_by=user.id))
    if result.rowcount!=1:
        db.rollback()
        raise HTTPException(409,"Request has already been processed.")
    db.execute(update(IncidentResponse).where(IncidentResponse.incident_id==record.incident_id,IncidentResponse.status=="pending_approval")
        .values(status="simulated",detail=f"Simulation approved by administrator {user.id}; request {request_id}. No host action executed."))
    db.add(IncidentResponse(incident_id=record.incident_id,action_type="approved_simulation",target="incident assets",status="simulated",
                           detail=f"Request {request_id} approved by user {user.id}. No host action executed."))
    record_event(db,incident.id,user.id,"response_approved","Administrator approved a simulation; no host action executed.",{"request_id":request_id})
    audit(db,user.id,"response_approved",str(request_id))
