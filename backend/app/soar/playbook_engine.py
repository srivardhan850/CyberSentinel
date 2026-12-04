import os
from sqlalchemy.orm import Session
from ..models import Incident, IncidentResponse
from ..services.serialization import serialize
from .simulator import response_steps, email_notification

def trigger_playbook(incident: Incident, findings: list[dict], db: Session, user=None, commit=True, notify=True) -> list[IncidentResponse]:
    """Record safe response steps and optionally send a configured email alert."""
    sources = list(dict.fromkeys(item["source_ip"] for item in findings if item.get("source_ip")))
    steps = response_steps(incident.severity, sources)
    for step in steps:
        if step["status"]=="simulated":step["status"]="queued"
        if step["action_type"] in {"contain_indicator", "isolate_host"}:
            step["status"] = "pending_approval"
            step["detail"] = "Awaiting administrator approval for simulation. No host action executed."
    responses = [IncidentResponse(incident_id=incident.id, **step) for step in steps]
    email_status, email_detail = email_notification(serialize(incident)) if notify else ("disabled","Notifications suppressed for offline export processing.")
    responses.append(IncidentResponse(incident_id=incident.id, action_type="email_notification", target=os.getenv("ALERT_EMAIL_TO", "security mailbox"), status=email_status, detail=email_detail))
    db.add_all(responses)
    if user is not None:
        from .engine import queue_default
        queue_default(db,incident,user,findings)
    from ..forensics.timeline import record_event
    record_event(db,incident.id,None,"playbook_queued","Initial response review steps recorded; containment/isolation await administrator approval.")
    if commit:db.commit()
    return responses
