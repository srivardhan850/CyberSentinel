"""Transactional incident lifecycle and optimistic concurrency."""
from datetime import datetime

from fastapi import HTTPException
from sqlalchemy import select,update,func
from sqlalchemy.exc import IntegrityError

from ..models import (Incident,IncidentCase,IncidentAssignment,IncidentNote,IncidentFinding,Finding,User,
                      ResponseApproval,IncidentResponse,CaseEvidence,CaseEvent,IntelligenceRecord,PlaybookRun,RunEvent)
from ..security.auth import audit
from ..forensics.timeline import record_event,timeline
from ..forensics.evidence_manager import evidence,link_reference
from ..services.serialization import serialize

TRANSITIONS={
    "new":["triage"],"triage":["investigating","false_positive"],
    "investigating":["confirmed","false_positive"],"confirmed":["containment"],
    "false_positive":["closed"],"containment":["recovery"],"recovery":["closed"],"closed":[],
}


def stage(incident):
    return "new" if incident.status=="open" else incident.status


def get_incident(db,incident_id):
    incident=db.get(Incident,incident_id)
    if not incident:
        raise HTTPException(404,"Incident not found.")
    return incident


def writable(incident):
    if stage(incident)=="closed":
        raise HTTPException(409,"Closed cases are read-only.")


def ensure_case(db,incident):
    case=db.get(IncidentCase,incident.id)
    if not case:
        case=IncidentCase(incident_id=incident.id)
        db.add(case)
        try:
            db.flush()
        except IntegrityError:
            db.rollback()
            raise HTTPException(409,"Case was initialized concurrently. Refresh and retry.")
    return case


def claim_version(db,incident,expected_version=None):
    writable(incident)
    case=ensure_case(db,incident)
    expected=case.version if expected_version is None else expected_version
    unchanged_status=select(Incident.id).where(Incident.id==incident.id,Incident.status==incident.status)
    result=db.execute(update(IncidentCase).where(IncidentCase.incident_id==incident.id,IncidentCase.version==expected,
        IncidentCase.incident_id.in_(unchanged_status))
        .values(version=IncidentCase.version+1,updated_at=datetime.utcnow()))
    if result.rowcount!=1:
        db.rollback()
        raise HTTPException(409,"Case changed since it was loaded. Refresh before retrying.")
    return case


def validate_analyst(db,user_id):
    analyst=db.get(User,user_id)
    if not analyst or not analyst.active or analyst.role not in {"administrator","soc_analyst"}:
        raise HTTPException(400,"Assign an active administrator or SOC analyst.")
    return analyst


def summary(db,incident):
    case=db.get(IncidentCase,incident.id)
    assignment=db.get(IncidentAssignment,incident.id)
    analyst=db.get(User,assignment.user_id) if assignment else None
    return {**serialize(incident),"case_id":f"INC-{incident.id:06d}","status":stage(incident),
            "assigned_analyst":{"id":analyst.id,"username":analyst.username,"active":analyst.active} if analyst else None,
            "final_disposition":case.disposition if case else None,"version":case.version if case else 1,
            "updated_at":case.updated_at if case else incident.created_at}


def detail(db,incident):
    case=db.get(IncidentCase,incident.id)
    note_rows=db.scalars(select(IncidentNote).where(IncidentNote.incident_id==incident.id).order_by(IncidentNote.id.desc()).limit(200)).all()
    ids=db.scalars(select(IncidentFinding.finding_id).where(IncidentFinding.incident_id==incident.id)).all()
    findings=db.scalars(select(Finding).where(Finding.id.in_(ids)).order_by(Finding.created_at,Finding.id)).all()
    intelligence=db.scalars(select(IntelligenceRecord).where(IntelligenceRecord.incident_id==incident.id).order_by(IntelligenceRecord.id)).all()
    from ..intelligence.ioc_manager import serialize_record
    from ..forensics.vault import case_summaries
    events=timeline(db,incident,limit=500)
    if not any(e["type"]=="case_created" for e in events):
        events.insert(0,{"id":None,"actor_id":None,"type":"legacy_case_created","detail":"Existing incident record; original creator was not recorded.","data":{},"created_at":incident.created_at})
    from ..models import ReportNarrative
    narrative=db.get(ReportNarrative,incident.id)
    return {**summary(db,incident),"report_narrative":serialize(narrative) if narrative else None,"allowed_transitions":TRANSITIONS.get(stage(incident),[]),
            "notes":[serialize(row) for row in reversed(note_rows)],"evidence_references":evidence(db,incident.id),
            "related_alerts":[serialize(row) for row in findings],"timeline":events,
            "intelligence":[serialize_record(row) for row in intelligence],
            "vault_artifacts":case_summaries(db,incident.id),
            "recovery_summary":case.recovery_summary if case else "","closure_summary":case.closure_summary if case else "",
            "lessons_learned":case.lessons_learned if case else "",
            "note_count":db.scalar(select(func.count(IncidentNote.id)).where(IncidentNote.incident_id==incident.id)),
            "timeline_count":db.scalar(select(func.count(CaseEvent.id)).where(CaseEvent.incident_id==incident.id))}


def initialize(db,incident,user,finding_ids=(),assigned_analyst_id=None):
    """Initialize a new, uncommitted case and related evidence in the same transaction."""
    analyst=validate_analyst(db,assigned_analyst_id or user.id)
    unique_ids=list(dict.fromkeys(finding_ids))
    findings=db.scalars(select(Finding).where(Finding.id.in_(unique_ids))).all() if unique_ids else []
    if len(findings)!=len(unique_ids):
        raise HTTPException(404,"One or more related alerts were not found.")
    db.add(incident)
    db.flush()
    ensure_case(db,incident)
    db.add(IncidentAssignment(incident_id=incident.id,user_id=analyst.id))
    record_event(db,incident.id,user.id,"case_created","Case opened in New.",{"status":"new","severity":incident.severity})
    record_event(db,incident.id,user.id,"assignment_changed","Initial analyst assigned.",{"user_id":analyst.id})
    for finding in findings:
        link_reference(db,incident,user,"finding",finding.title,reference_id=finding.id)


def assign(db,incident,user,user_id,expected_version=None):
    validate_analyst(db,user_id)
    claim_version(db,incident,expected_version)
    assignment=db.get(IncidentAssignment,incident.id)
    old=assignment.user_id if assignment else None
    if assignment:
        assignment.user_id=user_id
    else:
        db.add(IncidentAssignment(incident_id=incident.id,user_id=user_id))
    record_event(db,incident.id,user.id,"assignment_changed","Assigned analyst changed.",{"from":old,"to":user_id})
    audit(db,user.id,"incident_assigned",f"incident={incident.id}; analyst={user_id}")


def transition(db,incident,user,body):
    current,target=stage(incident),body.status
    if target in {"false_positive","closed"} and db.scalar(select(PlaybookRun.id).where(PlaybookRun.incident_id==incident.id,PlaybookRun.status=="running").limit(1)):
        raise HTTPException(409,"A playbook is running. Finish it or recover its expired lease before disposition/closure.")
    if target not in TRANSITIONS.get(current,[]):
        raise HTTPException(409,f"Transition from {current} to {target} is not permitted.")
    assignment=db.get(IncidentAssignment,incident.id)
    if target in {"investigating","confirmed"}:
        if not assignment:
            raise HTTPException(409,"Assign an analyst before investigation.")
        validate_analyst(db,assignment.user_id)
    if target=="confirmed" and not db.scalar(select(IncidentFinding.id).where(IncidentFinding.incident_id==incident.id).limit(1)) and not db.scalar(select(CaseEvidence.id).where(CaseEvidence.incident_id==incident.id).limit(1)):
        raise HTTPException(409,"Link supporting evidence before confirming an incident.")
    if target=="containment" and not db.scalar(select(ResponseApproval.id).where(ResponseApproval.incident_id==incident.id,ResponseApproval.status=="approved_simulated").limit(1)):
        raise HTTPException(409,"An administrator-approved simulated response is required before containment.")
    existing=db.get(IncidentCase,incident.id)
    recovery=body.recovery_summary or (existing.recovery_summary if existing else "")
    if target=="recovery" and not recovery:
        raise HTTPException(422,"Document recovery steps before entering Recovery.")
    if target=="closed":
        if not body.closure_summary or not body.lessons_learned:
            raise HTTPException(422,"Closure requires a final report summary and lessons learned.")
        if not existing or existing.disposition not in {"confirmed","false_positive"}:
            raise HTTPException(409,"Record a final disposition before closure.")
        if existing.disposition=="confirmed" and not recovery:
            raise HTTPException(422,"Confirmed cases require recovery documentation.")
    case=claim_version(db,incident,body.expected_version)
    incident.status=target
    if target in {"confirmed","false_positive"}:
        case.disposition=target
    if body.recovery_summary is not None:case.recovery_summary=body.recovery_summary
    if target=="closed":
        case.closure_summary,case.lessons_learned=body.closure_summary,body.lessons_learned
    if target in {"false_positive","closed"}:
        queued=db.scalars(select(PlaybookRun).where(PlaybookRun.incident_id==incident.id,PlaybookRun.status.in_(["pending_approval","ready","failed"]))).all()
        for run in queued:
            run.status="cancelled";run.revision+=1
            db.add(RunEvent(run_id=run.id,actor_id=user.id,action="cancelled_by_case",detail="Case disposition/closure cancelled this uncompleted workflow."))
        cancelled=db.execute(update(ResponseApproval).where(ResponseApproval.incident_id==incident.id,ResponseApproval.status=="pending")
                             .values(status="cancelled"))
        db.execute(update(IncidentResponse).where(IncidentResponse.incident_id==incident.id,IncidentResponse.status=="pending_approval")
                   .values(status="cancelled",detail="Pending simulation cancelled after case disposition or closure; no host action executed."))
        if cancelled.rowcount:
            record_event(db,incident.id,user.id,"response_requests_cancelled","Pending response requests cancelled by case disposition/closure.",{"count":cancelled.rowcount})
    record_event(db,incident.id,user.id,"status_changed",body.reason,{"from":current,"to":target,"disposition":case.disposition})
    audit(db,user.id,"incident_status_changed",f"incident={incident.id}; {current}->{target}")


def add_note(db,incident,user,body):
    claim_version(db,incident,body.expected_version)
    row=IncidentNote(incident_id=incident.id,author_id=user.id,content=body.content)
    db.add(row);db.flush()
    record_event(db,incident.id,user.id,"note_added","Investigation note added.",{"note_id":row.id})
    audit(db,user.id,"incident_note_added",f"incident={incident.id}; note={row.id}")


def add_evidence(db,incident,user,body):
    claim_version(db,incident,body.expected_version)
    link_reference(db,incident,user,body.kind,body.label,body.reference_id,body.reference,body.sha256)
    audit(db,user.id,"incident_evidence_linked",str(incident.id))


def update_metadata(db,incident,user,body):
    claim_version(db,incident,body.expected_version)
    changes={}
    for key in ("title","severity","description"):
        value=getattr(body,key)
        if value is not None and value!=getattr(incident,key):
            changes[key]={"from":getattr(incident,key),"to":value}
            setattr(incident,key,value)
    record_event(db,incident.id,user.id,"metadata_changed","Case metadata updated.",changes)
    audit(db,user.id,"incident_metadata_updated",str(incident.id))
