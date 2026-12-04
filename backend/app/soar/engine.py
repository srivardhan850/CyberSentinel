"""Versioned, persisted workflows. No shell, EDR, firewall or arbitrary HTTP executor."""
import json
import uuid
from datetime import datetime,timedelta
from fastapi import HTTPException
from sqlalchemy import select,update,func
from sqlalchemy.exc import IntegrityError
from ..config import ROOT_DIR
from ..models import (PlaybookVersion,PlaybookRun,PlaybookApproval,PlaybookStep,StepAttempt,RunEvent,ResponseApproval,IncidentResponse)
from ..schemas.soar import PlaybookDefinition,RunRequest
from ..services import cases
from ..services.serialization import serialize
from ..security.auth import audit
from ..forensics import vault
from ..forensics.timeline import record_event

COMPLETE={"succeeded","simulated","dry_run"}


def log(db,run,user,action,detail):
    db.add(RunEvent(run_id=run.id,actor_id=user.id,action=action,detail=detail))


def publish(db,definition,user=None):
    latest=db.scalar(select(func.max(PlaybookVersion.version)).where(PlaybookVersion.name==definition.name)) or 0
    if definition.version!=latest+1:raise HTTPException(409,"Publish the next sequential playbook version; existing versions cannot be edited.")
    value=definition.model_dump(mode="json")
    row=PlaybookVersion(name=definition.name,version=definition.version,definition_json=vault.canonical(value),sha256=vault.digest(value),published_by=user.id if user else None)
    db.add(row)
    try:db.flush()
    except IntegrityError:
        db.rollback();raise HTTPException(409,"Playbook version was published concurrently.")
    return row


def seed_default(db):
    source=json.loads((ROOT_DIR/"playbooks"/"incident_review.json").read_text(encoding="utf-8"))
    definition=PlaybookDefinition(name=source["name"],version=source["version"],steps=[
        {"action":s["action_type"],"target":s["target"],**({"severities":s["severities"]} if "severities" in s else {})} for s in source["steps"]])
    existing=db.scalar(select(PlaybookVersion).where(PlaybookVersion.name==definition.name,PlaybookVersion.version==definition.version))
    if existing:
        if existing.sha256!=vault.digest(definition.model_dump(mode="json")):
            raise RuntimeError("Default playbook changed without a version increment.")
        return existing
    row=publish(db,definition);db.commit();return row


def get_run(db,run_id):
    row=db.get(PlaybookRun,run_id)
    if not row:raise HTTPException(404,"Playbook run not found.")
    return row


def steps(db,run):
    return db.scalars(select(PlaybookStep).where(PlaybookStep.run_id==run.id).order_by(PlaybookStep.position)).all()


def validated_snapshot(db,run):
    try:
        snapshot=json.loads(run.snapshot_json);version=db.get(PlaybookVersion,run.playbook_id)
        if (vault.digest(snapshot)!=run.snapshot_sha256 or snapshot["dry_run"]!=run.dry_run or snapshot["playbook_id"]!=run.playbook_id or
            snapshot["inputs"]!=json.loads(run.inputs_json) or snapshot["inputs"]["incident_id"]!=run.incident_id or
            not version or vault.digest(json.loads(version.definition_json))!=version.sha256 or snapshot["registry_sha256"]!=version.sha256):
            raise ValueError()
        rows=steps(db,run)
        if len(rows)!=len(snapshot["steps"]):raise ValueError()
        for row,template in zip(rows,snapshot["steps"]):
            if any(getattr(row,key)!=template[key] for key in ("action","target","max_attempts","retry_delay_seconds")):raise ValueError()
        return snapshot
    except (ValueError,TypeError,KeyError):raise HTTPException(409,"Run/playbook snapshot integrity check failed; execution refused.")


def create_run(db,body,user,claim=True,targets="incident assets"):
    fingerprint=vault.digest(body.model_dump(mode="json"))
    existing=db.scalar(select(PlaybookRun).where(PlaybookRun.requested_by==user.id,PlaybookRun.idempotency_key==body.idempotency_key))
    if existing:
        if existing.request_sha256!=fingerprint:raise HTTPException(409,"Idempotency key was already used for different run inputs.")
        return existing
    incident=cases.get_incident(db,body.incident_id);cases.writable(incident)
    if cases.stage(incident)=="false_positive":raise HTTPException(409,"False-positive cases cannot start response workflows.")
    version=db.get(PlaybookVersion,body.playbook_id)
    if not version:raise HTTPException(404,"Playbook version not found.")
    definition=PlaybookDefinition.model_validate_json(version.definition_json)
    if vault.digest(definition.model_dump(mode="json"))!=version.sha256:raise HTTPException(409,"Playbook definition integrity failed.")
    selected=[s.model_dump(mode="json") for s in definition.steps if incident.severity in s.severities]
    if not selected:raise HTTPException(422,"This playbook has no steps for the case severity.")
    if any(s["action"]=="verify_evidence" for s in selected):
        artifact=vault.get_artifact(db,body.evidence_id) if body.evidence_id else None
        if not artifact or artifact.incident_id!=incident.id:raise HTTPException(422,"Evidence verification requires an artifact belonging to this incident.")
    for step in selected:step["target"]=step["target"].replace("{targets}",targets)[:255]
    inputs={"incident_id":incident.id,"evidence_id":body.evidence_id,"severity":incident.severity}
    snapshot={"playbook_id":version.id,"name":version.name,"version":version.version,"registry_sha256":version.sha256,
              "steps":selected,"inputs":inputs,"dry_run":body.dry_run}
    if claim:cases.claim_version(db,incident)
    run=PlaybookRun(id=uuid.uuid4().hex,incident_id=incident.id,playbook_id=version.id,snapshot_json=vault.canonical(snapshot),
        snapshot_sha256=vault.digest(snapshot),request_sha256=fingerprint,idempotency_key=body.idempotency_key,inputs_json=vault.canonical(inputs),
        dry_run=body.dry_run,requested_by=user.id,reason=body.reason,status="ready" if body.dry_run else "pending_approval")
    db.add(run);db.flush()
    for index,step in enumerate(selected):
        db.add(PlaybookStep(run_id=run.id,position=index,action=step["action"],target=step["target"],max_attempts=step["max_attempts"],retry_delay_seconds=step["retry_delay_seconds"]))
    log(db,run,user,"run_requested",f"Immutable playbook {version.name} v{version.version}; dry_run={body.dry_run}.")
    record_event(db,incident.id,user.id,"playbook_run_requested","Versioned response workflow queued.",{"run_id":run.id,"snapshot_sha256":run.snapshot_sha256,"dry_run":run.dry_run})
    db.flush();return run


def queue_default(db,incident,user,findings):
    bundled=json.loads((ROOT_DIR/"playbooks"/"incident_review.json").read_text(encoding="utf-8"))
    version=db.scalar(select(PlaybookVersion).where(PlaybookVersion.name==bundled["name"],PlaybookVersion.version==bundled["version"]))
    if not version:raise HTTPException(503,"Default playbook registry is not initialized.")
    targets=", ".join(dict.fromkeys(f["source_ip"] for f in findings if f.get("source_ip")))[:255] or "incident assets"
    body=RunRequest(incident_id=incident.id,playbook_id=version.id,dry_run=False,reason="Initial incident review workflow",idempotency_key=f"initial_case_{incident.id}")
    return create_run(db,body,user,claim=False,targets=targets)


def detail(db,run):
    rows=steps(db,run)
    return {**serialize(run),"snapshot":json.loads(run.snapshot_json),
        "steps":[{**serialize(s),"attempt_log":[serialize(a) for a in db.scalars(select(StepAttempt).where(StepAttempt.step_id==s.id).order_by(StepAttempt.number)).all()]} for s in rows],
        "approval_history":[serialize(a) for a in db.scalars(select(PlaybookApproval).where(PlaybookApproval.run_id==run.id).order_by(PlaybookApproval.id)).all()],
        "execution_log":[serialize(e) for e in db.scalars(select(RunEvent).where(RunEvent.run_id==run.id).order_by(RunEvent.id.desc()).limit(200)).all()],
        "retryable":run.status=="failed" and all(s.retryable and s.attempts<s.max_attempts for s in rows if s.status not in COMPLETE)}


def decide(db,run,user,body):
    validated_snapshot(db,run)
    incident=cases.get_incident(db,run.incident_id);cases.writable(incident)
    if cases.stage(incident)=="false_positive":raise HTTPException(409,"Cannot approve a false-positive case workflow.")
    cases.claim_version(db,incident)
    result=db.execute(update(PlaybookRun).where(PlaybookRun.id==run.id,PlaybookRun.revision==body.expected_revision,PlaybookRun.status=="pending_approval")
        .values(status="ready" if body.decision=="approve" else "cancelled",revision=PlaybookRun.revision+1,updated_at=datetime.utcnow()))
    if result.rowcount!=1:db.rollback();raise HTTPException(409,"Run was changed or already decided.")
    db.add(PlaybookApproval(run_id=run.id,actor_id=user.id,decision=body.decision,reason=body.reason,snapshot_sha256=run.snapshot_sha256))
    if body.decision=="approve" and any(s.action in {"contain_indicator","isolate_host"} for s in steps(db,run)):
        db.add(ResponseApproval(incident_id=incident.id,requested_by=run.requested_by,approved_by=user.id,status="approved_simulated",
            reason=f"Authorization for simulated run {run.id}, snapshot {run.snapshot_sha256}. {body.reason}"))
    log(db,run,user,"approval_"+body.decision,body.reason)
    record_event(db,incident.id,user.id,"playbook_approval",body.reason,{"run_id":run.id,"decision":body.decision,"snapshot_sha256":run.snapshot_sha256})
    audit(db,user.id,"playbook_approval_"+body.decision,run.id)


class ActionFailure(Exception):
    def __init__(self,detail,retryable=True):self.detail,self.retryable=detail,retryable


def perform_action(db,run,step,user):
    if run.dry_run:return "dry_run","Dry run: planned action only; no evidence check or host action performed."
    if step.action=="verify_evidence":
        row=vault.get_artifact(db,json.loads(run.inputs_json)["evidence_id"])
        vault.lock_artifact(db,row);_,status=vault.verify(db,row,user)
        if status!="verified":raise ActionFailure("Evidence integrity check: "+status,retryable=status in {"missing","unreadable"})
        return "succeeded","Original evidence SHA-256 verified; no original bytes changed."
    if step.action not in {"escalate","preserve_evidence","contain_indicator","isolate_host","notify_analyst"}:raise ActionFailure("Unsupported action refused.",False)
    return "simulated",f"Simulated {step.action}: {step.target}. No external message, block, isolation or file modification performed."


def execute(db,run,user,expected_revision):
    validated_snapshot(db,run)
    if not run.dry_run and not db.scalar(select(PlaybookApproval.id).where(PlaybookApproval.run_id==run.id,PlaybookApproval.decision=="approve",PlaybookApproval.snapshot_sha256==run.snapshot_sha256)):
        raise HTTPException(409,"An administrator must approve this exact run snapshot.")
    rows=steps(db,run)
    pending=next((s for s in rows if s.status not in COMPLETE),None)
    if pending and (not pending.retryable or pending.attempts>=pending.max_attempts):raise HTTPException(409,"Step retry budget exhausted or failure is not retryable.")
    if pending and pending.next_retry_at and pending.next_retry_at>datetime.utcnow():raise HTTPException(409,"Retry backoff has not elapsed.")
    incident=cases.get_incident(db,run.incident_id);cases.claim_version(db,incident)
    if cases.stage(incident)=="false_positive":raise HTTPException(409,"False-positive workflows cannot execute.")
    token=uuid.uuid4().hex
    result=db.execute(update(PlaybookRun).where(PlaybookRun.id==run.id,PlaybookRun.revision==expected_revision,PlaybookRun.status.in_(["ready","failed"]))
        .values(status="running",revision=PlaybookRun.revision+1,lease_token=token,lease_until=datetime.utcnow()+timedelta(minutes=2),updated_at=datetime.utcnow()))
    if result.rowcount!=1:db.rollback();raise HTTPException(409,"Run changed, is active, or is already complete.")
    log(db,run,user,"execution_started","Execution lease acquired; only predefined safe/simulated actions are available.");db.commit()
    for step in rows:
        if step.status in COMPLETE:continue
        active=db.execute(update(PlaybookRun).where(PlaybookRun.id==run.id,PlaybookRun.status=="running",PlaybookRun.lease_token==token)
            .values(lease_until=datetime.utcnow()+timedelta(minutes=2)))
        if active.rowcount!=1:db.rollback();raise HTTPException(409,"Execution lease was replaced.")
        step.status="running";step.attempts+=1
        attempt=StepAttempt(step_id=step.id,number=step.attempts,status="running")
        db.add(attempt);log(db,run,user,"step_started",f"Step {step.position}, attempt {step.attempts}");db.commit()
        try:
            status,message=perform_action(db,run,step,user);retryable=True
        except ActionFailure as error:status,message,retryable="failed",error.detail,error.retryable
        except HTTPException:status,message,retryable="failed","Action precondition or evidence custody validation failed.",False
        except Exception:status,message,retryable="failed","Safe action failed; inspect local diagnostics and retry policy.",True
        fenced=db.execute(update(PlaybookRun).where(PlaybookRun.id==run.id,PlaybookRun.status=="running",PlaybookRun.lease_token==token)
            .values(updated_at=datetime.utcnow()))
        if fenced.rowcount!=1:db.rollback();raise HTTPException(409,"Execution lease was replaced; no further steps were committed.")
        attempt.status,attempt.detail,attempt.finished_at=status,message,datetime.utcnow()
        step.status,step.retryable=status,retryable
        if status in {"simulated","succeeded"} and not run.dry_run:
            db.add(IncidentResponse(incident_id=run.incident_id,action_type=step.action,target=step.target,status=status,
                                   detail=f"Versioned run {run.id}, step {step.position}: {message}"))
            if status=="simulated":
                db.execute(update(IncidentResponse).where(IncidentResponse.incident_id==run.incident_id,
                    IncidentResponse.action_type==step.action,IncidentResponse.status=="pending_approval")
                    .values(status="simulated",detail=f"Executed as simulation by versioned run {run.id}; no host action performed."))
        if status=="failed":
            if retryable and step.attempts<step.max_attempts:
                step.status="waiting_retry";step.next_retry_at=datetime.utcnow()+timedelta(seconds=min(300,step.retry_delay_seconds*2**(step.attempts-1)))
            run.status="failed";run.revision+=1;run.lease_token=None;run.lease_until=None
        log(db,run,user,"step_"+status,message);db.commit()
        if status=="failed":return run
    active=db.execute(update(PlaybookRun).where(PlaybookRun.id==run.id,PlaybookRun.status=="running",PlaybookRun.lease_token==token)
        .values(updated_at=datetime.utcnow()))
    if active.rowcount!=1:db.rollback();raise HTTPException(409,"Execution completion lease was replaced.")
    cases.claim_version(db,cases.get_incident(db,run.incident_id))
    run.status="succeeded";run.revision+=1;run.lease_token=None;run.lease_until=None;run.updated_at=datetime.utcnow()
    log(db,run,user,"execution_completed","All selected steps completed in dry-run/simulation mode or verified evidence safely.")
    record_event(db,run.incident_id,user.id,"playbook_completed","Versioned workflow completed.",{"run_id":run.id,"dry_run":run.dry_run})
    audit(db,user.id,"playbook_executed",run.id);return run


def recover(db,run,user,expected_revision):
    now=datetime.utcnow()
    result=db.execute(update(PlaybookRun).where(PlaybookRun.id==run.id,PlaybookRun.revision==expected_revision,PlaybookRun.status=="running",PlaybookRun.lease_until<now)
        .values(status="failed",revision=PlaybookRun.revision+1,lease_token=None,lease_until=None,updated_at=now))
    if result.rowcount!=1:db.rollback();raise HTTPException(409,"Only an expired execution lease can be recovered.")
    for step in steps(db,run):
        if step.status=="running":
            step.status="waiting_retry" if step.attempts<step.max_attempts else "failed";step.next_retry_at=now
            attempt=db.scalar(select(StepAttempt).where(StepAttempt.step_id==step.id,StepAttempt.status=="running"))
            if attempt:attempt.status,attempt.detail,attempt.finished_at="failed","Interrupted execution; lease expired.",now
    log(db,run,user,"execution_recovered","Expired execution lease recovered; completed steps remain completed.")
    audit(db,user.id,"playbook_recovered",run.id)


def cancel(db,run,user,body):
    if user.id!=run.requested_by and user.role!="administrator":raise HTTPException(403,"Only the requester or an administrator can cancel this run.")
    cases.claim_version(db,cases.get_incident(db,run.incident_id))
    result=db.execute(update(PlaybookRun).where(PlaybookRun.id==run.id,PlaybookRun.revision==body.expected_revision,
        PlaybookRun.status.in_(["pending_approval","ready","failed"]))
        .values(status="cancelled",revision=PlaybookRun.revision+1,updated_at=datetime.utcnow()))
    if result.rowcount!=1:db.rollback();raise HTTPException(409,"Run is active, finished or changed; active runs require expired-lease recovery first.")
    log(db,run,user,"run_cancelled",body.reason)
    record_event(db,run.incident_id,user.id,"playbook_cancelled",body.reason,{"run_id":run.id})
    audit(db,user.id,"playbook_cancelled",run.id)
