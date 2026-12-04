from datetime import datetime,timedelta
import pytest
from sqlalchemy import select,func
from app.soar import engine
from app.models import PlaybookRun,PlaybookStep,StepAttempt,RunEvent,PlaybookVersion
from test_auth import lab,sign_in


def case(c,h):
    r=c.post("/api/incidents",headers=h,json={"title":"Automation review","severity":"high","description":"Test predefined workflows"})
    assert r.status_code==200,r.text
    return r.json()


def publish(c,admin,name="test_workflow",steps=None,version=1):
    response=c.post("/api/soar/playbooks",headers=admin,json={"name":name,"version":version,"steps":steps or [
        {"action":"escalate","retry_delay_seconds":0},{"action":"contain_indicator","retry_delay_seconds":0}]})
    assert response.status_code==201,response.text
    return response.json()


def request(c,h,incident,playbook,dry=True,key="test_request_001"):
    body={"incident_id":incident["id"],"playbook_id":playbook["id"],"dry_run":dry,"reason":"Authorized workflow validation","idempotency_key":key}
    response=c.post("/api/soar/runs",headers=h,json=body)
    assert response.status_code==201,response.text
    return response.json(),body


def execute(c,h,run):
    return c.post(f'/api/soar/runs/{run["id"]}/execute',headers=h,json={"expected_revision":run["revision"]})


def test_versioning_permissions_and_idempotent_run_requests(lab):
    c,factory=lab;h=sign_in(c,"soc_analyst");admin=sign_in(c,"administrator");viewer=sign_in(c,"viewer")
    definition={"name":"forbidden_shell","version":1,"steps":[{"action":"shell","target":"arbitrary command"}]}
    assert c.post("/api/soar/playbooks",headers=admin,json=definition).status_code==422
    definition["steps"]=[{"action":"escalate"}]
    assert c.post("/api/soar/playbooks",headers=h,json=definition).status_code==403
    p=publish(c,admin)
    assert c.post("/api/soar/playbooks",headers=admin,json={"name":p["name"],"version":1,"steps":[{"action":"escalate"}]}).status_code==409
    second=publish(c,admin,version=2)
    assert p["sha256"]!=second["sha256"]
    incident=case(c,h);run,body=request(c,h,incident,p)
    replay=c.post("/api/soar/runs",headers=h,json=body)
    assert replay.json()["id"]==run["id"]
    assert c.post("/api/soar/runs",headers=h,json={**body,"dry_run":False}).status_code==409
    assert c.get("/api/soar/playbooks",headers=viewer).status_code==403
    assert c.post("/api/soar/runs",headers=viewer,json=body).status_code==403


def test_dry_run_and_bound_admin_approval(lab):
    c,_=lab;h=sign_in(c,"soc_analyst");admin=sign_in(c,"administrator")
    p=publish(c,admin);incident=case(c,h)
    dry,_=request(c,h,incident,p)
    completed=execute(c,h,dry)
    assert completed.status_code==200,completed.text
    assert completed.json()["status"]=="succeeded" and all(s["status"]=="dry_run" for s in completed.json()["steps"])
    assert execute(c,h,completed.json()).status_code==409
    run,_=request(c,h,incident,p,False,"needs_approval_001")
    assert run["status"]=="pending_approval" and execute(c,h,run).status_code==409
    approval={"expected_revision":run["revision"],"decision":"approve","reason":"Reviewed exact workflow snapshot"}
    assert c.post(f'/api/soar/runs/{run["id"]}/decision',headers=h,json=approval).status_code==403
    approved=c.post(f'/api/soar/runs/{run["id"]}/decision',headers=admin,json=approval).json()
    assert approved["approval_history"][0]["snapshot_sha256"]==run["snapshot_sha256"]
    completed=execute(c,h,approved)
    assert completed.status_code==200 and completed.json()["status"]=="succeeded"
    assert all(s["status"]=="simulated" for s in completed.json()["steps"])
    assert all("No external" in s["attempt_log"][0]["detail"] for s in completed.json()["steps"])


def test_retry_resumes_failed_step_without_repeating_success(lab,monkeypatch):
    c,_=lab;h=sign_in(c,"soc_analyst");admin=sign_in(c,"administrator")
    p=publish(c,admin);run,_=request(c,h,case(c,h),p)
    original=engine.perform_action;calls=[]
    def flaky(db,run,step,user):
        calls.append(step.position)
        if step.position==1 and calls.count(1)==1:raise engine.ActionFailure("Transient local test failure")
        return original(db,run,step,user)
    monkeypatch.setattr(engine,"perform_action",flaky)
    failed=execute(c,h,run).json()
    assert failed["status"]=="failed" and failed["retryable"]
    assert failed["steps"][0]["status"]=="dry_run" and failed["steps"][1]["status"]=="waiting_retry"
    retried=execute(c,h,failed)
    assert retried.status_code==200 and retried.json()["status"]=="succeeded"
    assert calls==[0,1,1]
    assert len(retried.json()["steps"][0]["attempt_log"])==1 and len(retried.json()["steps"][1]["attempt_log"])==2


def test_retry_budget_backoff_and_snapshot_integrity(lab,monkeypatch):
    c,factory=lab;h=sign_in(c,"soc_analyst");admin=sign_in(c,"administrator")
    p=publish(c,admin,steps=[{"action":"escalate","max_attempts":2,"retry_delay_seconds":10}])
    run,_=request(c,h,case(c,h),p)
    def fail(*args):raise engine.ActionFailure("Temporary safe action failure")
    monkeypatch.setattr(engine,"perform_action",fail)
    failed=execute(c,h,run).json()
    assert failed["steps"][0]["next_retry_at"] and execute(c,h,failed).status_code==409
    with factory() as db:
        step=db.scalar(select(PlaybookStep).where(PlaybookStep.run_id==run["id"]));step.next_retry_at=datetime.utcnow()-timedelta(seconds=1);db.commit()
    exhausted=execute(c,h,failed).json()
    assert exhausted["status"]=="failed" and not exhausted["retryable"]
    assert execute(c,h,exhausted).status_code==409
    other,_=request(c,h,case(c,h),p,key="tampered_run_001")
    with factory() as db:
        row=db.get(PlaybookRun,other["id"]);row.snapshot_json='{}';db.commit()
    assert execute(c,h,other).status_code==409


def test_interrupted_execution_requires_expired_lease_and_admin(lab):
    c,factory=lab;h=sign_in(c,"soc_analyst");admin=sign_in(c,"administrator")
    p=publish(c,admin);run,_=request(c,h,case(c,h),p)
    with factory() as db:
        row=db.get(PlaybookRun,run["id"]);row.status="running";row.lease_token="a"*32;row.lease_until=datetime.utcnow()+timedelta(minutes=2)
        step=db.scalar(select(PlaybookStep).where(PlaybookStep.run_id==row.id).order_by(PlaybookStep.position));step.status="running";step.attempts=1
        db.add(StepAttempt(step_id=step.id,number=1,status="running"));db.commit()
    body={"expected_revision":run["revision"]}
    assert c.post(f'/api/soar/runs/{run["id"]}/recover',headers=h,json=body).status_code==403
    assert c.post(f'/api/soar/runs/{run["id"]}/recover',headers=admin,json=body).status_code==409
    with factory() as db:
        row=db.get(PlaybookRun,run["id"]);row.lease_until=datetime.utcnow()-timedelta(seconds=1);db.commit()
    recovered=c.post(f'/api/soar/runs/{run["id"]}/recover',headers=admin,json=body)
    assert recovered.status_code==200 and recovered.json()["status"]=="failed"
    assert recovered.json()["steps"][0]["attempt_log"][0]["detail"]=="Interrupted execution; lease expired."
    assert execute(c,h,recovered.json()).json()["status"]=="succeeded"


def test_cancellation_and_noncontainment_approval_scope(lab):
    c,_=lab;h=sign_in(c,"soc_analyst");admin=sign_in(c,"administrator")
    p=publish(c,admin,steps=[{"action":"escalate"}]);incident=case(c,h)
    run,_=request(c,h,incident,p,False,"safe_approval_scope")
    approved=c.post(f'/api/soar/runs/{run["id"]}/decision',headers=admin,json={"expected_revision":run["revision"],"reason":"Approve a local escalation simulation"})
    assert approved.status_code==200
    # Approval of an escalation-only run cannot authorize containment in the case lifecycle.
    approvals=c.get(f'/api/response-requests?incident_id={incident["id"]}',headers=h).json()
    assert not approvals
    cancelled=c.post(f'/api/soar/runs/{run["id"]}/cancel',headers=h,json={"expected_revision":approved.json()["revision"],"reason":"Workflow no longer required"})
    assert cancelled.status_code==200 and cancelled.json()["status"]=="cancelled"
    assert execute(c,h,cancelled.json()).status_code==409
