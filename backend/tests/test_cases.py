from datetime import datetime
import hashlib,json
import pytest
from sqlalchemy import select,func

from app.models import Incident,IncidentCase,IncidentFinding,Finding,CaseEvent,CaseEvidence,IncidentNote,CollectedEvent
from test_auth import lab,sign_in


def create(c,h,**extra):
    r=c.post("/api/incidents",headers=h,json={"title":"Analyst investigation","severity":"high","description":"Review linked evidence",**extra})
    assert r.status_code==200,r.text
    return r.json()


def details(c,h,id):
    r=c.get(f"/api/incidents/{id}",headers=h)
    assert r.status_code==200,r.text
    return r.json()


def advance(c,h,id,status,**extra):
    case=details(c,h,id)
    return c.post(f"/api/incidents/{id}/transition",headers=h,json={"expected_version":case["version"],"status":status,
        "reason":"Analyst validated this investigation stage",**extra})


def evidence(c,h,id):
    case=details(c,h,id)
    r=c.post(f"/api/incidents/{id}/evidence",headers=h,json={"expected_version":case["version"],"kind":"external",
        "reference":"lab-evidence://case/reference-1","label":"Preserved lab evidence reference","sha256":"a"*64})
    assert r.status_code==201,r.text
    return r.json()


def test_confirmed_case_lifecycle_with_gates_and_reports(lab):
    c,factory=lab
    analyst,admin=sign_in(c,"soc_analyst"),sign_in(c,"administrator")
    case=create(c,analyst);id=case["id"]
    assert case["status"]=="new" and case["case_id"].startswith("INC-") and case["assigned_analyst"]["username"]=="soc_analyst"
    assert advance(c,analyst,id,"closed",closure_summary="Too early",lessons_learned="Cannot skip stages").status_code==409
    assert advance(c,analyst,id,"triage").status_code==200
    assert advance(c,analyst,id,"investigating").status_code==200
    assert advance(c,analyst,id,"confirmed").status_code==409
    evidence(c,analyst,id)
    assert advance(c,analyst,id,"confirmed").json()["final_disposition"]=="confirmed"
    assert advance(c,analyst,id,"containment").status_code==409
    req=c.post(f"/api/incidents/{id}/response-requests",headers=analyst,json={"reason":"Request simulated isolation"}).json()
    assert c.post(f'/api/response-requests/{req["id"]}/approve',headers=analyst).status_code==403
    assert c.post(f'/api/response-requests/{req["id"]}/approve',headers=admin).status_code==200
    assert advance(c,analyst,id,"containment").status_code==200
    assert advance(c,analyst,id,"recovery").status_code==422
    assert advance(c,analyst,id,"recovery",recovery_summary="Validated restored lab access and documented checks").status_code==200
    assert advance(c,analyst,id,"closed").status_code==422
    closed=advance(c,analyst,id,"closed",closure_summary="Evidence reviewed and recovery confirmed",lessons_learned="Improve classroom collection coverage").json()
    assert closed["status"]=="closed" and closed["final_disposition"]=="confirmed" and not closed["allowed_transitions"]
    assert closed["recovery_summary"] and closed["closure_summary"] and closed["lessons_learned"]
    types={r["type"] for r in closed["timeline"]}
    assert {"case_created","status_changed","response_requested","response_approved","evidence_linked"}<=types
    assert c.get("/api/dashboard/overview",headers=analyst).json()["open_incidents"]==0
    report=c.get(f"/api/incidents/{id}/report.pdf",headers=analyst)
    assert report.status_code==200 and report.content.startswith(b"%PDF")
    assert c.post(f"/api/incidents/{id}/notes",headers=analyst,json={"expected_version":closed["version"],"content":"Late modification"}).status_code==409
    assert c.post(f"/api/incidents/{id}/response-requests",headers=analyst,json={"reason":"Late containment"}).status_code==409


def test_false_positive_closure_and_reputation_never_changes_disposition(lab,monkeypatch):
    c,_=lab
    monkeypatch.setenv("TI_ENABLED_PROVIDERS","")
    h=sign_in(c,"soc_analyst");case=create(c,h);id=case["id"]
    response=c.post("/api/threat-intelligence/enrich",headers=h,json={"value":"8.8.8.8","providers":["local"],"incident_id":id})
    assert response.status_code==200
    enriched=details(c,h,id)
    assert enriched["status"]=="new" and enriched["final_disposition"] is None and enriched["intelligence"]
    assert "intelligence_linked" in {t["type"] for t in enriched["timeline"]}
    pending=c.post(f"/api/incidents/{id}/response-requests",headers=h,json={"reason":"Pending review before validation"}).json()
    advance(c,h,id,"triage")
    assert advance(c,h,id,"false_positive").status_code==200
    requests=c.get(f"/api/response-requests?incident_id={id}",headers=h).json()
    assert next(r for r in requests if r["id"]==pending["id"])["status"]=="cancelled"
    assert c.post(f"/api/incidents/{id}/response-requests",headers=h,json={"reason":"Do not allow this"}).status_code==409
    closed=advance(c,h,id,"closed",closure_summary="Authorized lab activity verified",lessons_learned="Tune source-specific thresholds").json()
    assert closed["final_disposition"]=="false_positive" and closed["recovery_summary"]==""
    assert c.post("/api/threat-intelligence/enrich",headers=h,json={"value":"8.8.8.8","incident_id":id}).status_code==409


def test_notes_assignments_and_stale_version_roll_back(lab):
    c,factory=lab
    h=sign_in(c,"soc_analyst");case=create(c,h);id=case["id"]
    note={"expected_version":case["version"],"content":"Observed approved lab activity; validate scope."}
    updated=c.post(f"/api/incidents/{id}/notes",headers=h,json=note)
    assert updated.status_code==201 and updated.json()["version"]==case["version"]+1
    assert c.post(f"/api/incidents/{id}/notes",headers=h,json=note).status_code==409
    after=details(c,h,id)
    assert len(after["notes"])==1 and after["version"]==updated.json()["version"]
    admin=sign_in(c,"administrator");uid=c.get("/api/auth/me",headers=admin).json()["id"]
    r=c.post(f"/api/incidents/{id}/assign",headers=h,json={"user_id":uid,"expected_version":after["version"]})
    assert r.status_code==200
    assert details(c,h,id)["assigned_analyst"]["username"]=="administrator"
    assert c.post(f"/api/incidents/{id}/metadata",headers=h,json={"expected_version":after["version"],"severity":"critical"}).status_code==409
    assert details(c,h,id)["severity"]=="high"
    with factory() as db:
        assert db.scalar(select(func.count(IncidentNote.id)))==1


def test_findings_file_event_references_and_duplicate_rollback(lab):
    c,factory=lab
    h=sign_in(c,"soc_analyst")
    with factory() as db:
        finding=Finding(title="Classroom alert",severity="medium",evidence="Synthetic evidence",source_ip="192.0.2.10")
        db.add(finding);db.commit();fid=finding.id
    case=create(c,h,finding_ids=[fid,fid]);id=case["id"]
    initial=details(c,h,id)
    assert len(initial["related_alerts"])==1 and len(initial["evidence_references"])==1
    duplicate=c.post(f"/api/incidents/{id}/evidence",headers=h,json={"expected_version":initial["version"],"kind":"finding","reference_id":fid,"label":"Duplicate alert"})
    assert duplicate.status_code==409 and details(c,h,id)["version"]==initial["version"]
    missing=c.post(f"/api/incidents/{id}/evidence",headers=h,json={"expected_version":initial["version"],"kind":"file","reference_id":99999,"label":"Missing file"})
    assert missing.status_code==404 and details(c,h,id)["version"]==initial["version"]
    file=c.post("/api/files/analyze",headers=h,files={"file":("safe.txt",b"Classroom document")}).json()
    r=c.post(f"/api/incidents/{id}/evidence",headers=h,json={"expected_version":initial["version"],"kind":"file","reference_id":file["id"],"label":"Static review of lab document"})
    assert r.status_code==201 and r.json()["evidence_references"][-1]["sha256"]==file["sha256"]
    with factory() as db:
        uid=c.get("/api/auth/me",headers=h).json()["id"]
        raw=json.dumps({"source":"windows_security","event_id":4624,"record_id":1,"timestamp":"2026-01-01T10:00:00Z","host":"lab-host","data":{}})
        event=CollectedEvent(host="lab-host",stream_id="test-stream",record_id=1,event_id=4624,event_time=datetime(2026,1,1,10),collector_id=uid,raw_json=raw)
        db.add(event);db.commit();event_id=event.id
    current=details(c,h,id)
    linked=c.post(f"/api/incidents/{id}/evidence",headers=h,json={"expected_version":current["version"],"kind":"event","reference_id":event_id,"label":"Authorized successful logon"})
    assert linked.status_code==201 and linked.json()["evidence_references"][-1]["sha256"]==hashlib.sha256(raw.encode()).hexdigest()
    bad=c.post("/api/incidents",headers=h,json={"title":"Bad reference","severity":"low","description":"Missing alert","finding_ids":[999999]})
    assert bad.status_code==404
    with factory() as db:
        assert db.scalar(select(func.count(Incident.id)))==1


def test_viewer_cannot_investigate_or_mutate_cases(lab):
    c,_=lab
    h=sign_in(c,"soc_analyst");id=create(c,h)["id"]
    viewer=sign_in(c,"viewer")
    assert c.get("/api/incidents",headers=viewer).status_code==200
    for suffix in ("","/timeline","/notes","/evidence","/analysis"):
        assert c.get(f"/api/incidents/{id}{suffix}",headers=viewer).status_code==403
    for suffix in ("transition","notes","evidence","metadata","assign","response-requests"):
        assert c.post(f"/api/incidents/{id}/{suffix}",headers=viewer,json={}).status_code==403
    report=c.get(f"/api/incidents/{id}/report.pdf",headers=viewer)
    assert report.status_code==200 and report.content.startswith(b"%PDF")


def test_legacy_open_cases_survive_without_rewriting_data(lab):
    c,factory=lab
    with factory() as db:
        row=Incident(title="Legacy case",severity="medium",status="open",description="Existing metadata")
        db.add(row);db.commit();id=row.id
    h=sign_in(c,"soc_analyst")
    case=details(c,h,id)
    assert case["status"]=="new" and case["version"]==1 and case["assigned_analyst"] is None
    assert case["timeline"][0]["type"]=="legacy_case_created"
    with factory() as db:
        assert db.get(Incident,id).status=="open" and db.get(IncidentCase,id) is None
    assert advance(c,h,id,"triage").status_code==200
    assert advance(c,h,id,"investigating").status_code==409


def test_metadata_cannot_bypass_workflow_or_accept_whitespace(lab):
    c,_=lab;h=sign_in(c,"soc_analyst");case=create(c,h);id=case["id"]
    assert c.post(f"/api/incidents/{id}/metadata",headers=h,json={"expected_version":case["version"],"status":"closed"}).status_code==422
    assert c.post(f"/api/incidents/{id}/notes",headers=h,json={"expected_version":case["version"],"content":"   "}).status_code==422
    r=c.post(f"/api/incidents/{id}/metadata",headers=h,json={"expected_version":case["version"],"severity":"critical","title":"Updated investigation"})
    assert r.status_code==200 and r.json()["severity"]=="critical" and r.json()["title"]=="Updated investigation"


def test_viewer_pdf_uses_summary_without_investigation_details(lab,monkeypatch):
    c,_=lab;h=sign_in(c,"soc_analyst");case=create(c,h);id=case["id"]
    c.post(f"/api/incidents/{id}/notes",headers=h,json={"expected_version":case["version"],"content":"Restricted analyst observation"})
    from app.api import reports
    captured=[]
    def renderer(case,include_details):
        captured.append((case,include_details))
        return b"%PDF-test"
    monkeypatch.setattr(reports,"render_case_report",renderer)
    viewer=sign_in(c,"viewer")
    assert c.get(f"/api/incidents/{id}/report.pdf",headers=viewer).status_code==200
    assert not captured[-1][1] and "notes" not in captured[-1][0]
    assert c.get(f"/api/incidents/{id}/report.pdf",headers=h).status_code==200
    assert captured[-1][1] and captured[-1][0]["notes"][0]["content"]=="Restricted analyst observation"


def test_server_side_mutation_cannot_use_a_stale_status_after_closure(lab):
    c,factory=lab;h=sign_in(c,"soc_analyst");id=create(c,h)["id"]
    advance(c,h,id,"triage");advance(c,h,id,"false_positive")
    from app.services import cases
    from fastapi import HTTPException
    with factory() as stale_session:
        stale_incident=stale_session.get(Incident,id)
        assert stale_incident.status=="false_positive"
        closed=advance(c,h,id,"closed",closure_summary="Authorized activity",lessons_learned="Improve allowlist review").json()
        with pytest.raises(HTTPException) as error:
            cases.claim_version(stale_session,stale_incident)
        assert error.value.status_code==409
    assert details(c,h,id)["version"]==closed["version"]
