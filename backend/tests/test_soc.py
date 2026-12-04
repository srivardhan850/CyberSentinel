from uuid import uuid4
import pytest
from app.models import Finding,Incident
from test_auth import lab,sign_in


def test_unified_event_search_filters_and_metrics(lab):
    c,_=lab;h=sign_in(c,"soc_analyst")
    event={"event_id":4624,"record_id":1,"timestamp":"2026-01-01T10:00:00Z","host":"lab-host","data":{"IpAddress":"192.0.2.5","TargetUserName":"student"}}
    assert c.post("/api/collection/windows",headers=h,json={"stream_id":str(uuid4()),"events":[event]}).status_code==200
    response=c.post("/api/logs/analyze",headers=h,json={"content":"Jan 01 10:00:00 lab sshd: Failed password for student from 192.0.2.9 port 22 ssh2"})
    assert response.status_code==200
    all_events=c.get("/api/events/search",headers=h).json()
    assert all_events["total"]==2 and len({e["event_key"] for e in all_events["items"]})==2
    windows=c.get("/api/events/search?source=windows_security&host=LAB-HOST&event_id=4624",headers=h).json()
    assert windows["total"]==1 and windows["items"][0]["source_ip"]=="192.0.2.5"
    assert windows["items"][0]["user"]=="student"
    assert c.get("/api/events/search?q=192.0.2.9",headers=h).json()["total"]==1
    assert c.get("/api/events/search?q=%25",headers=h).json()["total"]==0
    assert c.get("/api/events/search?start=2026-01-01T10:00:00",headers=h).status_code==422
    assert c.get("/api/events/search?start=2026-01-02T00:00:00Z&end=2026-01-01T00:00:00Z",headers=h).status_code==422
    assert len(c.get("/api/events/search?limit=1&offset=1",headers=h).json()["items"])==1
    overview=c.get("/api/dashboard/overview",headers=h).json()
    assert overview["event_count"]==2 and sum(d["count"] for d in overview["ingestion_history"])==2
    assert len(overview["ingestion_history"])==7


def test_alert_triage_confidence_filters_and_stale_edits(lab):
    c,factory=lab;h=sign_in(c,"soc_analyst");viewer=sign_in(c,"viewer")
    with factory() as db:
        row=Finding(title="Network port scan",severity="high",source_ip="192.0.2.10",evidence="Synthetic lab finding",mitre_id="T1046")
        db.add(row);db.commit();id=row.id
    record=c.get(f"/api/alerts/{id}",headers=h).json()
    assert record["status"]=="new" and record["confidence"] is None
    body={"status":"triage","expected_version":1,"confidence":70,"reason":"Analyst reviewed supporting lab evidence"}
    assert c.post(f"/api/alerts/{id}/triage",headers=viewer,json=body).status_code==403
    reviewed=c.post(f"/api/alerts/{id}/triage",headers=h,json=body)
    assert reviewed.status_code==200 and reviewed.json()["confidence"]==70
    assert c.post(f"/api/alerts/{id}/triage",headers=h,json=body).status_code==409
    query=c.get("/api/alerts/search?status=triage&severity=high&source=local_rules&technique=T1046",headers=viewer).json()
    assert query["total"]==1
    resolved=c.post(f"/api/alerts/{id}/triage",headers=h,json={**body,"status":"resolved","expected_version":reviewed.json()["version"]})
    assert resolved.status_code==200
    overview=c.get("/api/dashboard/overview",headers=h).json()
    assert overview["open_alerts"]==0 and overview["finding_count"]==1 and overview["detection_categories"]["network"]==1
    assert len(c.get(f"/api/alerts/{id}",headers=viewer).json()["triage_history"])==2


def test_management_exports_and_integration_settings_rbac(lab):
    c,_=lab;admin=sign_in(c,"administrator");analyst=sign_in(c,"soc_analyst");viewer=sign_in(c,"viewer")
    assert c.get("/api/settings/integrations",headers=analyst).status_code==403
    assert c.get("/api/settings/integrations",headers=viewer).status_code==403
    response=c.get("/api/settings/integrations",headers=admin)
    assert response.status_code==200 and not response.json()["wazuh"]["live_connection"]
    assert "api_key" not in response.text.lower()
    assert c.get("/api/reports/management",headers=viewer).json()["overview"]["event_count"]==0
    assert c.get("/api/reports/management.csv",headers=viewer).content.startswith(b"metric,value")
    pdf=c.get("/api/reports/management.pdf",headers=viewer)
    assert pdf.status_code==200 and pdf.content.startswith(b"%PDF")


def test_audit_filters_keep_analyst_scope(lab):
    c,_=lab;analyst=sign_in(c,"soc_analyst");admin=sign_in(c,"administrator")
    uid=c.get("/api/auth/me",headers=analyst).json()["id"]
    rows=c.get("/api/audit?action=login&limit=1",headers=analyst).json()
    assert len(rows)==1 and rows[0]["actor_id"]==uid and rows[0]["action"]=="login"
    assert c.get("/api/audit?q=impossible-missing-action",headers=analyst).json()==[]
    assert all(row["actor_id"]==uid for row in c.get("/api/audit?offset=0&limit=200",headers=analyst).json())
