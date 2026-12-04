import copy,json
from pathlib import Path
import pytest
from sqlalchemy import select,func
from app.models import WazuhAlert,NormalizedLogEvent,Finding,Incident,CaseEvent
from test_auth import lab,sign_in

SAMPLE=json.loads((Path(__file__).resolve().parents[2]/"sample_logs"/"wazuh_alerts.json").read_text())


def upload(c,h,records,instance="test-lab"):
    content=records if isinstance(records,bytes) else json.dumps(records).encode()
    return c.post("/api/siem/wazuh/import",headers=h,data={"instance":instance},files={"file":("alerts.json",content)})


@pytest.mark.parametrize("shape",["array","ndjson","hits","single"])
def test_supported_exports_and_cross_format_dedup(lab,shape):
    c,factory=lab;h=sign_in(c,"soc_analyst")
    records=SAMPLE[:1] if shape=="single" else SAMPLE
    body=records if shape=="array" else "\n".join(json.dumps(r) for r in records).encode() if shape=="ndjson" else {"hits":{"hits":[{"_id":r["id"],"_source":r} for r in records]}} if shape=="hits" else records[0]
    response=upload(c,h,body)
    assert response.status_code==200,response.text
    assert response.json()["accepted"]==len(records)
    replay=upload(c,h,records).json()
    assert replay["accepted"]==0 and replay["duplicates"]==len(records)
    with factory() as db:
        assert db.scalar(select(func.count(WazuhAlert.id)))==len(records)
        assert db.scalar(select(func.count(NormalizedLogEvent.id)))==len(records)
        assert db.scalar(select(func.count(Finding.id)))==len(records)
        assert db.scalar(select(func.count(Incident.id)))==0


def test_provenance_mitre_and_source_priority_not_confidence(lab):
    c,_=lab;h=sign_in(c,"soc_analyst")
    records=copy.deepcopy(SAMPLE[:1]);records[0]["rule"]["mitre"]={"id":["T1110","T1078"],"technique":["Brute Force","Valid Accounts"]}
    assert upload(c,h,records).status_code==200
    events=c.get("/api/events/search?source=wazuh",headers=h).json()
    assert events["total"]==1 and events["items"][0]["source_ip"]=="192.0.2.10"
    assert events["items"][0]["normalized"]["mitre_ids"]==["T1110","T1078"]
    finding=c.get("/api/alerts/search?source=wazuh&technique=T1078",headers=h).json()["items"][0]
    assert finding["severity"]=="high" and finding["confidence"] is None and finding["status"]=="new"
    assert finding["wazuh"]["instance"]=="test-lab" and "raw" not in finding["wazuh"]
    detail=c.get(f'/api/alerts/{finding["id"]}',headers=h).json()
    assert detail["wazuh"]["raw"]["agent"]["labels"]["dataset"]=="synthetic classroom sample"
    heatmap=c.get("/api/mitre/heatmap",headers=h).json()
    assert {t["id"] for t in heatmap}=={"T1110","T1078"}


def test_import_is_atomic_on_conflicts_and_bad_records(lab):
    c,factory=lab;h=sign_in(c,"soc_analyst")
    assert upload(c,h,SAMPLE).json()["accepted"]==6
    changed=copy.deepcopy(SAMPLE[0]);changed["rule"]["level"]=15
    new=copy.deepcopy(SAMPLE[1]);new["id"]="new-uncommitted"
    assert upload(c,h,[new,changed]).status_code==409
    invalid=copy.deepcopy(new);invalid["rule"]["level"]=99
    assert upload(c,h,[new,invalid]).status_code==422
    invalid["rule"]["level"]=5;invalid["timestamp"]="2026-01-01T10:00:00"
    assert upload(c,h,invalid).status_code==422
    with factory() as db:assert db.scalar(select(func.count(WazuhAlert.id)))==6


def test_preview_idempotent_cases_incremental_linking_and_offline_only(lab,monkeypatch):
    c,factory=lab;h=sign_in(c,"soc_analyst")
    import app.soar.playbook_engine as playbooks
    def no_mail(*args):raise AssertionError("Offline correlation must not send notifications")
    monkeypatch.setattr(playbooks,"email_notification",no_mail);monkeypatch.setenv("ENABLE_EMAIL_NOTIFICATIONS","true")
    imported=upload(c,h,SAMPLE).json();ids=imported["alert_ids"]
    preview=c.post("/api/siem/wazuh/correlate",headers=h,json={"alert_ids":ids}).json()
    assert len(preview["groups"])==2 and all(g["incident_id"] is None for g in preview["groups"])
    with factory() as db:assert db.scalar(select(func.count(Incident.id)))==0
    body={"alert_ids":ids,"create_incidents":True}
    created=c.post("/api/siem/wazuh/correlate",headers=h,json=body)
    assert created.status_code==200,created.text
    assert sum(g["created"] for g in created.json()["groups"])==2
    replay=c.post("/api/siem/wazuh/correlate",headers=h,json=body).json()
    assert not any(g["created"] for g in replay["groups"])
    with factory() as db:
        assert db.scalar(select(func.count(Incident.id)))==2
        assert all(r.status=="new" for r in db.scalars(select(Incident)).all())
    extra=copy.deepcopy(SAMPLE[0]);extra["id"]="incremental-auth-alert";extra["timestamp"]="2026-01-02T10:04:00Z"
    fresh=upload(c,h,[extra]).json()["alert_ids"][0]
    linked=c.post("/api/siem/wazuh/correlate",headers=h,json={"alert_ids":[ids[0],fresh],"create_incidents":True})
    assert linked.status_code==200,linked.text
    case_id=linked.json()["groups"][0]["incident_id"]
    assert len(c.get(f"/api/incidents/{case_id}",headers=h).json()["related_alerts"])==4
    with factory() as db:assert db.scalar(select(func.count(Incident.id)))==2


def test_correlation_time_bounds_roles_and_missing_ids(lab):
    c,_=lab;h=sign_in(c,"soc_analyst");viewer=sign_in(c,"viewer")
    records=copy.deepcopy(SAMPLE[:2]);records[1]["timestamp"]="2026-01-02T10:30:00Z"
    ids=upload(c,h,records).json()["alert_ids"]
    result=c.post("/api/siem/wazuh/correlate",headers=h,json={"alert_ids":ids,"create_incidents":True})
    assert result.status_code==200 and not result.json()["groups"]
    assert upload(c,viewer,records).status_code==403
    assert c.post("/api/siem/wazuh/correlate",headers=viewer,json={"alert_ids":ids}).status_code==403
    assert c.post("/api/siem/wazuh/correlate",headers=h,json={"alert_ids":[ids[0],999999]}).status_code==404
    assert c.get("/api/siem/wazuh/sample",headers=viewer).status_code==200
