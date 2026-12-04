import json
from uuid import uuid4

import pytest
from sqlalchemy import select, func

from app.detector import parse_logs, detect
from app.models import CollectedEvent, Finding
from app.windows_events import EVENT_ACTIONS
from test_auth import lab, sign_in


def event(record=1, event_id=4625, host="lab-one"):
    return {"record_id":record, "event_id":event_id, "timestamp":f"2026-01-01T10:00:{record%60:02d}+00:00",
            "host":host, "data":{"IpAddress":"192.0.2.10", "TargetUserName":"labuser"}}


@pytest.fixture
def collection_lab(lab, monkeypatch, tmp_path):
    monkeypatch.setenv("ML_MODEL_DIR", str(tmp_path))
    return lab


@pytest.mark.parametrize("event_id", list(EVENT_ACTIONS))
def test_all_windows_types_normalize(event_id):
    payload = {"source":"windows_security", **event(event_id=event_id)}
    normalized = parse_logs(json.dumps(payload))[0]
    assert normalized.event_id == event_id
    assert normalized.source == "windows_security"
    assert normalized.action == EVENT_ACTIONS[event_id]
    assert normalized.user == "labuser"
    assert normalized.failed_auth == (event_id == 4625)


def test_malformed_raw_windows_fields_do_not_crash_analysis():
    content = json.dumps({"source":"windows_security", "event_id":4625, "timestamp":123, "data":{"IpAddress":[],"TargetUserName":{}}, "host":[]})
    assert not detect(content)
    assert parse_logs(content)[0].src_ip is None


def test_cross_batch_detection_and_retry_deduplication(collection_lab):
    c, factory = collection_lab
    headers = sign_in(c,"soc_analyst")
    stream = str(uuid4())
    first = {"stream_id":stream,"events":[event(i) for i in range(1,4)]}
    r = c.post("/api/collection/windows", headers=headers, json=first)
    assert r.status_code == 200 and r.json()["accepted"] == 3
    assert r.json()["finding_ids"] == []
    second = {"stream_id":stream,"events":[event(i) for i in (4,5)]}
    r = c.post("/api/collection/windows", headers=headers, json=second)
    assert r.status_code == 200 and len(r.json()["finding_ids"]) == 1
    replay = c.post("/api/collection/windows", headers=headers, json=second).json()
    assert replay["accepted"] == 0 and replay["duplicates"] == 2 and replay["finding_ids"] == []
    c.post("/api/collection/windows", headers=headers, json={"stream_id":stream,"events":[event(6)]})
    with factory() as db:
        assert db.scalar(select(func.count(CollectedEvent.id))) == 6
        assert db.scalar(select(func.count(Finding.id))) == 1
    viewer = sign_in(c,"viewer")
    rows = c.get("/api/events?event_id=4625&host=LAB-ONE", headers=viewer).json()
    assert len(rows) == 6 and rows[0]["action"] == "login_failed"
    assert c.post("/api/collection/windows", headers=viewer, json=first).status_code == 403


def test_record_conflicts_and_host_stream_identity(collection_lab):
    c, factory = collection_lab
    h = sign_in(c,"soc_analyst")
    stream = str(uuid4())
    payload = {"stream_id":stream,"events":[event(1,1102)]}
    assert c.post("/api/collection/windows", headers=h, json=payload).json()["accepted"] == 1
    payload["events"][0]["data"]["TargetUserName"] = "different"
    assert c.post("/api/collection/windows", headers=h, json=payload).status_code == 409
    payload["stream_id"] = str(uuid4())
    assert c.post("/api/collection/windows", headers=h, json=payload).json()["accepted"] == 1
    payload["events"][0]["host"] = "another-host"
    assert c.post("/api/collection/windows", headers=h, json=payload).json()["accepted"] == 1
    with factory() as db:
        assert db.scalar(select(func.count(CollectedEvent.id))) == 3
    assert detect(json.dumps({"source":"windows_security",**event(1,1102)}))[0]["mitre_id"] == "T1070.001"


@pytest.mark.parametrize("change", [{"event_id":9999}, {"timestamp":"2026-01-01T10:00:00"}, {"record_id":0},
                                    {"host":"invalid/host"}, {"data":{"CommandLine":"x"*8193}}])
def test_invalid_batch_is_not_partially_saved(collection_lab,change):
    c, factory = collection_lab
    h = sign_in(c,"soc_analyst")
    payload = {"stream_id":str(uuid4()),"events":[event(1), {**event(2), **change}]}
    assert c.post("/api/collection/windows", headers=h, json=payload).status_code == 422
    with factory() as db:
        assert db.scalar(select(func.count(CollectedEvent.id))) == 0


def test_window_boundaries_and_utc_normalization(collection_lab):
    c, factory = collection_lab
    h = sign_in(c,"soc_analyst")
    events = [event(i) for i in range(1,6)]
    for e in events[:3]: e["timestamp"] = "2026-01-01T10:00:00+05:30"
    for e in events[3:]: e["timestamp"] = "2026-01-01T10:11:00+05:30"
    result = c.post("/api/collection/windows", headers=h, json={"stream_id":str(uuid4()),"events":events}).json()
    assert not result["finding_ids"]
    with factory() as db:
        assert db.scalar(select(CollectedEvent).order_by(CollectedEvent.id)).event_time.hour == 4


def test_ml_api_roles_and_missing_model(collection_lab):
    c, _ = collection_lab
    viewer, analyst = sign_in(c,"viewer"), sign_in(c,"soc_analyst")
    assert c.get("/api/ml/status", headers=viewer).json()["trained"] is False
    assert c.post("/api/ml/analyze", headers=viewer, json={"content":"test"}).status_code == 403
    r = c.post("/api/ml/analyze", headers=analyst, json={"content":"test"})
    assert r.status_code == 200 and not r.json()["available"]
