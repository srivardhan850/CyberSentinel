from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main
from app.auth import hasher, token_digest
from app.database import Base, get_db
from app.models import User, AuthSession, AuditEvent


@pytest.fixture
def lab(monkeypatch):
    monkeypatch.setenv("ENABLE_EMAIL_NOTIFICATIONS","false")
    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    factory = sessionmaker(engine)
    with factory() as db:
        password_hash = hasher.hash("test password 12345")
        for role in ("administrator", "soc_analyst", "viewer"):
            db.add(User(username=role, role=role, password_hash=password_hash))
        db.commit()
    def override():
        with factory() as db:
            yield db
    main.app.dependency_overrides[get_db] = override
    monkeypatch.setattr(main, "SessionLocal", factory)
    monkeypatch.setattr(main, "engine", engine)
    with TestClient(main.app) as client:
        yield client, factory
    main.app.dependency_overrides.clear()
    engine.dispose()


def sign_in(client, role):
    r = client.post("/api/auth/login", json={"username": role, "password": "test password 12345"})
    assert r.status_code == 200
    return {"Authorization": "Bearer " + r.json()["access_token"]}


def test_every_api_route_requires_authentication(lab):
    client, _ = lab
    for route in main.app.routes:
        if not route.path.startswith("/api/") or route.path == "/api/auth/login":
            continue
        path = route.path
        for key in ("user_id", "incident_id", "request_id"):
            path = path.replace("{" + key + "}", "1")
        for method in route.methods:
            assert client.request(method, path, json={}).status_code == 401, (method, path)
    assert client.get("/health").status_code == 200


@pytest.mark.parametrize("role", ["administrator", "soc_analyst", "viewer"])
def test_permission_matrix(lab, role):
    c, _ = lab
    h = sign_in(c, role)
    for path in ("dashboard/overview", "findings", "files", "incidents", "mitre/heatmap", "threat-intelligence/lookup?value=127.0.0.1"):
        assert c.get("/api/" + path, headers=h).status_code == 200
    admin = role == "administrator"
    operate = role != "viewer"
    assert c.get("/api/users", headers=h).status_code == (200 if admin else 403)
    assert c.get("/api/rules", headers=h).status_code == (200 if admin else 403)
    assert c.get("/api/audit", headers=h).status_code == (200 if operate else 403)
    r = c.post("/api/logs/analyze", headers=h, json={"content": "safe benign log"})
    assert r.status_code == (200 if operate else 403)
    r = c.post("/api/incidents", headers=h, json={"title":"Test case", "severity":"high", "description":"Test investigation"})
    assert r.status_code == (200 if operate else 403)
    for path in ("incidents/1/analysis", "incidents/1/responses", "analysts", "response-requests"):
        assert c.get("/api/" + path, headers=h).status_code == (200 if operate else 403)
    for path, body in (("users", {"username":"newuser", "password":"strong password 123", "role":"viewer"}), ("rules", {"title":"Test detection", "enabled":False})):
        assert c.post("/api/"+path, headers=h, json=body).status_code == ((201 if path=="users" else 200) if admin else 403)
    if not operate:
        for path in ("incidents/correlate", "incidents/1/assign", "incidents/1/response-requests", "files/analyze", "logs/upload"):
            assert c.post("/api/" + path, headers=h, json={}).status_code == 403
    if not admin:
        for path in ("users/1", "response-requests/1/approve"):
            assert c.post("/api/" + path, headers=h, json={}).status_code == 403


def test_sessions_and_passwords(lab):
    c, factory = lab
    assert c.post("/api/auth/login", json={"username":"viewer", "password":"wrong"}).status_code == 401
    h = sign_in(c, "viewer")
    with factory() as db:
        user = db.scalar(select(User).where(User.username == "viewer"))
        assert user.password_hash.startswith("$argon2id$")
        stored = db.get(AuthSession, token_digest(h["Authorization"].split()[1]))
        assert stored and stored.token_hash != h["Authorization"].split()[1]
    assert c.post("/api/auth/logout", headers=h).status_code == 200
    assert c.get("/api/auth/me", headers=h).status_code == 401
    h = sign_in(c, "viewer")
    with factory() as db:
        session = db.get(AuthSession, token_digest(h["Authorization"].split()[1]))
        session.expires_at = datetime.utcnow() - timedelta(seconds=1)
        db.commit()
    assert c.get("/api/findings", headers=h).status_code == 401


def test_user_management_and_immediate_revocation(lab):
    c, _ = lab
    admin = sign_in(c,"administrator")
    viewer = sign_in(c,"viewer")
    users = c.get("/api/users", headers=admin).json()
    target = next(u for u in users if u["role"] == "viewer")
    assert "password_hash" not in target
    assert c.post(f'/api/users/{target["id"]}', headers=admin, json={"role":"soc_analyst", "active":True}).status_code == 200
    assert c.get("/api/auth/me", headers=viewer).status_code == 401
    new = sign_in(c,"viewer")
    assert c.get("/api/auth/me", headers=new).json()["role"] == "soc_analyst"
    assert c.post(f'/api/users/{target["id"]}', headers=admin, json={"role":"soc_analyst", "active":False}).status_code == 200
    assert c.get("/api/auth/me", headers=new).status_code == 401
    assert c.post("/api/auth/login", json={"username":"viewer", "password":"test password 12345"}).status_code == 401
    assert c.post("/api/users", headers=admin, json={"username":"viewer", "password":"long password 123", "role":"viewer"}).status_code == 409
    assert c.post("/api/users", headers=admin, json={"username":"illegal", "password":"short", "role":"root"}).status_code == 422


def test_approval_assignment_and_audit_scope(lab):
    c, factory = lab
    admin, analyst = sign_in(c,"administrator"), sign_in(c,"soc_analyst")
    incident = c.post("/api/incidents", headers=analyst, json={"title":"Investigation", "severity":"high", "description":"Evidence review"}).json()
    assert any(r["status"] == "pending_approval" for r in incident["playbook"])
    uid = c.get("/api/auth/me", headers=analyst).json()["id"]
    assert c.post(f'/api/incidents/{incident["id"]}/assign', headers=analyst, json={"user_id":uid}).status_code == 200
    req = c.post(f'/api/incidents/{incident["id"]}/response-requests', headers=analyst, json={"reason":"Containment review"}).json()
    url = f'/api/response-requests/{req["id"]}/approve'
    assert c.post(url, headers=analyst).status_code == 403
    assert c.post(url, headers=admin).json()["status"] == "approved_simulated"
    responses = c.get(f'/api/incidents/{incident["id"]}/responses', headers=analyst).json()
    assert not any(r["status"] == "pending_approval" for r in responses)
    assert c.post(url, headers=admin).status_code == 409
    own = c.get("/api/audit", headers=analyst).json()
    assert own and all(e["actor_id"] == uid for e in own)
    assert any(e["action"] == "response_approved" for e in c.get("/api/audit", headers=admin).json())


def test_login_throttle(lab):
    c, _ = lab
    for _ in range(5):
        assert c.post("/api/auth/login",json={"username":"nobody", "password":"wrong"}).status_code == 401
    assert c.post("/api/auth/login",json={"username":"nobody", "password":"wrong"}).status_code == 429


def test_rule_controls_change_detection_output(lab):
    c, _ = lab
    admin, analyst = sign_in(c,"administrator"), sign_in(c,"soc_analyst")
    content = {"content":"process=schtasks.exe /create"}
    detections = c.post("/api/logs/analyze", headers=analyst, json=content).json()["findings"]
    assert detections
    title = detections[0]["title"]
    assert c.post("/api/rules", headers=admin, json={"title":title,"enabled":False}).status_code == 200
    assert title not in [r["title"] for r in c.post("/api/logs/analyze", headers=analyst, json=content).json()["findings"]]
    c.post("/api/rules", headers=admin, json={"title":title,"enabled":True})
    assert title in [r["title"] for r in c.post("/api/logs/analyze", headers=analyst, json=content).json()["findings"]]


def test_websocket_authentication(lab):
    c, _ = lab
    from starlette.websockets import WebSocketDisconnect
    with pytest.raises(WebSocketDisconnect):
        with c.websocket_connect("/ws/dashboard", headers={"origin":"https://untrusted.example"}):
            pass
    with c.websocket_connect("/ws/dashboard") as ws:
        ws.send_text("invalid")
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()

    h = sign_in(c,"viewer")
    with c.websocket_connect("/ws/dashboard") as ws:
        ws.send_text(h["Authorization"].split()[1])
        ws.send_text("ping")
        c.post("/api/auth/logout", headers=h)
        ws.send_text("ping")
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()


def test_admin_bootstrap_without_default_credentials(lab, monkeypatch):
    _, factory = lab
    from app import create_admin
    monkeypatch.setattr(create_admin, "SessionLocal", factory)
    with factory() as db:
        from sqlalchemy import delete
        db.execute(delete(User))
        db.commit()
        engine = db.get_bind()
    monkeypatch.setattr(create_admin, "engine", engine)
    monkeypatch.setattr("builtins.input", lambda _: "firstadmin")
    monkeypatch.setattr(create_admin, "getpass", lambda _: "bootstrap password 123")
    create_admin.main()
    with factory() as db:
        user = db.scalar(select(User).where(User.username == "firstadmin"))
        assert user.role == "administrator"
        assert hasher.verify(user.password_hash, "bootstrap password 123")
    with pytest.raises(SystemExit, match="active administrator exists"):
        create_admin.main()
