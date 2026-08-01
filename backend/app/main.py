import html
import os
from io import BytesIO
from datetime import datetime
from pathlib import Path

from fastapi import Depends, FastAPI, File, HTTPException, Response, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .automation import email_notification, response_steps
from .database import Base, engine, get_db
from .detector import detect
from .file_analysis import inspect_file
from .intelligence import correlate, explain_finding, indicator_reputation, summarize_static_file
from .models import FileAnalysis, Finding, Incident, IncidentFinding, IncidentResponse

app = FastAPI(title="CyberSentinel AI", version="0.2.0", description="Explainable, safe SOC learning lab")
allowed_origins = os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",")
app.add_middleware(CORSMiddleware, allow_origins=allowed_origins, allow_credentials=False, allow_methods=["GET", "POST", "OPTIONS"], allow_headers=["Content-Type", "Authorization"])


class LogRequest(BaseModel):
    content: str = Field(min_length=1, max_length=2_000_000)


class IncidentRequest(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    severity: str = Field(pattern="^(low|medium|high|critical)$")
    description: str = Field(min_length=3, max_length=5000)


class CorrelationRequest(BaseModel):
    finding_ids: list[int] = Field(default_factory=list, max_length=100)
    create_incident: bool = True


class ConnectionManager:
    def __init__(self):
        self.connections: list[WebSocket] = []

    async def connect(self, socket: WebSocket):
        await socket.accept()
        self.connections.append(socket)

    def disconnect(self, socket: WebSocket):
        if socket in self.connections:
            self.connections.remove(socket)

    async def broadcast(self, message: dict):
        for socket in self.connections[:]:
            try:
                await socket.send_json(message)
            except Exception:
                self.disconnect(socket)


manager = ConnectionManager()


def serialize(model):
    return {column.name: getattr(model, column.name) for column in model.__table__.columns}


def trigger_playbook(incident: Incident, findings: list[dict], db: Session) -> list[IncidentResponse]:
    """Record safe response steps and optionally send a configured email alert."""
    sources = list(dict.fromkeys(item["source_ip"] for item in findings if item.get("source_ip")))
    responses = [IncidentResponse(incident_id=incident.id, **step) for step in response_steps(incident.severity, sources)]
    email_status, email_detail = email_notification(serialize(incident))
    responses.append(IncidentResponse(incident_id=incident.id, action_type="email_notification", target=os.getenv("ALERT_EMAIL_TO", "security mailbox"), status=email_status, detail=email_detail))
    db.add_all(responses)
    db.commit()
    return responses


async def read_limited(file: UploadFile, maximum: int, error: str) -> bytes:
    """Read uploads in chunks so an oversized request is not retained in memory."""
    chunks, total = [], 0
    while chunk := await file.read(64 * 1024):
        total += len(chunk)
        if total > maximum:
            raise HTTPException(413, error)
        chunks.append(chunk)
    return b"".join(chunks)


@app.on_event("startup")
def startup():
    Base.metadata.create_all(bind=engine)


@app.get("/health")
def health():
    return {"status": "ok", "service": "CyberSentinel AI", "mode": "safe-static-analysis"}


@app.post("/api/logs/analyze")
async def analyze_logs(request: LogRequest, db: Session = Depends(get_db)):
    detections = detect(request.content)
    stored = []
    for item in detections:
        finding = Finding(**item)
        db.add(finding)
        stored.append(finding)
    db.commit()
    for finding in stored:
        db.refresh(finding)
    findings = [serialize(item) for item in stored]
    for finding in findings:
        finding["explanation"] = explain_finding(finding)
    await manager.broadcast({"type": "findings_created", "count": len(findings)})
    return {"events_processed": len(request.content.splitlines()), "findings_created": len(stored), "findings": findings, "correlation_preview": correlate(findings)}


@app.post("/api/logs/upload")
async def upload_logs(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename or not file.filename.lower().endswith((".log", ".txt", ".json")):
        raise HTTPException(400, "Upload a .log, .txt, or .json log file.")
    data = await read_limited(file, 2_000_000, "Log file exceeds the 2 MB MVP limit.")
    return await analyze_logs(LogRequest(content=data.decode("utf-8", errors="replace")), db)


@app.get("/api/findings")
def list_findings(limit: int = 50, db: Session = Depends(get_db)):
    rows = db.scalars(select(Finding).order_by(Finding.created_at.desc()).limit(min(limit, 200))).all()
    findings = [serialize(row) for row in rows]
    for finding in findings:
        finding["explanation"] = explain_finding(finding)
    return findings


@app.post("/api/files/analyze")
async def analyze_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename:
        raise HTTPException(400, "A filename is required.")
    data = await read_limited(file, 20_000_000, "File exceeds the 20 MB static-analysis limit.")
    result = inspect_file(Path(file.filename).name, data)
    existing = db.scalar(select(FileAnalysis).where(FileAnalysis.sha256 == result["sha256"]))
    if existing:
        item = serialize(existing)
        return {**item, "analysis": summarize_static_file(item), "already_analyzed": True, "safety_note": "No code was executed."}
    record = FileAnalysis(**result)
    db.add(record)
    db.commit()
    db.refresh(record)
    item = serialize(record)
    await manager.broadcast({"type": "file_triaged", "filename": item["filename"]})
    return {**item, "analysis": summarize_static_file(item), "already_analyzed": False, "safety_note": "No code was executed."}


@app.get("/api/files")
def list_files(db: Session = Depends(get_db)):
    return [{**serialize(row), "analysis": summarize_static_file(serialize(row))} for row in db.scalars(select(FileAnalysis).order_by(FileAnalysis.created_at.desc())).all()]


@app.post("/api/incidents")
def create_incident(request: IncidentRequest, db: Session = Depends(get_db)):
    action = "Simulated: isolate indicator and notify analyst" if request.severity in ("high", "critical") else "Simulated: queue analyst review"
    incident = Incident(**request.model_dump(), response_action=action)
    db.add(incident)
    db.commit()
    db.refresh(incident)
    responses = trigger_playbook(incident, [], db)
    return {**serialize(incident), "playbook": [serialize(item) for item in responses]}


@app.get("/api/incidents")
def list_incidents(db: Session = Depends(get_db)):
    return [serialize(row) for row in db.scalars(select(Incident).order_by(Incident.created_at.desc())).all()]


@app.get("/api/incidents/{incident_id}/responses")
def incident_responses(incident_id: int, db: Session = Depends(get_db)):
    if not db.get(Incident, incident_id):
        raise HTTPException(404, "Incident not found.")
    rows = db.scalars(select(IncidentResponse).where(IncidentResponse.incident_id == incident_id).order_by(IncidentResponse.created_at.asc())).all()
    return [serialize(row) for row in rows]


@app.post("/api/incidents/correlate")
async def correlate_findings(request: CorrelationRequest, db: Session = Depends(get_db)):
    query = select(Finding).order_by(Finding.created_at.asc())
    if request.finding_ids:
        query = query.where(Finding.id.in_(request.finding_ids))
    findings = [serialize(row) for row in db.scalars(query.limit(100)).all()]
    if not findings:
        raise HTTPException(404, "No findings are available to correlate.")
    chain = correlate(findings)
    incident = None
    responses = []
    if request.create_incident and chain["correlation_status"] == "attack_chain_detected":
        incident = Incident(
            title="Correlated attack chain",
            severity=chain["severity"],
            description=chain["summary"],
            response_action="Simulated: contain affected indicators and notify the analyst",
        )
        db.add(incident)
        db.flush()
        for finding in findings:
            db.add(IncidentFinding(incident_id=incident.id, finding_id=finding["id"]))
        db.commit()
        db.refresh(incident)
        responses = trigger_playbook(incident, findings, db)
    await manager.broadcast({"type": "correlation_complete", "status": chain["correlation_status"]})
    return {"attack_chain": chain, "incident": {**serialize(incident), "playbook": [serialize(item) for item in responses]} if incident else None}


@app.get("/api/incidents/{incident_id}/analysis")
def incident_analysis(incident_id: int, db: Session = Depends(get_db)):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found.")
    finding_ids = db.scalars(select(IncidentFinding.finding_id).where(IncidentFinding.incident_id == incident.id)).all()
    findings = [serialize(row) for row in db.scalars(select(Finding).where(Finding.id.in_(finding_ids)).order_by(Finding.created_at.asc())).all()]
    return {"incident": serialize(incident), "attack_chain": correlate(findings)}


@app.get("/api/incidents/{incident_id}/report.pdf")
def incident_report(incident_id: int, db: Session = Depends(get_db)):
    """Generate a concise, printable incident report from local evidence."""
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found.")
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    finding_ids = db.scalars(select(IncidentFinding.finding_id).where(IncidentFinding.incident_id == incident.id)).all()
    findings = [serialize(row) for row in db.scalars(select(Finding).where(Finding.id.in_(finding_ids)).order_by(Finding.created_at.asc())).all()]
    chain = correlate(findings)
    output = BytesIO()
    document = SimpleDocTemplate(output, pagesize=letter, title=f"CyberSentinel Incident {incident.id}")
    styles = getSampleStyleSheet()
    story = [Paragraph("CyberSentinel AI — Incident Report", styles["Title"]), Spacer(1, 12)]
    for heading, body in [
        ("Executive summary", incident.description),
        ("Severity", incident.severity.title()),
        ("Response recommendation", incident.response_action),
        ("Attack-chain assessment", chain["summary"]),
        ("MITRE ATT&CK", ", ".join(f"{x['id']} — {x.get('name') or ''}" for x in chain["mitre_techniques"]) or "No mapped techniques"),
        ("Indicators", ", ".join(x["value"] for x in chain["primary_sources"]) or "No source indicators"),
        ("Safety note", "This report is generated from local, heuristic evidence. Validate before containment or attribution."),
    ]:
        story.extend([Paragraph(heading, styles["Heading2"]), Paragraph(html.escape(body), styles["BodyText"]), Spacer(1, 8)])
    document.build(story)
    return Response(output.getvalue(), media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="cybersentinel-incident-{incident.id}.pdf"'})


@app.get("/api/threat-intelligence/lookup")
def lookup_indicator(value: str, kind: str = "auto"):
    if not value or len(value) > 512:
        raise HTTPException(400, "Provide an indicator up to 512 characters.")
    return indicator_reputation(value, kind)


@app.websocket("/ws/dashboard")
async def dashboard_events(socket: WebSocket):
    await manager.connect(socket)
    try:
        while True:
            await socket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(socket)


@app.get("/api/dashboard/overview")
def overview(db: Session = Depends(get_db)):
    severity_rows = db.execute(select(Finding.severity, func.count(Finding.id)).group_by(Finding.severity)).all()
    ips = db.execute(select(Finding.source_ip, func.count(Finding.id)).where(Finding.source_ip.is_not(None)).group_by(Finding.source_ip).order_by(func.count(Finding.id).desc()).limit(5)).all()
    return {
        "generated_at": datetime.utcnow(),
        "finding_count": db.scalar(select(func.count(Finding.id))) or 0,
        "open_incidents": db.scalar(select(func.count(Incident.id)).where(Incident.status == "open")) or 0,
        "analyzed_files": db.scalar(select(func.count(FileAnalysis.id))) or 0,
        "severity_breakdown": {severity: count for severity, count in severity_rows},
        "top_source_ips": [{"ip": ip, "count": count} for ip, count in ips],
        "platform": {"mode": "safe learning lab", "dynamic_analysis": "external sandbox integration only", "ai": "transparent local explanations"},
    }


@app.get("/api/mitre/heatmap")
def mitre_heatmap(db: Session = Depends(get_db)):
    rows = db.execute(
        select(Finding.mitre_id, Finding.mitre_name, Finding.severity, func.count(Finding.id))
        .where(Finding.mitre_id.is_not(None))
        .group_by(Finding.mitre_id, Finding.mitre_name, Finding.severity)
    ).all()
    heatmap: dict[str, dict] = {}
    for technique_id, name, severity, count in rows:
        cell = heatmap.setdefault(technique_id, {"id": technique_id, "name": name, "count": 0, "severity_counts": {}})
        cell["count"] += count
        cell["severity_counts"][severity] = count
    return sorted(heatmap.values(), key=lambda item: item["count"], reverse=True)

frontend_dist = Path(__file__).parent.parent.parent / "frontend" / "dist"
if frontend_dist.exists():
    app.mount("/", StaticFiles(directory=str(frontend_dist), html=True), name="frontend")
