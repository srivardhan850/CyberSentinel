from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session
from dataclasses import asdict
from time import perf_counter
from ..forensics.vault import canonical
from ..security.auth import require
from ..database import get_db
from ..models import DetectionRule, Finding,NormalizedLogEvent,FindingOrigin
from ..detection.rule_engine import detect,parse_logs
from ..services.alerts import category
from ..detection.correlation import correlate
from ..detection.anomaly_detector import score
from ..services.explanations import explain_finding
from ..services.serialization import serialize
from ..services.uploads import read_limited
from ..services.realtime import manager
router = APIRouter()
from ..schemas.logs import LogRequest
@router.post("/api/logs/analyze")
async def analyze_logs(request: LogRequest,user=Depends(require("operate")),db: Session=Depends(get_db)):
    accepted_at=perf_counter()
    disabled = set(db.scalars(select(DetectionRule.title).where(DetectionRule.enabled == False)).all())
    try:
        events=parse_logs(request.content)
        if len(events)>5000 or any(len(e.text.encode())>64000 for e in events):raise ValueError()
        detections = [item for item in detect(request.content) if item["title"] not in disabled]
    except (ValueError,TypeError,AttributeError):raise HTTPException(422,"Malformed logs or batch limit exceeded (5,000 events, 64 KB per event).")
    for event in events:
        normalized=asdict(event);normalized.pop("text",None)
        bounded=lambda value,size:value[:size] if isinstance(value,str) else None
        source=event.source if event.source in {"web","linux_auth","firewall","suricata","windows_security","sysmon","network"} else "generic"
        db.add(NormalizedLogEvent(source=source,origin="uploaded_log",host=bounded(event.host,255),event_id=event.event_id,
            event_time=event.timestamp,source_ip=bounded(event.src_ip,64),action=bounded(event.action,128),username=bounded(event.user,255),
            raw_text=event.text,normalized_json=canonical(normalized),ingested_by=user.id))
    stored = []
    for item in detections:
        finding = Finding(**item)
        db.add(finding)
        stored.append(finding)
    db.flush()
    for finding in stored:db.add(FindingOrigin(finding_id=finding.id,source="local_rules",category=category(finding.title)))
    db.commit()
    persisted_at=perf_counter()
    for finding in stored:
        db.refresh(finding)
    findings = [serialize(item) for item in stored]
    for finding in findings:
        finding["explanation"] = explain_finding(finding)
    await manager.broadcast({"type": "findings_created", "count": len(findings)})
    ml = score(request.content) if len(request.content) <= 200_000 else {"available": False, "detail": "ML preview supports up to 200 KB; rule analysis completed."}
    return {"events_processed": len(events), "findings_created": len(stored), "findings": findings, "correlation_preview": correlate(findings), "ml_analysis": ml,
            "processing": {"ingestion_to_persisted_alert_ms":(persisted_at-accepted_at)*1000 if stored else None,
                "scope":"Validated request handler entry to batch commit; excludes request transfer, authentication and subsequent ML preview. Null when no alert is emitted."}}



@router.post("/api/logs/upload")
async def upload_logs(file: UploadFile=File(...),user=Depends(require("operate")),db: Session=Depends(get_db)):
    if not file.filename or not file.filename.lower().endswith((".log", ".txt", ".json")):
        raise HTTPException(400, "Upload a .log, .txt, or .json log file.")
    data = await read_limited(file, 2_000_000, "Log file exceeds the 2 MB MVP limit.")
    return await analyze_logs(LogRequest(content=data.decode("utf-8", errors="replace")),user=user,db=db)
