import hashlib
import json
from datetime import datetime
from pathlib import Path
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile, Query
from sqlalchemy import select
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from starlette.concurrency import run_in_threadpool
from ..security.auth import require
from ..database import get_db
from ..models import FileAnalysis, StaticInspection
from ..malware.static_analyzer import inspect_file
from ..services.explanations import summarize_static_file
from ..services.serialization import serialize
from ..services.uploads import read_limited
from ..services.realtime import manager
router = APIRouter()
@router.post("/api/files/analyze", dependencies=[Depends(require("operate"))])
async def analyze_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    if not file.filename:
        raise HTTPException(400, "A filename is required.")
    data = await read_limited(file, 20_000_000, "File exceeds the 20 MB static-analysis limit.")
    submitted_name = Path(file.filename.replace("\\", "/")).name
    existing = db.scalar(select(FileAnalysis).where(FileAnalysis.sha256 == hashlib.sha256(data).hexdigest()))
    result = await run_in_threadpool(inspect_file, existing.filename if existing else submitted_name, data)
    details = result.pop("inspection")
    record = existing or FileAnalysis(**result)
    if existing:
        record.threat_score, record.risk_level, record.entropy = result["threat_score"], result["risk_level"], result["entropy"]
    else:
        db.add(record)
    try:
        db.flush()
        saved = db.get(StaticInspection, record.id)
        if saved:
            saved.result_json, saved.analyzed_at = json.dumps(details), datetime.utcnow()
        else:
            db.add(StaticInspection(file_id=record.id, result_json=json.dumps(details)))
        db.commit()
        db.refresh(record)
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Concurrent analysis of the same file. Retry the upload.")
    item = file_result(record, db)
    await manager.broadcast({"type": "file_triaged", "filename": item["filename"]})
    return {**item, "submitted_filename": submitted_name, "already_analyzed": bool(existing), "safety_note": "No code was executed. No file bytes were sent externally."}



def file_result(record, db):
    item = serialize(record)
    details = db.get(StaticInspection, record.id)
    item["inspection"] = {**json.loads(details.result_json), "analyzed_at": details.analyzed_at} if details else None
    item["analysis"] = summarize_static_file(item)
    return item



@router.get("/api/files", dependencies=[Depends(require("read"))])
def list_files(limit: int = Query(50, ge=1, le=200), db: Session = Depends(get_db)):
    return [file_result(row, db) for row in db.scalars(select(FileAnalysis).order_by(FileAnalysis.created_at.desc()).limit(limit)).all()]
