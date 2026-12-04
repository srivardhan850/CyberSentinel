from ..services.metrics import overview as get_overview
from ..detection.mitre_mapper import technique_coverage
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, func, union_all
from sqlalchemy.orm import Session
from ..security.auth import require
from ..database import get_db
from ..models import FileAnalysis, Finding, Incident, AdditionalTechnique
from ..services.realtime import manager
import asyncio
from fastapi import WebSocket, WebSocketDisconnect
from ..security.auth import resolve_token
from ..config import cors_origins
router = APIRouter()
allowed_origins = cors_origins()

@router.get("/health")
def health():
    return {"status": "ok", "service": "CyberSentinel AI", "mode": "safe-static-analysis"}


@router.websocket("/ws/dashboard")
async def dashboard_events(socket: WebSocket):
    # Authenticate the first frame; tokens never appear in URLs or access logs.
    origin = socket.headers.get("origin")
    if origin and origin not in allowed_origins:
        await socket.close(code=1008)
        return
    await socket.accept()
    try:
        token = await asyncio.wait_for(socket.receive_text(), timeout=5)
        with manager.session_factory() as db:
            resolve_token(token, db)
        manager.connections.append(socket)
        manager.tokens[socket] = token
        while True:
            await asyncio.wait_for(socket.receive_text(), timeout=30)
            with manager.session_factory() as db:
                resolve_token(token, db)
    except WebSocketDisconnect:
        pass
    except (HTTPException, asyncio.TimeoutError):
        await socket.close(code=1008)
    finally:
        manager.disconnect(socket)


@router.get("/api/dashboard/overview", dependencies=[Depends(require("read"))])
def overview(db: Session = Depends(get_db)):
    return get_overview(db)


@router.get("/api/mitre/heatmap", dependencies=[Depends(require("read"))])
def mitre_heatmap(db: Session = Depends(get_db)):
    mappings=union_all(
        select(Finding.id.label("finding_id"),Finding.mitre_id.label("technique_id"),Finding.mitre_name.label("name"),Finding.severity).where(Finding.mitre_id.is_not(None)),
        select(Finding.id,AdditionalTechnique.technique_id,AdditionalTechnique.name,Finding.severity).join(AdditionalTechnique,AdditionalTechnique.finding_id==Finding.id)
    ).subquery()
    rows=db.execute(select(mappings.c.technique_id,mappings.c.name,mappings.c.severity,func.count())
                    .group_by(mappings.c.technique_id,mappings.c.name,mappings.c.severity)).all()
    return technique_coverage(rows)
