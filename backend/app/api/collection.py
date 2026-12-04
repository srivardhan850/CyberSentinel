"""Authenticated, retry-safe Windows collection and cross-batch detection."""
import json
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..security.auth import require
from ..database import get_db
from ..detection.rule_engine import parse_logs
from ..models import CollectedEvent
from ..schemas.events import WindowsBatch

from ..collectors.windows import ingest
from ..services.realtime import manager
from ..services.events import search
router = APIRouter(prefix="/api", tags=["collection"])

@router.post("/collection/windows")
async def collect_windows(batch: WindowsBatch, user=Depends(require("operate")), db: Session = Depends(get_db)):
    result = ingest(batch, user, db)
    if result["accepted"]:
        await manager.broadcast({"type": "events_collected", "count": result["accepted"], "findings_created": len(result["finding_ids"])})
    return result



@router.get("/events")
def events(limit: int=Query(50,ge=1,le=200),offset: int=Query(0,ge=0),event_id: int | None=None,host: str | None=Query(None,max_length=255),
    source: str | None=Query(None,max_length=64),q: str | None=Query(None,max_length=200),start: datetime | None=None,end: datetime | None=None,
    user=Depends(require("read")),db: Session=Depends(get_db)):
    return search(db,limit,offset,q,source,host,event_id,start,end)["items"]


@router.get("/events/search",dependencies=[Depends(require("read"))])
def search_events(limit: int=Query(50,ge=1,le=200),offset: int=Query(0,ge=0),event_id: int | None=None,host: str | None=Query(None,max_length=255),
    source: str | None=Query(None,max_length=64),q: str | None=Query(None,max_length=200),start: datetime | None=None,end: datetime | None=None,db: Session=Depends(get_db)):
    return search(db,limit,offset,q,source,host,event_id,start,end)
