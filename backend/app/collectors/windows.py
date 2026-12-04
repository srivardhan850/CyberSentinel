"""Authenticated, retry-safe Windows collection and cross-batch detection."""
import hashlib
import json
from datetime import datetime, timedelta

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from ..detection.rule_engine import detect
from ..models import CollectedEvent, CollectionDetection, DetectionRule, Finding
from ..detection.anomaly_detector import score

def ingest(batch, user, db):
    accepted = []
    seen = {}
    stream = str(batch.stream_id)
    for event in batch.events:
        key = (event.host.lower(), stream, event.record_id)
        wire = event.wire()
        wire["host"] = key[0]
        raw = json.dumps(wire, separators=(",", ":"), sort_keys=True)
        if key in seen:
            if seen[key] != raw:
                raise HTTPException(409, "Conflicting payloads for the same record identity.")
            continue
        seen[key] = raw
        existing = db.scalar(select(CollectedEvent).where(CollectedEvent.host == key[0], CollectedEvent.stream_id == stream, CollectedEvent.record_id == event.record_id))
        if existing:
            if existing.raw_json != raw:
                raise HTTPException(409, "Record identity already exists with different event data. Verify the collector stream/checkpoint.")
            continue
        record = CollectedEvent(host=key[0], stream_id=stream, record_id=event.record_id, event_id=event.event_id,
                                event_time=event.timestamp.replace(tzinfo=None), collector_id=user.id,
                                raw_json=raw)
        db.add(record)
        accepted.append(record)
    try:
        db.flush()
        disabled = set(db.scalars(select(DetectionRule.title).where(DetectionRule.enabled == False)).all())
        findings = []
        ml_results = {}
        for host in {r.host for r in accepted}:
            newest = max(r.event_time for r in accepted if r.host == host)
            # Bound CPU/memory for this learning lab. Oldest records are excluded in very busy windows.
            history = db.scalars(select(CollectedEvent).where(CollectedEvent.host == host,
                CollectedEvent.event_time >= newest - timedelta(minutes=10), CollectedEvent.event_time <= newest)
                .order_by(CollectedEvent.event_time.desc(), CollectedEvent.id.desc()).limit(2000)).all()
            content = "\n".join(r.raw_json for r in reversed(history))
            ml_results[host] = score(content) if len(content) <= 200_000 else {"available": False, "detail": "Collection window exceeds 200 KB ML limit. Rules still evaluated."}
            for finding in detect(content):
                if finding["title"] in disabled:
                    continue
                identity = f'{host}|{finding["title"]}|{finding["source_ip"]}|{finding["evidence"]}'
                fingerprint = hashlib.sha256(identity.encode()).hexdigest()
                prior = db.get(CollectionDetection, fingerprint)
                if prior and prior.emitted_at > datetime.utcnow() - timedelta(minutes=10):
                    continue
                stored = Finding(**finding)
                db.add(stored)
                db.flush()
                if prior:
                    prior.finding_id, prior.emitted_at = stored.id, datetime.utcnow()
                else:
                    db.add(CollectionDetection(fingerprint=fingerprint, finding_id=stored.id))
                findings.append(stored.id)
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Concurrent collection update. Retry the same batch.")
    return {"received": len(batch.events), "accepted": len(accepted), "duplicates": len(batch.events)-len(accepted), "finding_ids": findings, "ml_analysis": ml_results}
