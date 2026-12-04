"""Source-attributed IOC context, local curation and explicit external enrichment."""
import json
import os
from datetime import datetime, timedelta

from fastapi import HTTPException
from sqlalchemy import select

from ..security.auth import audit
from ..models import LocalIOC, IntelligenceRecord
from .reputation import normalize_indicator, fetch_provider

CONTEXT_NOTE = "Source-attributed investigation context only. No malicious verdict, IP block or response is triggered. No file bytes are sent."


def normalize(value,kind):
    try:
        return normalize_indicator(value,kind)
    except ValueError as error:
        raise HTTPException(422,str(error))



def serialize_record(row,cached=False):
    return {"id":row.id,"indicator":row.indicator,"type":row.kind,"source":row.source,"status":row.status,
            "confidence":row.confidence,"retrieved_at":row.retrieved_at,"expires_at":row.expires_at,
            "incident_id":row.incident_id,"context":json.loads(row.context_json),"cached":cached,
            "expired":row.expires_at<=datetime.utcnow()}



def serialize_ioc(row):
    return {"id":row.id,"indicator":row.indicator,"type":row.kind,"source":row.source,"description":row.description,
            "confidence":row.confidence,"expires_at":row.expires_at,"created_at":row.created_at,"active":row.active}



def local_context(db,value,kind):
    rows = db.scalars(select(LocalIOC).where(LocalIOC.indicator==value,LocalIOC.kind==kind,
        LocalIOC.active==True,LocalIOC.expires_at>datetime.utcnow()).order_by(LocalIOC.id.desc()).limit(100)).all()
    return {"source":"local","status":"matched" if rows else "not_found","confidence":None,
            "context":{"matches":[serialize_ioc(r) for r in rows],"detail":"Offline IOC matches require analyst validation; absence does not imply safety."}}



def enrich(body,user,db):
    value,kind = normalize(body.value,body.kind)
    linked_case=None
    if body.incident_id is not None:
        from ..services.cases import get_incident,writable,summary
        linked_case=get_incident(db,body.incident_id)
        writable(linked_case)
        expected_version=summary(db,linked_case)["version"]
    try:
        ttl = max(60,min(int(os.getenv("TI_CACHE_TTL_SECONDS","3600")),86400))
    except ValueError:
        ttl = 3600
    results = []
    for source in dict.fromkeys(body.providers):
        now = datetime.utcnow()
        cached = None if source=="local" else db.scalar(select(IntelligenceRecord).where(
            IntelligenceRecord.indicator==value,IntelligenceRecord.kind==kind,IntelligenceRecord.source==source,
            IntelligenceRecord.expires_at>now,IntelligenceRecord.status.in_(["context","not_found","error","rate_limited"]))
            .order_by(IntelligenceRecord.id.desc()))
        if cached and cached.incident_id==body.incident_id:
            results.append((cached,True))
            continue
        if cached:
            # Associate a snapshot with another case while retaining its original provenance/time/expiry.
            status,context,confidence = cached.status,json.loads(cached.context_json),cached.confidence
            retrieved,expiry = cached.retrieved_at,cached.expires_at
        elif source=="local":
            result = local_context(db,value,kind)
            status,context,confidence = result["status"],result["context"],None
            retrieved,expiry = now,now+timedelta(seconds=ttl)
            if context["matches"]:
                expiry = min(expiry,min(item["expires_at"] for item in context["matches"]))
        else:
            status,context = fetch_provider(source,value,kind)
            confidence = None  # Provider mention/engine counts are not invented confidence percentages.
            retrieved = datetime.utcnow()
            expiry = retrieved+timedelta(seconds=60 if status in {"error","rate_limited","disabled","unconfigured","unsupported","not_applicable"} else ttl)
        record = IntelligenceRecord(indicator=value,kind=kind,source=source,status=status,confidence=confidence,
            retrieved_at=retrieved,expires_at=expiry,incident_id=body.incident_id,requested_by=user.id,
            context_json=json.dumps(context,default=lambda d:d.isoformat()))
        db.add(record)
        results.append((record,bool(cached)))
    new_records=[record for record,_ in results if record in db.new]
    if linked_case is not None and new_records:
        from ..services.cases import claim_version
        from ..forensics.timeline import record_event
        claim_version(db,linked_case,expected_version)
        record_event(db,linked_case.id,user.id,"intelligence_linked","Source-attributed intelligence added to the case.",
                     {"indicator":value,"sources":[r.source for r in new_records]})
    db.flush()
    results = [serialize_record(record,cached) for record,cached in results]
    audit(db,user.id,"indicator_enriched",f"kind={kind}; sources={','.join(dict.fromkeys(body.providers))}; incident={body.incident_id}")
    return {"indicator":value,"type":kind,"results":results,"note":CONTEXT_NOTE}
