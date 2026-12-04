import json
from datetime import timezone
from fastapi import HTTPException
from sqlalchemy import select,union_all,literal,cast,String,JSON,case,func,type_coerce
from ..models import CollectedEvent,NormalizedLogEvent
from ..schemas.events import EVENT_ACTIONS


def utc(value):
    if value is None:return None
    if value.tzinfo is None:raise HTTPException(422,"Time filters require a UTC offset.")
    return value.astimezone(timezone.utc).replace(tzinfo=None)


def event_union(dialect="sqlite"):
    data=type_coerce(CollectedEvent.raw_json,JSON) if dialect=="sqlite" else cast(CollectedEvent.raw_json,JSON)
    return union_all(
        select((literal("windows:")+cast(CollectedEvent.id,String)).label("event_key"),CollectedEvent.id.label("row_id"),literal("windows_security").label("source"),
            literal("windows_collector").label("origin"),CollectedEvent.host,CollectedEvent.event_id,CollectedEvent.event_time,CollectedEvent.received_at,
            data["data"]["IpAddress"].as_string().label("source_ip"),case(EVENT_ACTIONS,value=CollectedEvent.event_id,else_="unknown").label("action"),
            func.coalesce(data["data"]["TargetUserName"].as_string(),data["data"]["SubjectUserName"].as_string()).label("username"),
            CollectedEvent.raw_json.label("raw_text"),CollectedEvent.raw_json.label("normalized_json")),
        select((literal("log:")+cast(NormalizedLogEvent.id,String)).label("event_key"),NormalizedLogEvent.id.label("row_id"),NormalizedLogEvent.source,
            NormalizedLogEvent.origin,NormalizedLogEvent.host,NormalizedLogEvent.event_id,NormalizedLogEvent.event_time,NormalizedLogEvent.received_at,
            NormalizedLogEvent.source_ip,NormalizedLogEvent.action,NormalizedLogEvent.username,NormalizedLogEvent.raw_text,NormalizedLogEvent.normalized_json)).subquery()


def search(db,limit=50,offset=0,q=None,source=None,host=None,event_id=None,start=None,end=None):
    events=event_union(db.get_bind().dialect.name);query=select(events)
    if q:
        escaped=q.replace("\\","\\\\").replace("%","\\%").replace("_","\\_")
        query=query.where(events.c.raw_text.ilike("%"+escaped+"%",escape="\\"))
    if source:query=query.where(events.c.source==source)
    if host:query=query.where(func.lower(events.c.host)==host.lower())
    if event_id is not None:query=query.where(events.c.event_id==event_id)
    lower,upper=utc(start),utc(end)
    if lower and upper and lower>upper:raise HTTPException(422,"Start time must precede end time.")
    if lower:query=query.where(events.c.event_time>=lower)
    if upper:query=query.where(events.c.event_time<=upper)
    total=db.scalar(select(func.count()).select_from(query.subquery()))
    rows=db.execute(query.order_by(events.c.received_at.desc(),events.c.event_key.desc()).offset(offset).limit(limit)).mappings().all()
    items=[]
    for row in rows:
        normalized=json.loads(row["normalized_json"])
        wire=normalized if row["origin"]=="windows_collector" else {}
        items.append({**wire,"id":row["row_id"] if row["origin"]=="windows_collector" else row["event_key"],"event_key":row["event_key"],
            "source":row["source"],"origin":row["origin"],"host":row["host"],"event_id":row["event_id"],
            "timestamp":row["event_time"].isoformat()+"Z" if row["event_time"] else None,"received_at":row["received_at"],
            "source_ip":row["source_ip"],"action":row["action"],"user":row["username"],"raw":row["raw_text"],"normalized":normalized})
    return {"items":items,"total":total,"limit":limit,"offset":offset}
