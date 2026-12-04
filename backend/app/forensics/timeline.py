"""Append-only case activity, with explicit pagination."""
import json
from sqlalchemy import select
from ..models import CaseEvent


def record_event(db,incident_id,actor_id,event_type,detail,data=None):
    event=CaseEvent(incident_id=incident_id,actor_id=actor_id,event_type=event_type,detail=detail,
                    data_json=json.dumps(data or {},default=str))
    db.add(event)
    return event


def timeline(db,incident,offset=0,limit=200):
    rows=db.scalars(select(CaseEvent).where(CaseEvent.incident_id==incident.id).order_by(CaseEvent.created_at,CaseEvent.id)
                    .offset(offset).limit(limit)).all()
    return [{"id":row.id,"actor_id":row.actor_id,"type":row.event_type,"detail":row.detail,
             "data":json.loads(row.data_json),"created_at":row.created_at} for row in rows]
