"""Reference association history; no claim of physical or original-file custody."""
from sqlalchemy import select
from ..models import CaseEvent


def reference_history(db,incident_id):
    return db.scalars(select(CaseEvent).where(CaseEvent.incident_id==incident_id,CaseEvent.event_type=="evidence_linked")
                       .order_by(CaseEvent.id)).all()
