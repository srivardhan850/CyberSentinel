import smtplib

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Incident, Playbook, ResponseAction
from .notifications import send_incident_notification

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_PLAYBOOKS = (
    ("Block suspicious source", "block_ip", "high"),
    ("Disable compromised account", "disable_account", "critical"),
    ("Isolate affected host", "isolate_host", "critical"),
    ("Notify SOC analyst", "notify_analyst", "high"),
)


def ensure_default_playbooks(db: Session):
    existing = {item.name for item in db.scalars(select(Playbook)).all()}
    for name, action_type, min_severity in DEFAULT_PLAYBOOKS:
        if name not in existing:
            db.add(Playbook(name=name, action_type=action_type, min_severity=min_severity, enabled=True, requires_approval=True))
    db.commit()


def execute_playbooks(db: Session, incident: Incident) -> list[dict]:
    playbooks = db.scalars(select(Playbook).where(Playbook.enabled)).all()
    targets = {
        "block_ip": incident.description,
        "disable_account": "affected account from incident evidence",
        "isolate_host": "affected host from incident evidence",
        "notify_analyst": "SOC_ALERT_EMAIL or configured SOC channel",
    }
    actions = []
    for playbook in playbooks:
        if SEVERITY_RANK.get(incident.severity, 1) < SEVERITY_RANK.get(playbook.min_severity, 3):
            continue
        status = "awaiting_approval" if playbook.requires_approval else "simulated"
        action = ResponseAction(incident_id=incident.id, action_type=playbook.action_type, target=targets[playbook.action_type], status=status, detail="No external system was changed. Approve and connect an integration before production use.")
        db.add(action)
        actions.append(action)
    db.commit()
    for action in actions:
        db.refresh(action)
    return [{column.name: getattr(action, column.name) for column in action.__table__.columns} for action in actions]


def notify_incident(incident: dict, actions: list[dict]) -> dict:
    try:
        return send_incident_notification(incident, actions)
    except (OSError, smtplib.SMTPException) as error:
        return {"status": "failed", "reason": str(error)}
