"""Safe, auditable incident-response playbooks.

No network block, account change, or endpoint isolation is performed here.
Those actions need a separately approved integration. Email is the sole
optional external action and remains disabled unless explicitly configured.
"""
import os
import smtplib
from email.message import EmailMessage


def response_steps(severity: str, sources: list[str]) -> list[dict]:
    targets = ", ".join(sources[:3]) or "affected asset or indicator"
    steps = [
        {"action_type": "escalate", "target": "SOC queue", "status": "queued", "detail": "Create an analyst escalation with correlated evidence."},
        {"action_type": "preserve_evidence", "target": targets, "status": "simulated", "detail": "Preserve relevant logs before containment changes."},
    ]
    if severity in {"high", "critical"}:
        steps.insert(1, {"action_type": "contain_indicator", "target": targets, "status": "simulated", "detail": "Requires analyst approval and an approved firewall/EDR connector; no block was made."})
    if severity == "critical":
        steps.insert(2, {"action_type": "isolate_host", "target": "affected endpoint", "status": "simulated", "detail": "Requires analyst approval and an approved EDR connector; no host was isolated."})
    return steps


def email_notification(incident: dict) -> tuple[str, str]:
    """Send a notification only when SMTP is explicitly enabled."""
    if os.getenv("ENABLE_EMAIL_NOTIFICATIONS", "false").lower() != "true":
        return "disabled", "Email integration is disabled (set ENABLE_EMAIL_NOTIFICATIONS=true to enable it)."
    recipient, host, sender = os.getenv("ALERT_EMAIL_TO"), os.getenv("SMTP_HOST"), os.getenv("SMTP_FROM")
    if not all((recipient, host, sender)):
        return "misconfigured", "Set ALERT_EMAIL_TO, SMTP_HOST, and SMTP_FROM before enabling notifications."
    message = EmailMessage()
    message["Subject"] = f"[CyberSentinel][{incident['severity'].upper()}] {incident['title']}"
    message["From"], message["To"] = sender, recipient
    message.set_content(f"Incident #{incident['id']} was created.\n\nSeverity: {incident['severity']}\nSummary: {incident['description']}\n\nValidate evidence before containment.")
    try:
        with smtplib.SMTP(host, int(os.getenv("SMTP_PORT", "587")), timeout=10) as client:
            if os.getenv("SMTP_STARTTLS", "true").lower() == "true":
                client.starttls()
            username, password = os.getenv("SMTP_USERNAME"), os.getenv("SMTP_PASSWORD")
            if username and password:
                client.login(username, password)
            client.send_message(message)
        return "sent", f"Notification sent to {recipient}."
    except (OSError, smtplib.SMTPException) as error:
        return "failed", f"Email could not be sent: {error.__class__.__name__}."
