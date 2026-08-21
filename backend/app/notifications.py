import os
import smtplib
from email.message import EmailMessage


def send_incident_notification(incident: dict, actions: list[dict]) -> dict:
    recipient = os.getenv("SOC_ALERT_EMAIL")
    host = os.getenv("SMTP_HOST")
    if not recipient or not host:
        return {"status": "skipped", "reason": "SMTP_HOST and SOC_ALERT_EMAIL are not configured."}
    message = EmailMessage()
    message["Subject"] = f"[{incident['severity'].upper()}] CyberSentinel incident {incident['id']}"
    message["From"] = os.getenv("SMTP_FROM", os.getenv("SMTP_USERNAME", "cybersentinel@localhost"))
    message["To"] = recipient
    message.set_content("\n".join([
        f"Incident: {incident['title']}",
        f"Severity: {incident['severity']}",
        f"Description: {incident['description']}",
        "",
        "Response actions:",
        *[f"- {item['action_type']}: {item['target']} ({item['status']})" for item in actions],
    ]))
    port = int(os.getenv("SMTP_PORT", "587"))
    with smtplib.SMTP(host, port, timeout=10) as client:
        client.starttls()
        username = os.getenv("SMTP_USERNAME")
        if username:
            client.login(username, os.getenv("SMTP_PASSWORD", ""))
        client.send_message(message)
    return {"status": "sent", "recipient": recipient}
