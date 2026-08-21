import json
import re
from datetime import datetime
from urllib.parse import unquote

APACHE = re.compile(r'(?P<ip>\S+) .*?\[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>.*?) HTTP/[^" ]+" (?P<status>\d{3})')
KEY_VALUE = re.compile(r'(?P<key>[A-Z_]+)=(?P<value>[^\s]+)')


def _timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=None)
        except ValueError:
            continue
    return None


def _event(source_type, event_type, action, raw_message, *, timestamp=None, **values):
    return {
        "timestamp": timestamp,
        "source_type": source_type,
        "event_type": event_type,
        "action": action,
        "source_ip": values.get("source_ip"),
        "destination_ip": values.get("destination_ip"),
        "source_port": values.get("source_port"),
        "destination_port": values.get("destination_port"),
        "username": values.get("username"),
        "hostname": values.get("hostname"),
        "indicator": values.get("indicator"),
        "raw_message": raw_message[:4000],
    }


def parse_events(content: str, source_type: str = "auto") -> list[dict]:
    events = []
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue
        parsed = _parse_json(line, source_type)
        if parsed:
            events.append(parsed)
            continue
        match = APACHE.search(line)
        if match:
            path = unquote(match["path"])
            events.append(_event("web", "http", "request", line, timestamp=_timestamp(match["time"]), source_ip=match["ip"], indicator=path))
            continue
        fields = {item["key"]: item["value"] for item in KEY_VALUE.finditer(line)}
        ip = fields.get("SRC") or fields.get("SRC_IP") or fields.get("SOURCE_IP")
        if ip:
            action = "connection_denied" if fields.get("ACTION", "").upper() in {"DENY", "DROP", "REJECT"} else "connection_allowed"
            events.append(_event(source_type if source_type != "auto" else "firewall", "network", action, line, source_ip=ip, destination_ip=fields.get("DST") or fields.get("DST_IP"), destination_port=fields.get("DPT") or fields.get("DST_PORT"), indicator=fields.get("DPT") or fields.get("DST_PORT")))
            continue
        if re.search(r"failed password|authentication failure|login_failed", line, re.I):
            ip_match = re.search(r"(?:from|SRC_IP=)\s*(\d{1,3}(?:\.\d{1,3}){3})", line, re.I)
            user_match = re.search(r"for (?:invalid user )?(\S+)", line, re.I)
            events.append(_event("linux_auth", "authentication", "login_failed", line, source_ip=ip_match.group(1) if ip_match else None, username=user_match.group(1) if user_match else None))
            continue
        events.append(_event(source_type if source_type != "auto" else "generic", "unknown", "observed", line))
    return events


def _parse_json(line: str, source_type: str) -> dict | None:
    try:
        value = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(value, dict):
        return None
    event_source = source_type if source_type != "auto" else ("suricata" if "event_type" in value and "src_ip" in value else "json")
    event_type = value.get("event_type", "event")
    alert = value.get("alert") or {}
    action = value.get("action") or alert.get("signature") or value.get("eventName") or "observed"
    return _event(event_source, event_type, action, line, timestamp=_timestamp(value.get("timestamp") or value.get("eventTime")), source_ip=value.get("src_ip") or value.get("sourceIPAddress") or value.get("source_ip"), destination_ip=value.get("dest_ip") or value.get("destination_ip"), source_port=value.get("src_port"), destination_port=value.get("dest_port"), username=(value.get("user") or {}).get("name") if isinstance(value.get("user"), dict) else (value.get("username") or (value.get("userIdentity") or {}).get("userName")), hostname=value.get("hostname"), indicator=alert.get("signature") or value.get("query") or value.get("eventName"))
