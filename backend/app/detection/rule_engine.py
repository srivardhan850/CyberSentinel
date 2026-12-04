"""Parse safe lab telemetry into a small, source-neutral event model.

This module supports representative formats only.  It deliberately does not
claim to be a complete EVTX, Syslog, or Suricata parser.
"""
import json
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from ..schemas.events import EVENT_ACTIONS
from ..collectors.linux import normalize_auth
from ..collectors.suricata import normalize_event

APACHE = re.compile(r'(?P<ip>\S+) .*?\[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>.*?) HTTP/[^" ]+" (?P<status>\d{3})')
AUTH = re.compile(r"^(?P<time>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})?.*?(?:from\s+)?(?P<ip>(?:\d{1,3}\.){3}\d{1,3}).*(?:Failed password|authentication failure)|(?:Failed password|authentication failure).*?(?:from\s+)?(?P<ip_after>(?:\d{1,3}\.){3}\d{1,3})", re.I)
FIREWALL = re.compile(r"^(?P<time>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})?.*?SRC=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}).*?(?:DPT|DST_PORT)=(?P<port>\d+)", re.I)
KEY_VALUE = re.compile(r"(?P<key>[A-Za-z_]+)=(?P<value>\"[^\"]*\"|\S+)")

SUSPICIOUS_RULES = [
    (r'(?i)"event_type"\s*:\s*"alert"', "IDS/IPS alert", "high", "T1190", "Exploit Public-Facing Application"),
    (r"(?i)(powershell(?:\.exe)?[^\n]*(?:-enc(?:odedcommand)?\s+|frombase64string))", "Encoded PowerShell execution", "high", "T1059.001", "PowerShell"),
    (r"(?i)\b(?:mshta|regsvr32|rundll32)\.exe\b", "Suspicious signed-binary proxy execution", "high", "T1218", "System Binary Proxy Execution"),
    (r"(?i)(?:phish(?:ing)?|credential[- ]?harvest|password[- ]?reset).*(?:https?://|link)", "Potential credential-phishing message", "high", "T1566.002", "Spearphishing Link"),
    (r"(?i)(?:attachment|filename)=?[^\s]+\.(?:html?|hta|iso|img|lnk)\b", "Potential phishing attachment", "high", "T1566.001", "Spearphishing Attachment"),
    (r"(?i)(?:/latest/meta-data|169\.254\.169\.254|metadata\.google\.internal)", "Possible cloud metadata service access", "high", "T1552.005", "Cloud Instance Metadata API"),
    (r"(?i)(?:\$\{jndi:|/bin/(?:sh|bash)\s+-c|;\s*(?:curl|wget)\b|\|\s*(?:curl|wget)\b)", "Possible command injection attempt", "high", "T1059", "Command and Scripting Interpreter"),
    (r"(?i)(?:/shell\.php|/cmd\.aspx|(?:cmd|exec|system)=)", "Possible web shell request", "high", "T1505.003", "Web Shell"),
    (r"(?i)\b(?:vssadmin|wbadmin)\.exe\b.*(?:delete|shadows|catalog)", "Potential ransomware recovery-inhibition command", "critical", "T1490", "Inhibit System Recovery"),
    (r"(?i)(?:lsass\.exe.*(?:read|access)|mimikatz|sekurlsa)", "Potential credential-dumping indicator", "critical", "T1003", "OS Credential Dumping"),
    (r"(?i)(?:schtasks(?:\.exe)?\s+/create|new-scheduledtask|\\currentversion\\run)", "Potential persistence mechanism", "high", "T1053.005", "Scheduled Task/Job"),
    (r"(?i)(?:psexec(?:\.exe)?|winrs(?:\.exe)?|invoke-command)\b", "Potential remote service execution", "high", "T1021", "Remote Services"),
    (r"(?i)(?:dns_tunnel|very_long_dns_query|query_length=(?:[1-9]\d{2,}|[1-9]\d{3,}))", "Possible DNS tunneling indicator", "medium", "T1071.004", "DNS"),
    (r"(?i)(?:bytes_out=(?:[1-9]\d{7,}|[1-9]\d{8,})|large_outbound_transfer)", "Possible data exfiltration indicator", "high", "T1041", "Exfiltration Over C2 Channel"),
    (r"(?i)(?:assumerole.*(?:denied|unauthorized)|imds.*token.*fail|cloudtrail.*consolelogin.*fail)", "Cloud identity access anomaly", "medium", "T1078.004", "Cloud Accounts"),
]


@dataclass
class Event:
    """Normalized evidence used by every detector, independent of log source."""
    source: str
    text: str
    timestamp: datetime | None = None
    src_ip: str | None = None
    dest_ip: str | None = None
    dest_port: str | None = None
    user: str | None = None
    host: str | None = None
    action: str | None = None
    path: str = ""
    status: int = 0
    failed_auth: bool = False
    event_id: int | None = None


def _parse_time(value: str | None) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    value = value.strip('"')
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc).replace(tzinfo=None) if parsed.tzinfo else parsed
    except ValueError:
        pass
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S", "%d/%b/%Y:%H:%M:%S", "%Y %b %d %H:%M:%S"):
        try:
            return datetime.strptime(value, fmt).replace(tzinfo=None)
        except ValueError:
            pass
    return None


def _values(line: str) -> dict[str, str]:
    return {match["key"].lower(): match["value"].strip('"') for match in KEY_VALUE.finditer(line)}


def parse_logs(content: str) -> list[Event]:
    events: list[Event] = []
    current_year = datetime.now().year
    for line in content.splitlines():
        if not line or line.startswith("#"):
            continue
        try:
            data = json.loads(line)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict) and data.get("source") == "windows_security" and isinstance(data.get("event_id"), int) and data["event_id"] in EVENT_ACTIONS:
            raw_fields = data.get("data")
            fields = {k: v for k, v in raw_fields.items() if isinstance(v, str)} if isinstance(raw_fields, dict) else {}
            event_id = data["event_id"]
            events.append(Event("windows_security", line, _parse_time(data.get("timestamp")),
                                src_ip=fields.get("IpAddress") if fields.get("IpAddress") not in (None, "-", "::1") else None,
                                user=fields.get("TargetUserName") or fields.get("SubjectUserName"),
                                host=data.get("host") if isinstance(data.get("host"), str) else None, action=EVENT_ACTIONS[event_id], failed_auth=event_id == 4625,
                                event_id=event_id))
            continue
        if isinstance(data, dict) and data.get("event_type"):
            events.append(normalize_event(data,line))
            continue

        match = APACHE.search(line)
        if match:
            events.append(Event("web", line, _parse_time(match["time"].split()[0]), match["ip"], path=match["path"], status=int(match["status"]), action=match["method"], failed_auth=int(match["status"]) in (401, 403)))
            continue
        match = AUTH.search(line)
        if match:
            event = normalize_auth(line,match,current_year)
            if event:
                events.append(event)
            continue
        match = FIREWALL.search(line)
        if match:
            iso_time = re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{4})?", line)
            timestamp = _parse_time(f"{current_year} {match.group('time')}") if match.group("time") else _parse_time(iso_time.group(0) if iso_time else None)
            events.append(Event("firewall", line, timestamp, match["ip"], dest_port=match["port"], action="network_connection"))
            continue

        values = _values(line)
        source = line.split(maxsplit=1)[0].lower() if line.split() else "unknown"
        ip = values.get("src_ip") or values.get("source") or values.get("src") or _ip_from_text(line)
        events.append(Event(source, line, _parse_time(values.get("timestamp")), ip, values.get("dest_ip") or values.get("dst_ip"), values.get("dest_port") or values.get("dpt"), values.get("user") or values.get("username"), values.get("host"), values.get("action") or values.get("event"), values.get("path") or values.get("query") or values.get("url") or ""))
    return events


def detect(content: str) -> list[dict]:
    events = parse_logs(content)
    findings: list[dict] = []
    failed_by_ip: dict[str, list[Event]] = defaultdict(list)
    ports_by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.failed_auth and event.src_ip:
            failed_by_ip[event.src_ip].append(event)
        if event.dest_port and event.src_ip:
            ports_by_ip[event.src_ip].append(event)

    for ip, ip_events in failed_by_ip.items():
        if _threshold_in_window(ip_events, 5, 10):
            findings.append(_finding("Possible brute-force attack", "high", ip, "T1110", "Brute Force", "5+ failed authentication attempts from the same source within 10 minutes."))
    for ip, ip_events in ports_by_ip.items():
        if _distinct_ports_in_window(ip_events, 10, 5):
            findings.append(_finding("Port Scan detected", "medium", ip, "T1046", "Network Service Scanning", "10+ distinct destination ports accessed by the same source within 5 minutes."))

    checks = [
        (r"(?i)(union(?:%20|\s)+select|or(?:%20|\s)+1=1|drop(?:%20|\s)+table)", "SQL injection attempt", "high", "T1190", "Exploit Public-Facing Application"),
        (r"(?i)(<script|%3cscript|onerror=|javascript:)", "Cross-site scripting attempt", "medium", "T1059.007", "JavaScript"),
        (r"(?i)(\.\./|%2e%2e%2f|%252e%252e)", "Directory traversal attempt", "high", "T1190", "Exploit Public-Facing Application"),
    ]
    seen = set()
    for event in events:
        if event.event_id == 1102:
            findings.append(_finding("Windows Security audit log cleared", "high", event.src_ip, "T1070.001", "Clear Windows Event Logs", event.text))
        for pattern, title, severity, mitre_id, mitre_name in checks:
            if re.search(pattern, event.path) and (title, event.src_ip, event.path) not in seen:
                seen.add((title, event.src_ip, event.path))
                findings.append(_finding(title, severity, event.src_ip, mitre_id, mitre_name, event.text))
        for pattern, title, severity, mitre_id, mitre_name in SUSPICIOUS_RULES:
            key = (title, event.src_ip, event.text[:200])
            if re.search(pattern, event.text) and key not in seen:
                seen.add(key)
                findings.append(_finding(title, severity, event.src_ip, mitre_id, mitre_name, event.text))
    return findings


def _threshold_in_window(events: list[Event], threshold: int, minutes: int) -> bool:
    timed = sorted((event for event in events if event.timestamp), key=lambda event: event.timestamp)
    if len(events) - len(timed) >= threshold:
        return True
    start = 0
    for index, event in enumerate(timed):
        while start < index and event.timestamp - timed[start].timestamp > timedelta(minutes=minutes):
            start += 1
        if index - start + 1 >= threshold:
            return True
    return False


def _distinct_ports_in_window(events: list[Event], threshold: int, minutes: int) -> bool:
    untimed = {event.dest_port for event in events if not event.timestamp}
    if len(untimed) >= threshold:
        return True
    timed = sorted((event for event in events if event.timestamp), key=lambda event: event.timestamp)
    start = 0
    for index, event in enumerate(timed):
        while start < index and event.timestamp - timed[start].timestamp > timedelta(minutes=minutes):
            start += 1
        if len({item.dest_port for item in timed[start:index + 1]}) >= threshold:
            return True
    return False


def _finding(title: str, severity: str, ip: str | None, mitre_id: str, mitre_name: str, evidence: str) -> dict:
    return {"title": title, "severity": severity, "source_ip": ip, "mitre_id": mitre_id, "mitre_name": mitre_name, "evidence": evidence[:1000]}


def _ip_from_text(text: str) -> str | None:
    match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    return match.group(0) if match else None
