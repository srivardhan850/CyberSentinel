import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta

APACHE = re.compile(r'(?P<ip>\S+) .*?\[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<path>.*?) HTTP/[^" ]+" (?P<status>\d{3})')
AUTH = re.compile(r"^(?P<time>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})?.*?(?:from\s+)?(?P<ip>(?:\d{1,3}\.){3}\d{1,3}).*(?:Failed password|authentication failure)|(?:Failed password|authentication failure).*?(?:from\s+)?(?P<ip_after>(?:\d{1,3}\.){3}\d{1,3})", re.I)
FIREWALL = re.compile(r"^(?P<time>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})?.*?SRC=(?P<ip>(?:\d{1,3}\.){3}\d{1,3}).*?DPT=(?P<port>\d+)", re.I)

# These are deliberately indicator-level detections. They identify telemetry
# requiring investigation; they do not assert that a compromise occurred.
SUSPICIOUS_RULES = [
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
    ip: str
    text: str
    path: str = ""
    status: int = 0
    timestamp: datetime | None = None
    failed_auth: bool = False
    port: str = ""


def parse_logs(content: str) -> list[Event]:
    events = []
    current_year = datetime.now().year
    for line in content.splitlines():
        match = APACHE.search(line)
        if match:
            timestamp = None
            try:
                timestamp = datetime.strptime(match["time"].split()[0], "%d/%b/%Y:%H:%M:%S")
            except ValueError:
                pass
            events.append(Event(match["ip"], line, match["path"], int(match["status"]), timestamp, int(match["status"]) in (401, 403)))
            continue
            
        match = AUTH.search(line)
        if match:
            timestamp = None
            if match.group("time"):
                try:
                    timestamp = datetime.strptime(f"{current_year} {match.group('time')}", "%Y %b %d %H:%M:%S")
                except ValueError:
                    pass
            ip = match.group("ip") or match.group("ip_after")
            if ip:
                events.append(Event(ip, line, failed_auth=True, timestamp=timestamp))
            continue
            
        match = FIREWALL.search(line)
        if match:
            timestamp = None
            if match.group("time"):
                try:
                    timestamp = datetime.strptime(f"{current_year} {match.group('time')}", "%Y %b %d %H:%M:%S")
                except ValueError:
                    pass
            events.append(Event(match.group("ip"), line, port=match.group("port"), timestamp=timestamp))
            
    return events


def detect(content: str) -> list[dict]:
    events = parse_logs(content)
    findings: list[dict] = []
    
    # Brute force detection (time-windowed: 5 failures in 10 minutes)
    failed_by_ip = defaultdict(list)
    for e in events:
        if e.failed_auth:
            failed_by_ip[e.ip].append(e)
            
    for ip, ip_events in failed_by_ip.items():
        ip_events.sort(key=lambda x: x.timestamp or datetime.min)
        no_time = [e for e in ip_events if not e.timestamp]
        if len(no_time) >= 5:
            findings.append(_finding("Possible brute-force attack", "high", ip, "T1110", "Brute Force", f"{len(no_time)} failed authentication attempts from {ip}."))
            continue
            
        window_start = 0
        for i in range(len(ip_events)):
            if not ip_events[i].timestamp:
                continue
            while window_start < i and ip_events[window_start].timestamp and (ip_events[i].timestamp - ip_events[window_start].timestamp) > timedelta(minutes=10):
                window_start += 1
            if i - window_start + 1 >= 5:
                findings.append(_finding("Possible brute-force attack", "high", ip, "T1110", "Brute Force", f"5+ failed authentication attempts from {ip} within 10 minutes."))
                break
                
    # Port scan detection (time-windowed: 10+ distinct ports in 5 minutes)
    fw_by_ip = defaultdict(list)
    for e in events:
        if e.port:
            fw_by_ip[e.ip].append(e)
            
    for ip, ip_events in fw_by_ip.items():
        ip_events.sort(key=lambda x: x.timestamp or datetime.min)
        no_time = [e for e in ip_events if not e.timestamp]
        if len({e.port for e in no_time}) >= 10:
            findings.append(_finding("Port Scan detected", "medium", ip, "T1046", "Network Service Discovery", f"10+ distinct ports accessed by {ip}."))
            continue
        window_start = 0
        for i in range(len(ip_events)):
            if not ip_events[i].timestamp:
                continue
            while window_start < i and ip_events[window_start].timestamp and (ip_events[i].timestamp - ip_events[window_start].timestamp) > timedelta(minutes=5):
                window_start += 1
            distinct_ports = set(e.port for e in ip_events[window_start:i+1])
            if len(distinct_ports) >= 10:
                findings.append(_finding("Port Scan detected", "medium", ip, "T1046", "Network Service Discovery", f"10+ distinct ports accessed by {ip} within 5 minutes."))
                break

    checks = [
        (r"(?i)(union(?:%20|\s)+select|or(?:%20|\s)+1=1|drop(?:%20|\s)+table)", "SQL injection attempt", "high", "T1190", "Exploit Public-Facing Application"),
        (r"(?i)(<script|%3cscript|onerror=|javascript:)", "Cross-site scripting attempt", "medium", "T1059.007", "JavaScript"),
        (r"(?i)(\.\./|%2e%2e%2f|%252e%252e)", "Directory traversal attempt", "high", "T1190", "Exploit Public-Facing Application"),
    ]
    seen = set()
    for event in events:
        for pattern, title, severity, mitre_id, mitre_name in checks:
            if re.search(pattern, event.path) and (title, event.ip, event.path) not in seen:
                seen.add((title, event.ip, event.path))
                findings.append(_finding(title, severity, event.ip, mitre_id, mitre_name, event.text))
    # Endpoint and mail-gateway telemetry is frequently unstructured. These
    # narrow rules provide leads, not a claim that malware was confirmed.
    for line in content.splitlines():
        source = _ip_from_text(line)
        for pattern, title, severity, mitre_id, mitre_name in SUSPICIOUS_RULES:
            key = (title, source, line[:200])
            if re.search(pattern, line) and key not in seen:
                seen.add(key)
                findings.append(_finding(title, severity, source, mitre_id, mitre_name, line))
    return findings


def _finding(title, severity, ip, mitre_id, mitre_name, evidence):
    return {"title": title, "severity": severity, "source_ip": ip, "mitre_id": mitre_id, "mitre_name": mitre_name, "evidence": evidence[:1000]}


def _ip_from_text(text: str) -> str | None:
    match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)
    return match.group(0) if match else None
