"""Normalize the existing Linux authentication format; no remote host access."""
import re


def normalize_auth(line,match,current_year):
    from ..detection.rule_engine import Event,_parse_time
    syslog_time=re.match(r"[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}",line)
    timestamp=_parse_time(f"{current_year} {syslog_time.group(0)}") if syslog_time else None
    ip=match.group("ip") or match.group("ip_after")
    return Event("linux_auth",line,timestamp,ip,failed_auth=True,action="login_failed") if ip else None
