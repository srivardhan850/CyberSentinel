"""Deterministic, inert labeled log windows for pipeline evaluation only.

No live payloads are used and no events are collected by this generator.
Run from the repository root: python datasets/generate_synthetic.py
"""
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path


FAMILIES = [
    ("normal_logons", 0, 4624, {}),
    ("mistyped_password", 0, 4625, {}),
    ("desktop_editor", 0, 4688, {"NewProcessName":"C:\\Windows\\notepad.exe", "CommandLine":"notepad.exe notes.txt"}),
    ("desktop_shell", 0, 4688, {"NewProcessName":"C:\\Windows\\explorer.exe", "CommandLine":"explorer.exe"}),
    ("approved_account", 0, 4720, {"ChangeTicket":"approved classroom provisioning"}),
    ("approved_task", 0, 4698, {"TaskName":"LabBackup", "TaskContent":"signed backup task maintenance"}),
    ("normal_firewall", 0, None, "firewall"),
    ("normal_web", 0, None, "web"),
    ("normal_backup", 0, None, "outbound"),
    ("night_shift_logon", 0, 4624, {"Shift":"night"}),
    ("maintenance_script", 0, 4688, {"CommandLine":"powershell.exe -File inventory.ps1"}),
    ("service_start", 0, 4688, {"CommandLine":"svchost.exe -k netsvcs"}),
    ("failed_login_burst", 1, 4625, {}),
    ("encoded_script", 1, 4688, {"CommandLine":"powershell.exe -EncodedCommand REDACTED"}),
    ("audit_clear", 1, 1102, {}),
    ("credential_indicator", 1, 4688, {"CommandLine":"lsass.exe access denied"}),
    ("recovery_inhibition", 1, 4688, {"CommandLine":"vssadmin.exe delete shadows [synthetic]"}),
    ("remote_service", 1, 4688, {"CommandLine":"psexec.exe [synthetic marker]"}),
    ("task_indicator", 1, 4698, {"TaskContent":"schtasks.exe /create [synthetic marker]"}),
    ("proxy_execution", 1, 4688, {"CommandLine":"mshta.exe [synthetic marker]"}),
    ("outbound_anomaly", 1, None, "outbound"),
    ("port_sweep", 1, None, "firewall"),
    ("web_sqli", 1, None, "web"),
    ("web_xss", 1, None, "web"),
]


def generate():
    rng = random.Random(42)
    rows = []
    for family, label, event_id, fields in FAMILIES:
        for index in range(12):
            # Overlapping counts/hours prevent trivial separation by label construction.
            count = rng.randint(1, 8)
            if family == "mistyped_password": count = rng.randint(1, 3)
            if family == "normal_logons": count = rng.randint(12, 30)
            if family == "failed_login_burst": count = rng.randint(6, 18)
            if family == "port_sweep": count = rng.randint(12, 24)
            hour = rng.randint(0, 23)
            if family == "night_shift_logon": hour = rng.randint(0, 5)
            timestamp = datetime(2026, 1, 2+index, hour, tzinfo=timezone.utc)
            ip = f"192.0.2.{index+10}"
            lines = []
            for n in range(count):
                time = timestamp + timedelta(seconds=n*5)
                if event_id:
                    data = {"IpAddress":ip, "TargetUserName":f"lab_user_{index}", **fields}
                    lines.append(json.dumps({"source":"windows_security", "event_id":event_id, "record_id":index*100+n+1,
                                             "timestamp":time.isoformat(), "host":f"lab-{index}", "data":data}, separators=(",", ":")))
                elif fields == "firewall":
                    port = 8000+n if label else 443
                    lines.append(f"{time.isoformat()} lab firewall SRC={ip} DST=198.51.100.10 DPT={port}")
                elif fields == "outbound":
                    # Authorized large backups deliberately challenge volume-only rules.
                    volume = rng.randint(20_000_000, 80_000_000) if label else rng.randint(5_000_000, 50_000_000)
                    activity = "unapproved_transfer" if label else "approved_backup"
                    lines.append(f"network timestamp={time.isoformat()} src_ip={ip} bytes_out={volume} action={activity}")
                else:
                    path = "/?q=union%20select" if family == "web_sqli" else "/?q=%3cscript" if family == "web_xss" else "/health"
                    lines.append(f'{ip} - - [{time.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {path} HTTP/1.1" 200 123')
            rows.append({"id":f"{family}-{index:02d}", "group":family, "label":label,
                         "provenance":"synthetic hand-labeled classroom scenarios", "content":"\n".join(lines)})
    return rows


if __name__ == "__main__":
    path = Path(__file__).with_name("synthetic_windows.jsonl")
    path.write_text("".join(json.dumps(row)+"\n" for row in generate()), encoding="utf-8")
    print(f"Wrote {path.name}: 288 synthetic windows in 24 scenario families.")
