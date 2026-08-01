import pytest

from app.detector import detect


def test_detects_brute_force_and_sqli():
    logs = "\n".join([f"10.0.0.1 - - [18/Jul/2026:10:00:0{i} +0000] \"POST /login HTTP/1.1\" 401 12" for i in range(5)])
    logs += "\n10.0.0.2 - - [18/Jul/2026:10:01:00 +0000] \"GET /?id=1%20UNION%20SELECT HTTP/1.1\" 400 1"
    titles = {item["title"] for item in detect(logs)}
    assert "Possible brute-force attack" in titles
    assert "SQL injection attempt" in titles


def test_detects_port_scan_without_timestamps():
    logs = "\n".join(
        f"kernel: IN=eth0 SRC=10.0.0.3 DPT={port}" for port in range(20, 30)
    )
    titles = {item["title"] for item in detect(logs)}
    assert "Port Scan detected" in titles


def test_detects_phishing_and_endpoint_signals():
    logs = """phishing credential-harvest link https://evil.example/login source=198.51.100.9
    process=powershell.exe -EncodedCommand SQBFAFgA"""
    titles = {item["title"] for item in detect(logs)}
    assert "Potential credential-phishing message" in titles
    assert "Encoded PowerShell execution" in titles


@pytest.mark.parametrize(("telemetry", "expected_title"), [
    ("GET /?next=http://169.254.169.254/latest/meta-data", "Possible cloud metadata service access"),
    ("GET /?q=${jndi:example}", "Possible command injection attempt"),
    ("GET /shell.php?cmd=redacted", "Possible web shell request"),
    ("process=vssadmin.exe delete shadows", "Potential ransomware recovery-inhibition command"),
    ("process=lsass.exe access denied", "Potential credential-dumping indicator"),
    ("process=schtasks.exe /create", "Potential persistence mechanism"),
    ("process=psexec.exe", "Potential remote service execution"),
    ("dns_tunnel query_length=400", "Possible DNS tunneling indicator"),
    ("large_outbound_transfer bytes_out=100000000", "Possible data exfiltration indicator"),
    ("cloudtrail AssumeRole unauthorized", "Cloud identity access anomaly"),
])
def test_detects_extended_attack_indicators(telemetry, expected_title):
    assert expected_title in {item["title"] for item in detect(telemetry)}
