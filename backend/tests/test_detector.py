import pytest

from app.detector import detect, parse_logs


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


def test_normalizes_suricata_and_sysmon_style_events():
    events = parse_logs('''{"timestamp":"2026-08-20T10:40:12.123456+0000","event_type":"alert","src_ip":"198.51.100.20","dest_ip":"10.0.0.15","dest_port":80}
sysmon timestamp=2026-08-20T10:30:00 source=10.0.0.44 host=WS-07 user=student event=process_create image=powershell.exe -EncodedCommand REDACTED''')
    assert events[0].source == "suricata"
    assert events[0].src_ip == "198.51.100.20"
    assert events[0].dest_port == "80"
    assert events[1].source == "sysmon"
    assert events[1].host == "WS-07"


def test_detects_json_ids_alert_and_firewall_port_scan():
    ids = '{"timestamp":"2026-08-20T10:40:12.123456+0000","event_type":"alert","src_ip":"198.51.100.20","dest_ip":"10.0.0.15","dest_port":80}'
    firewall = "\n".join(f"SRC=198.51.100.10 DST_PORT={port} ACTION=DENY" for port in range(20, 30))
    assert "IDS/IPS alert" in {item["title"] for item in detect(ids)}
    assert "Port Scan detected" in {item["title"] for item in detect(firewall)}


def test_normalizes_linux_and_iso_firewall_timestamps():
    events = parse_logs("Aug 20 10:12:01 server sshd[1]: Failed password for admin from 192.0.2.50\n2026-08-20T10:20:01 SRC=198.51.100.10 DST_PORT=443 ACTION=DENY")
    assert all(event.timestamp is not None for event in events)
