# Detection rules

## Core rules

| Detection | Rule | MITRE ATT&CK |
| --- | --- | --- |
| Brute force | 5+ failed authentication events from a source IP in 10 minutes | T1110 - Brute Force |
| Port scan | 10+ distinct destination ports from a source IP in 5 minutes | T1046 - Network Service Scanning |
| SQL injection | Request path matches common SQL injection tokens | T1190 - Exploit Public-Facing Application |
| XSS | Request path contains script or event-handler patterns | T1059.007 - JavaScript |
| Directory traversal | Request path contains `../` or encoded equivalent | T1190 - Exploit Public-Facing Application |
| IDS/IPS alert | Suricata EVE JSON contains `event_type: alert` | T1190 - Exploit Public-Facing Application |

## Additional indicator rules

- Encoded PowerShell execution: T1059.001 (PowerShell)
- Signed-binary proxy execution: T1218 (System Binary Proxy Execution)
- Credential-phishing link: T1566.002 (Spearphishing Link)
- High-risk phishing attachment: T1566.001 (Spearphishing Attachment)

## Supported lab sources

- Apache/Nginx-style web logs (`demo.log`)
- Linux SSH authentication logs (`linux_auth.log`)
- Firewall key/value logs (`firewall.log`)
- Sysmon-style endpoint telemetry (`sysmon.log`)
- Suricata EVE JSON alerts (`suricata_eve.json`)

Every parser converts source input into an internal event shape: timestamp,
source, source/destination IP, destination port, user, host, action, path, and
original evidence text. The current database retains finding evidence and source
IP; persisting every normalized field is the next schema migration.
