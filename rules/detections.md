# Detection rules

Additional endpoint and mail-gateway rules:

- Encoded PowerShell execution: T1059.001 (PowerShell).
- Signed-binary proxy execution: T1218 (System Binary Proxy Execution).
- Credential-phishing link: T1566.002 (Spearphishing Link).
- High-risk phishing attachment: T1566.001 (Spearphishing Attachment).

| Detection | Rule | MITRE ATT&CK |
| --- | --- | --- |
| Brute force | 5+ failed auth events from an IP in 10 minutes | T1110 — Brute Force |
| Port scan | 10+ distinct destination ports from an IP in 5 minutes | T1046 — Network Service Discovery |
| SQL injection | Query text matches common SQLi tokens | T1190 — Exploit Public-Facing Application |
| XSS | Query text contains script/event-handler patterns | T1059.007 — JavaScript |
| Directory traversal | URL contains `../` or encoded equivalent | T1190 — Exploit Public-Facing Application |
