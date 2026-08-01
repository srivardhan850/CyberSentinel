# CyberSentinel AI

CyberSentinel AI is an open-source, defensive-security learning lab. It brings together log detection, safe static file triage, explainable findings, basic incident correlation, and PDF reporting in a small FastAPI and React application.

It is designed for local labs, classrooms, and demonstrations. It is **not** a production SIEM, EDR, malware sandbox, or incident-response platform.

> Safety: uploaded files are never executed. The response actions shown by the application are simulations only. Do not expose this MVP to the public internet.

## Features

- Analyse Apache/Nginx-style web logs, Linux authentication logs, and firewall logs.
- Detect heuristic indicators of brute force, port scanning, SQL injection, XSS, and directory traversal.
- Display findings with evidence, severity, plain-English explanations, and MITRE ATT&CK mappings.
- Perform static file triage: filename, SHA-256/MD5 identifiers, size, entropy, and a transparent heuristic risk score.
- Correlate findings into a possible attack chain, create a simulated incident, and download a PDF report.
- Provide local-only indicator context and live dashboard updates through WebSocket.

## Important limitations

This MVP intentionally has meaningful limitations. Treat every result as an analyst lead, not a verdict.

| Area | Current behavior | Before production use |
| --- | --- | --- |
| Authentication | No login, roles, or tenant separation | Add SSO/OIDC, RBAC, audit logs, and rate limiting. |
| Detection quality | Small regex rule set and fixed thresholds | Add versioned rules, allowlists, tuning, false-positive tests, and Sigma/YARA adapters. |
| File triage | Metadata and entropy only; no execution or external lookup | Use an isolated, disposable sandbox with approval and restricted egress. |
| Threat intelligence | Local heuristic only | Integrate approved feeds, preserve provenance, cache safely, and require analyst validation. |
| Storage | SQLite-oriented development setup and no retention policy | Use managed PostgreSQL, encrypted backups, schema migrations, retention/deletion controls, and monitoring. |
| Deployment | Development dashboard server and no TLS | Build static assets, terminate TLS behind an identity-aware proxy, set restrictive CORS, and manage secrets outside Compose files. |
| Testing | Detector unit tests only | Add API, frontend, security, load, and end-to-end tests in CI. |

Read [docs/SAFETY.md](docs/SAFETY.md) before adding any dynamic analysis or response integration.

## Architecture

```text
React dashboard  -->  FastAPI API  -->  SQLite (development)
                           |
                 heuristic detection and static triage
                           |
              findings --> correlation --> incident report
```

## Quick start with Docker

Prerequisite: Docker Desktop with Docker Compose installed and running.

```bash
docker compose up --build
```

Then open:

- Dashboard: `http://localhost:5173`
- API documentation: `http://localhost:8000/docs`
- Health check: `http://localhost:8000/health`

Stop the lab with `docker compose down`. Add the optional Redis and MinIO lab services with:

```bash
docker compose --profile lab-services up --build
```

The MinIO credentials in `docker-compose.yml` are demonstration values only; change them before any shared deployment.

## Local development

Prerequisites: Python 3.10+ and Node.js 20+ (Node 24 is used by the current web container).

Start the API in one terminal:

```powershell
python -m venv backend\.venv
backend\.venv\Scripts\Activate.ps1
pip install -r backend\requirements.txt
uvicorn app.main:app --app-dir backend --reload
```

Start the dashboard in a second terminal:

```powershell
cd frontend
npm ci
npm run dev
```

The dashboard expects the API at `http://127.0.0.1:8000`. To use another endpoint, set `VITE_API_URL` before starting Vite.

## Verify the project

Run backend tests from the repository root:

```powershell
python -m pytest
```

Build the frontend for a production-style asset check:

```powershell
cd frontend
npm run build
```

## API workflow

1. Send text to `POST /api/logs/analyze`, or upload a `.log`, `.txt`, or `.json` file to `POST /api/logs/upload`.
2. Review `GET /api/dashboard/overview` and `GET /api/findings`.
3. Upload a file to `POST /api/files/analyze`; it is inspected statically and never executed.
4. Correlate evidence with `POST /api/incidents/correlate` and download an incident report when appropriate.

Sample log data is available in [sample_logs/demo.log](sample_logs/demo.log). Detection thresholds and mappings are documented in [rules/detections.md](rules/detections.md).

## Project layout

- `backend/` — FastAPI service, SQLAlchemy models, detections, and tests
- `frontend/` — React/Vite dashboard
- `rules/` — documented detection thresholds and ATT&CK mappings
- `sample_logs/` — safe demonstration data
- `docs/` — safety guidance
- `docker/` — container definitions

## SOC automation additions

CyberSentinel now also recognizes explainable endpoint and mail-gateway signals: encoded PowerShell, suspicious signed-binary proxy execution, credential-phishing links, and high-risk phishing attachments. It records an auditable playbook whenever an incident is opened, including escalation, evidence preservation, and simulated containment steps. The dashboard includes an observed MITRE ATT&CK heatmap.

Email alerts are optional. To enable them, provide `ENABLE_EMAIL_NOTIFICATIONS=true`, `ALERT_EMAIL_TO`, `SMTP_HOST`, and `SMTP_FROM` (plus SMTP authentication settings if required). Keep credentials in your secret manager or local environment, never in this repository. Network blocks, account disablement, and host isolation stay simulated until you build and approve separate firewall/EDR/identity adapters.

## Sample attack telemetry

Use `sample_logs/demo.log` for the original web, authentication, and firewall examples. Use `sample_logs/advanced_attack_scenarios.log` for safe synthetic examples of phishing, endpoint execution, cloud metadata access, command injection, web shells, ransomware indicators, credential dumping, persistence, remote services, DNS tunneling, outbound data transfer, and cloud identity anomalies. These samples are detection inputs only; none contain working payloads.

## Next improvements

Prioritise authentication and deployment hardening first, then rule quality and test coverage. The longer-term direction is in [ROADMAP.md](ROADMAP.md). Contributions should follow [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — for defensive learning and controlled lab use.
