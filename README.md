# CyberSentinel AI

**A defensive SOC and DFIR learning lab for turning security events into documented investigations.**

CyberSentinel combines a React SOC workspace with FastAPI, server-side role permissions, rule-based detection, evaluated ML baselines, offline Wazuh imports, static file inspection, evidence preservation and approved simulated response workflows.

Built for authorized local labs, demonstrations and portfolio work. It is not a production SIEM or EDR. Uploaded files are never executed, and destructive host actions remain simulated.

[Getting started](#getting-started-on-windows) · [Capabilities](#capabilities) · [Measured results](#measured-results) · [Documentation](#documentation)

## Capabilities

| Area | Implemented functionality |
| --- | --- |
| Authentication and RBAC | Administrator, SOC Analyst and Viewer roles; Argon2id password hashing; expiring, revocable bearer sessions; independent API authorization |
| Event collection | Authorized Windows Security event forwarding for 4624, 4625, 4688, 4720, 4698 and 1102; normalized log ingestion and searchable events |
| Detection | Rules and thresholds, evidence-based explanations, correlation and supported MITRE ATT&CK mappings |
| Machine learning | Isolation Forest and TF-IDF/logistic regression with grouped, held-out synthetic evaluation against rules |
| File analysis | SHA-256, file signatures, PE headers/imports, strings, entropy and local YARA matching; no execution |
| Threat intelligence | Local IOC matching and opt-in VirusTotal, AbuseIPDB, OTX and URLhaus context with provenance and expiry |
| Case management | Analyst assignment, lifecycle gates, disposition, related alerts, notes, evidence references and case history |
| Evidence vault | Preserved originals, working-copy analysis, integrity checks, local custody history and exportable manifests |
| Automation | Versioned playbooks, administrator approvals, dry runs, execution logs and bounded retries; host response is simulated |
| SOC dashboard | Overview, Events, Alerts, Incidents, MITRE ATT&CK, Threat intelligence, File analysis, Evidence vault, Automation, Reports, Settings and Audit logs |
| SIEM integration | Offline Wazuh JSON/NDJSON/indexer exports, deduplication, correlation previews and explicit case creation |
| Reporting | Professional PDF/JSON investigation reports, analyst narratives, evidence scope, uncertainty and management exports |

## Architecture

```text
Authorized lab logs / Windows collector / Wazuh exports
                         |
                         v
                FastAPI + server-side RBAC
                         |
          +--------------+----------------+
          |              |                |
     Normalization   Rules + ML      Static analysis
          |              |                |
          +--------------+----------------+
                         |
          Alerts -> Cases -> Evidence -> Reports
                         |
             Approved simulated playbooks
                         |
               SQLite + local evidence vault
                         |
                 React SOC workspace
```

Threat intelligence calls are optional. No live SIEM installation, external account or API key is required for the initial local lab.

## Getting started on Windows

Use PowerShell with Python 3.10+ and Node.js 24. Keep two terminals open: one for the API and one for the dashboard. Use your existing project directory if already cloned.

### 1. Install backend dependencies

```powershell
cd "C:\path\to\CyberSentinel"

# Run once if backend\.venv does not already exist.
python -m venv backend\.venv

.\backend\.venv\Scripts\python.exe -m pip install -r backend\requirements-dev.txt
```

Calling the environment's interpreter directly avoids PowerShell activation-policy errors. Application-only installations can use `backend\requirements.txt`; tests and coverage require `requirements-dev.txt`.

### 2. Create an administrator — first run only

From the repository root:

```powershell
.\backend\.venv\Scripts\python.exe -m backend.app.create_admin
```

Choose a username and a password of at least 12 characters. Password entry is hidden. There are no default application credentials. If an active administrator already exists, sign in with that account instead. Use the same database configuration for this command and the API.

### 3. Start the backend

In the first terminal, from the repository root:

```powershell
.\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --app-dir backend --reload --host 127.0.0.1 --port 8000
```

### 4. Start the dashboard

In the second terminal:

```powershell
cd "C:\path\to\CyberSentinel"

$env:VITE_API_URL = "http://127.0.0.1:8000"
cd frontend
npm.cmd ci
npm.cmd run dev -- --host 127.0.0.1 --port 5173
```

On this existing workspace, if Node is not on PATH, run the following **from the repository root before `cd frontend`**:

```powershell
$env:PATH = "$PWD\.tools\node-v26.7.0-win-x64;$env:PATH"
```

The `.tools` directory is local and ignored by Git; fresh clones need their own Node installation. `npm.cmd` avoids PowerShell's `npm.ps1` execution-policy error.

| Service | Address |
| --- | --- |
| Dashboard | http://127.0.0.1:5173 |
| API documentation | http://127.0.0.1:8000/docs |
| Health check | http://127.0.0.1:8000/health |

Sign in with your administrator credentials. Stop each server with **Ctrl+C**. Later launches only need the backend and frontend start commands; repeat installation when dependencies change.

### First investigation

1. Open **Events → Wazuh exports** and download the explicitly synthetic sample, or use an authorized export.
2. Import the file under a stable instance label. Review the normalized events and alerts.
3. Select related alerts, preview correlation, then explicitly create cases for the groups you want to investigate.
4. In **Incidents**, assign an analyst, record triage and investigation notes, and link evidence.
5. Use **Evidence vault** to preserve original artifacts. Inspect working copies rather than executing files.
6. Review approved simulated workflows in **Automation**, complete the report narrative and export the case PDF.

Dashboard totals reflect stored records. Example logs are not imported automatically and do not represent production activity.

## Docker alternative

With Docker Desktop and Compose running:

```powershell
docker compose up --build
```

In another terminal, create the first administrator in the same API container/database:

```powershell
docker compose exec api python -m app.create_admin
```

Open http://localhost:5173. Stop with `docker compose down`; named data volumes persist. The Docker path has not been validated by the local Python/frontend checks below.

Optional Redis and MinIO lab services are available with `docker compose --profile lab-services up --build`. They are not required for the core workflow. MinIO's bundled demonstration credentials must be changed before shared use.

## Roles

| Permission | Administrator | SOC Analyst | Viewer |
| --- | :---: | :---: | :---: |
| View dashboard, events, alerts and permitted reports | Yes | Yes | Yes |
| Upload logs/files and investigate/assign cases | Yes | Yes | No |
| Preserve evidence and request simulated response | Yes | Yes | No |
| Approve simulated response | Yes | No | No |
| Manage users, detection overrides and integrations | Yes | No | No |
| View audit activity | All | Own activity | No |

Viewer case reports omit private narratives, forensic details and response histories. Hiding a navigation link is not the authorization boundary: protected APIs enforce permissions themselves.

## Measured results

The local backend suite passes **123 tests**. The frontend production build and local browser smoke checks also pass, including report narrative saves, mobile navigation and viewer restrictions. Configured CI checks have not yet been verified on GitHub for this update.

| Backend coverage | Measured value |
| --- | ---: |
| Statements | 93.32% |
| Branches | 80.11% |
| Combined coverage.py total | 90.92% |

The synthetic dataset contains 288 labeled log windows across 24 scenario families. A fixed grouped split uses 192 training and 96 held-out windows. On the held-out set, F1 is **0.8000 for rules**, **0.4000 for Isolation Forest**, and **0.2500 for TF-IDF/logistic regression**. The ML baselines have not justified replacing the rules.

The local, single-client, in-process benchmark measured **383.13 normalized events/second**. Handler-entry-to-persisted-alert latency was **7.807 ms median / 13.309 ms p95** for alert-producing requests. This excludes authentication, network transfer and source/collector delay; it is not end-to-end detection latency or production capacity.

See [full measured results](benchmarks/RESULTS.md) for precision, recall, false positive rates, confusion matrices, API response timings and hardware/software details. Read the [methodology](benchmarks/README.md) and [dataset description](datasets/README.md) before comparing figures. All results are synthetic lab measurements, not real-world accuracy claims.

### Reproduce the checks

From the repository root, with development dependencies installed:

```powershell
.\backend\.venv\Scripts\python.exe -m coverage run -m pytest -q
.\backend\.venv\Scripts\python.exe -m coverage report
.\backend\.venv\Scripts\python.exe -m coverage json

.\backend\.venv\Scripts\python.exe benchmarks/evaluate.py
.\backend\.venv\Scripts\python.exe benchmarks/summarize.py

npm.cmd --prefix frontend run build
```

Run the benchmark after the tests finish. It uses temporary databases/models and writes actual measurements under `benchmarks/`. Backend coverage does not include frontend JavaScript or collector PowerShell.

## Configuration and data

- Defaults use SQLite and local storage. Restarting the API initializes additive tables; production-grade schema migrations are not implemented.
- Local databases, uploaded evidence, generated model binaries, `.env` files and `.tools` are ignored by Git. Back up evidence and database files together.
- Provider keys belong in environment variables. [.env.example](.env.example) documents optional integrations; the local Python process does not automatically load that file. Compose reads it for interpolation.
- Keep the API and dashboard bound to localhost for the default lab. No external provider calls or destructive host actions are needed for the basic workflow.

## Project structure

```text
backend/app/       API, security, models, detection, collectors,
                   intelligence, malware, forensics, SOAR and services
backend/tests/     Automated backend tests
frontend/src/      React SOC workspace
collectors/        Windows lab forwarding and mocked collector checks
rules/             Detection documentation and static YARA rules
datasets/          Inert labeled fixtures and deterministic generator
sample_logs/       Demonstration logs and Wazuh exports
playbooks/         Predefined defensive workflows
benchmarks/        Evaluation scripts, raw measurements and results
docs/              Detailed implementation and safety guidance
docker/            Local container definitions
.github/workflows/ Backend checks, coverage artifacts and frontend build
```

## Limits and next steps

Detections, reputation flags, suspicious imports and entropy scores are investigation leads, not proof of compromise. Evidence custody validation is a local hash chain rather than WORM storage or external notarization. Reports disclose missing data, analyst assertions and note/timeline pagination limits.

Live Wazuh connectivity, other SIEM adapters, independent labeled telemetry, broader frontend automation, production storage/retention, SSO/MFA, and Autopsy/Volatility report imports remain future work. See the [roadmap](ROADMAP.md). Do not expose the default lab directly to the public internet.

## Documentation

- [Detailed module implementation and API notes](docs/IMPLEMENTATION.md)
- [Evaluation methodology](benchmarks/README.md) and [measured results](benchmarks/RESULTS.md)
- [Dataset provenance and split](datasets/README.md)
- [Safety guidance](docs/SAFETY.md) and [security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md) and [roadmap](ROADMAP.md)

## License

[MIT](LICENSE). Use only with systems and data you are authorized to investigate.
