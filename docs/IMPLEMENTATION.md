# CyberSentinel AI

CyberSentinel AI is an open-source, defensive-security learning lab. It brings together log detection, safe static file triage, explainable findings, basic incident correlation, and PDF reporting in a small FastAPI and React application.

It is designed for local labs, classrooms, and demonstrations. It is **not** a production SIEM, EDR, malware sandbox, or incident-response platform.

> Safety: uploaded files are never executed. The response actions shown by the application are simulations only. Do not expose this MVP to the public internet.

## Features

- Analyse Apache/Nginx-style web logs, Linux authentication logs, and firewall logs.
- Detect heuristic indicators of brute force, port scanning, SQL injection, XSS, and directory traversal.
- Display findings with evidence, severity, plain-English explanations, and MITRE ATT&CK mappings.
- Perform offline static file triage: content signatures, PE headers/imports, section entropy, suspicious strings, local YARA matching, hashing and explainable review scores.
- Correlate findings into a possible attack chain, create a simulated incident, and download a PDF report.
- Provide local IOC matching and opt-in, source-attributed threat intelligence, plus dashboard updates through WebSocket.

## Important limitations

This MVP intentionally has meaningful limitations. Treat every result as an analyst lead, not a verdict.

| Area | Current behavior | Before production use |
| --- | --- | --- |
| Authentication | Argon2id passwords, expiring revocable sessions, server-side RBAC, account login throttling and audit history | Add SSO/OIDC, MFA, tenant separation and deployment-level rate limiting. |
| Detection quality | Small regex rule set and fixed thresholds | Add versioned rules, allowlists, tuning, false-positive tests, and Sigma/YARA adapters. |
| File triage | Static signatures, PE imports/sections, strings and YARA; no execution, extraction or Authenticode verification | Expand independent rule evaluation; any future dynamic analysis needs an isolated, separately approved sandbox. |
| Threat intelligence | Offline IOC matching and opt-in VT, AbuseIPDB, OTX and URLhaus context with provenance, expiry and case association | Validate provider context, access terms, quotas and confidentiality before external queries. |
| Storage | SQLite-oriented development setup and no retention policy | Use managed PostgreSQL, encrypted backups, schema migrations, retention/deletion controls, and monitoring. |
| Deployment | Development dashboard server and no TLS | Build static assets, terminate TLS behind an identity-aware proxy, set restrictive CORS, and manage secrets outside Compose files. |
| Testing | Detector, authentication/RBAC, case lifecycle, intelligence, static-analysis, collection and ML tests; grouped synthetic model evaluation | Add frontend, live collector, load and end-to-end tests in CI; evaluate on independently labeled real lab data. |

Read [docs/SAFETY.md](SAFETY.md) before adding any dynamic analysis or response integration.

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

Create the initial administrator after installing backend dependencies (from the repository root):

```powershell
backend\.venv\Scripts\python.exe -m backend.app.create_admin
```

The command prompts for credentials without echoing the password. It requires at least 12 password characters and refuses to run if an active administrator already exists. No default password or public registration endpoint is provided. Use the same `DATABASE_URL` for this command and the API.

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
python -m pip install -r backend/requirements-dev.txt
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

Sample log data is available in [sample_logs/](../sample_logs/): web (`demo.log`), Linux SSH (`linux_auth.log`), firewall (`firewall.log`), Sysmon-style endpoint telemetry (`sysmon.log`), and Suricata EVE JSON (`suricata_eve.json`). Detection thresholds and mappings are documented in [rules/detections.md](../rules/detections.md).

## Project layout

- `backend/` â€” FastAPI service, SQLAlchemy models, detections, and tests
- `frontend/` â€” React/Vite dashboard
- `rules/` â€” documented detection thresholds and ATT&CK mappings
- `sample_logs/` â€” safe demonstration data
- `docs/` â€” safety guidance
- `docker/` â€” container definitions

## SOC automation additions

CyberSentinel now also recognizes explainable endpoint and mail-gateway signals: encoded PowerShell, suspicious signed-binary proxy execution, credential-phishing links, and high-risk phishing attachments. It records an auditable playbook whenever an incident is opened, including escalation, evidence preservation, and simulated containment steps. The dashboard includes an observed MITRE ATT&CK heatmap.

Email alerts are optional. To enable them, provide `ENABLE_EMAIL_NOTIFICATIONS=true`, `ALERT_EMAIL_TO`, `SMTP_HOST`, and `SMTP_FROM` (plus SMTP authentication settings if required). Keep credentials in your secret manager or local environment, never in this repository. Network blocks, account disablement, and host isolation stay simulated until you build and approve separate firewall/EDR/identity adapters.

## Sample attack telemetry

Use `sample_logs/demo.log` for the original web, authentication, and firewall examples. Use `sample_logs/advanced_attack_scenarios.log` for safe synthetic examples of phishing, endpoint execution, cloud metadata access, command injection, web shells, ransomware indicators, credential dumping, persistence, remote services, DNS tunneling, outbound data transfer, and cloud identity anomalies. These samples are detection inputs only; none contain working payloads.

## Next improvements

Prioritise authentication and deployment hardening first, then rule quality and test coverage. The longer-term direction is in [ROADMAP.md](../ROADMAP.md). Contributions should follow [CONTRIBUTING.md](../CONTRIBUTING.md).

## License

MIT â€” for defensive learning and controlled lab use.

## Authentication and role permissions

Sign in through the dashboard or `POST /api/auth/login` with JSON `username` and `password`. API clients send `Authorization: Bearer <access_token>` on each protected request. Sessions expire after eight hours; logout revokes the current session, and an administrator changing a user's role or active status revokes all that user's sessions. Tokens are stored as SHA-256 digests on the server and kept only in memory by the dashboard, so refreshing the browser requires signing in again. Passwords use Argon2id via argon2-cffi. Five failed logins for a username within five minutes temporarily throttle that account.

| Capability | Administrator | SOC Analyst | Viewer |
| --- | --- | --- | --- |
| Dashboard, findings, file results, incidents, reports, MITRE and indicator context | Yes | Yes | Yes |
| Upload/analyze logs or files, correlate and investigate incidents | Yes | Yes | No |
| Assign incidents and request simulated response | Yes | Yes | No |
| Approve simulated response | Yes | No | No |
| Create users, change roles, enable/disable accounts | Yes | No | No |
| Enable/disable detection output by exact finding title | Yes | No | No |
| Audit history (latest 200 matching entries) | All | Own actions | No |

Use the access and response workspace below the dashboard to manage permitted operations. Role values in API requests are `administrator`, `soc_analyst`, and `viewer`. Administrators cannot change their own role or active status; another administrator must make that change. Rule management controls existing detector output by exact title; custom detection authoring is not implemented.

Incident containment/isolation playbook steps begin as `pending_approval`. Analysts or administrators create a response request with a reason; only administrators can approve it, which records an approved simulation and changes pending steps to simulated. No host action executes. Requests, approvals, assignments, user changes, rule configuration, login/logout and denied access are recorded. Generic mutation audit entries mean an action was requested; successful management operations have their own completion entries. Investigation details remain in the incident/playbook records.

`/health`, login, API documentation and static frontend assets are public. All application data APIs require authentication, with operation-specific role dependencies. WebSockets require a session token as the first frame within five seconds and a heartbeat within 30 seconds; sessions are revalidated on heartbeats and before broadcasting data. Browser WebSocket origins must match `CORS_ORIGINS`. Use HTTPS/WSS for any deployment outside localhost.

Backend authorization tests use a separate in-memory database and cover all application data routes without credentials, role permissions, expiry, logout, role-change revocation, audit scope, approvals, rule controls, throttling and WebSocket authentication.

## Continuous Windows Security collection

The local PowerShell collector forwards Security event IDs **4624** (successful logon), **4625** (failed logon), **4688** (process creation), **4720** (account creation), **4698** (scheduled task creation), and **1102** (Security audit log cleared). It polls every five seconds by default. This is bounded polling, not a zero-latency subscription. The collector uses Microsoft's [Get-WinEvent XPath filtering](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1).

1. Install the updated backend requirements and restart the API so it creates the new collection tables.
2. Create a dedicated SOC Analyst application account through administrator user management.
3. On the authorized Windows lab host, ensure the account running PowerShell can read the Security log. Relevant Windows audit policy must generate the events. Process command lines require the corresponding Windows process-creation command-line auditing setting; absent fields stay absent, rather than being inferred.
4. Start the collector interactively (under your organization's permitted PowerShell script policy):

```powershell
.\collectors\windows-security.ps1 -ApiUrl http://127.0.0.1:8000
```

It prompts for the CyberSentinel application account, not your Windows credentials. Credentials and the eight-hour API session stay in process memory. Sessions renew when needed. No password or bearer token is written to the checkpoint. Remote endpoints require HTTPS with normal certificate validation.

On the first run the collector starts after the current latest record. To include the last ten minutes on a *new checkpoint*, use:

```powershell
.\collectors\windows-security.ps1 -ApiUrl https://your-lab-api.example -LookbackMinutes 10
```

Use `-StatePath` for an explicit checkpoint location, `-BatchSize` (1?100), `-PollSeconds` (1?60), or `-Once` for one polling cycle. Existing checkpoints override the initial lookback. Stop with Ctrl+C. The default checkpoint is `data/windows-collector.json`; one local collector can own it at a time. Keep it between restarts. Do not share it between hosts.

The server's `POST /api/collection/windows` requires an Administrator or SOC Analyst session and accepts:

```json
{
  "stream_id": "73f7cb9c-b053-4c40-9892-b4d92a815eb8",
  "events": [{
    "event_id": 4625,
    "record_id": 101,
    "timestamp": "2026-01-01T10:00:00Z",
    "host": "lab-host",
    "data": {"IpAddress": "192.0.2.10", "TargetUserName": "student"}
  }]
}
```

A batch contains at most 100 events; timestamps require UTC offsets and are normalized to UTC. Each event allows up to 64 named string fields, 8 KB per value and 32 KB of serialized field data. Invalid batches are rejected before storage. Oversized source records are not silently truncated: forwarding retains its checkpoint and reports the failure, requiring operator review.

The checkpoint advances only after acknowledgement. The server deduplicates by lowercase host, collector stream UUID and Windows record ID. Replayed records with different data return 409 rather than overwriting evidence. A lost acknowledgement can replay safely. The collector starts a new stream if it observes the latest record ID below its cursor. Log rollover or a clear followed by enough events to overtake the cursor while the collector is stopped can create gaps; this polling prototype does not claim EVTX bookmark or gap-free delivery guarantees. Records already removed from Windows cannot be recovered by the collector.

Failed-login rules see the latest ten minutes of records per host across batches, capped at 2,000 records per evaluation. Identical findings are suppressed for ten minutes using durable fingerprints. Audit-log clearing generates a T1070.001 finding; successful logons, ordinary account creation and scheduled-task events are retained for review and are not automatically treated as malicious. Existing command-line rules still inspect process/task content. Rule suppressions configured by administrators apply to collected findings.

The dashboard displays the latest 50 matching records and supports event-ID and exact-host filters. `GET /api/events?event_id=4625&host=lab-host&limit=50` exposes the same authenticated view (maximum 200). WebSocket notifications refresh dashboard metrics; the events panel polls every five seconds. Forwarded records include collection identity, event time, arrival time and original forwarded fields. They are not full EVTX evidence, and the source host's clock and data remain trusted lab inputs.

Collector regression checks use mocked Windows event and HTTP sources:

```powershell
.\collectors\test-windows-security.ps1
```

These verify failed-send checkpoint retention, replay acknowledgement, EventData/UserData extraction and observed record-ID reset. They do not read live Security logs. A live Windows collection session has not been started automatically.

## Trained ML baselines and reproducible evaluation

The project now provides **Isolation Forest** over six numeric window features and **TF-IDF + Logistic Regression** over log text. Numeric features are failed-login count, distinct destination ports, event count, off-hours fraction (UTC hours before 06:00 or from 22:00), outbound bytes and suspicious-process indicator count. Outbound byte counters saturate at the signed 64-bit maximum. Missing fields default to zero; an anomaly is a deviation from the benign training distribution, not a malware verdict. Suspicious-process features use transparent indicators, so this is a hybrid feature design rather than a claim of learning without rules.

Run from the repository root after installing `backend/requirements.txt`:

```powershell
# Optional: reproduce the checked-in, inert synthetic dataset.
backend\.venv\Scripts\python.exe datasets/generate_synthetic.py
# Train and evaluate; publish local model artifacts and measured report.
backend\.venv\Scripts\python.exe -m backend.app.train_models
```

The checked-in dataset has **288 hand-labeled synthetic log windows in 24 scenario families**. Twelve are benign families and twelve contain synthetic attack indicators. Counts and hours overlap across labels. Benign examples include large authorized backups and night-shift logons to challenge simplistic volume/time detection. No real user data or executable attack payloads are included.

A fixed grouped split (seed 42, requested 30% test groups, rounded to eight families) creates **192 training windows and 96 held-out windows**. Scenario families do not cross partitions. The held-out set has 72 benign and 24 malicious windows; the report lists every ID and group. Normalized duplicate documents across partitions are rejected. TF-IDF vocabulary and classifier fit only training windows, following [scikit-learn's guidance on avoiding data leakage](https://scikit-learn.org/stable/common_pitfalls.html). Isolation Forest fits only benign training windows with contamination 0.05. Thresholds are fixed before evaluation; the held-out set is not used for threshold tuning. The rule comparison flags a window if any built-in default rule emits a finding.

[benchmarks/ml_evaluation.json](../benchmarks/ml_evaluation.json) contains actual precision, recall, F1, false-positive rate, confusion counts, evaluation timings, dataset hash, class counts, split membership and hardware/software details. Timings are batch model/rule evaluation throughput, including feature extraction, and do not measure live ingestion throughput or end-to-end collection latency. Reported results are for the synthetic corpus and must not be described as real-world security accuracy. The current supervised baseline generalizes poorly to held-out families; it is retained as a measured baseline for improvement, not enabled as an automatic response trigger.

For an independently labeled dataset, use JSONL rows with unique string `id`, string `group` (shared by all related scenario/session variants), integer `label` (0 benign / 1 malicious), `content` (log window), and `provenance`. Provide both classes and at least 40 windows; training requires at least ten benign windows. Use `--dataset path.jsonl --report benchmarks/my-evaluation.json`. If the fixed group split lacks either class, revise the dataset coverage; do not choose a split seed based on favorable results.

Local model artifacts are saved under ignored `data/ml/`; set `ML_MODEL_DIR` consistently for training and the API to choose another directory. Training publishes a versioned joblib artifact and atomically replaces a metadata pointer. Model SHA-256 and scikit-learn/schema versions are checked at load. Only load locally generated artifacts: joblib/pickle is not an untrusted interchange format. No artifact upload or remote training endpoint exists. Repositories contain the dataset, generator and measured JSON report; regenerate binary models after checkout.

Authenticated `GET /api/ml/status` reports availability and held-out metrics. `POST /api/ml/analyze` accepts a `content` string up to 200,000 characters and requires an Administrator or SOC Analyst. The dashboard provides a model assessment form and can load one host's latest filtered records. Log analysis returns an ML preview, and continuous collection returns a per-host assessment of its ten-minute context when within the model input bound. Larger windows still receive rule analysis. No ML result causes automatic containment or changes the existing rule findings. Model outputs include raw anomaly decision scores and uncalibrated positive-class scores, with explicit limitations.

## Advanced static file inspection

`POST /api/files/analyze` now identifies a limited set of content signatures (PE/DOS candidate, ELF, PDF, ZIP, PNG, JPEG, OLE and gzip) and UTF-8 text. It does not rely on the filename extension to identify a PE file. A ZIP signature identifies a container; it does not establish whether the contents are safe or which Office format it contains.

[pefile](https://github.com/erocarrera/pefile) reads PE headers, machine/subsystem, entry-point RVA, DLL characteristics, regular/delay imports and section properties. Compile timestamps are untrusted. Import capability groups cover process-memory access, credential-related functions and networking. Import presence does not establish that a function ran or that a file is malicious. Authenticode signatures are not verified.

ASCII and UTF-16LE string extraction reports bounded excerpts and offsets for encoded-script, credential-tool and recovery-change indicators. The scanner inspects at most 20,000 strings and returns at most 40 matching excerpts. PE output is limited to 96 sections, 64 import descriptors and 512 imported symbols. Section entropy samples at most 1 MB per section and 4 MB across all sections; the result records sampled/available bytes, and unmeasured entropy is null. Whole-file entropy still covers all uploaded bytes.

Local [rules/static_triage.yar](../rules/static_triage.yar) provides review indicators for encoded script content and a combination of process-memory API names, plus a harmless test marker. These are illustrative rules, not a comprehensive malware signature database. [YARA](https://yara.readthedocs.io/en/stable/yarapython.html) compiles only the local rules with includes disabled and scans memory with a two-second timeout. A timeout or rule error is shown as incomplete analysis, never as a clean result. Rules are maintained through the local source files, not through untrusted rule uploads.

The review score is the sum of the returned `score_contributions`, capped at 100:

| Signal | Points |
| --- | ---: |
| Executable/script capability from content or filename | 5 |
| Whole-file entropy above 7.2 | 20 |
| Sampled PE section entropy above 7.2 (at least 256 bytes measured) | 5 |
| Writable and executable PE section | 10 |
| Each nonempty import capability group | 5 |
| Each suspicious-string category | 5 |
| YARA review indicators | Rule metadata points, capped at 25 total |

Scores below 20 have low review priority, 20?59 medium, and 60+ high. These are transparent prioritization rules, not measured malware probabilities. High entropy can reflect benign compression/encryption; import names and strings can occur in legitimate tools and documentation. Absence of a match does not prove safety. No ATT&CK technique is inferred solely from a file's extension.

`GET /api/files?limit=20` returns persisted inspection details, tool versions, rule-set hash and analysis time. Existing metadata rows remain readable without a database-column migration; re-uploading the same hash upgrades/re-runs the extended checks. The first stored filename remains the canonical label for that hash, with the current submitted filename reported separately. New results live in `static_inspections`; the original `file_analyses` table is retained. Ordinary file-triage uploads are inspected in memory without retention. Use the separate evidence-vault acquisition endpoint below when original bytes must be preserved.

Administrators and analysts can inspect files; viewers can read saved results. The dashboard shows file type, review-score contributions, PE sections/imports, strings, YARA status and limitations. Uploads remain capped at 20 MB. Files are never executed, mapped for execution, emulated, extracted or sent to a provider. Static parsers still handle untrusted bytes and this learning-lab application is not a hardened malware-processing service.

## Opt-in threat intelligence and local IOCs

Threat intelligence is offline by default. `GET /api/threat-intelligence/lookup?value=example.com` validates/canonicalizes the indicator and checks active, unexpired local IOCs plus existing cached external context. It never sends a network request and does not infer reputation from words such as 'evil' or 'malware'. `reputation` remains `unknown` and the aggregate `risk_score` is null.

Administrators curate the local database through `POST /api/threat-intelligence/iocs` (indicator, source/provenance, context, optional analyst confidence 0?100, and future expiry with a UTC offset). They can disable an IOC through `POST /api/threat-intelligence/iocs/{id}/disable`. Analysts/viewers can read local entries but cannot curate them. Expired/disabled entries do not match new lookups; historical snapshots remain available for investigations. No IOC is pre-seeded as a production threat indicator.

For approved external lookups, copy `.env.example` to your ignored `.env`, populate only the required keys and explicitly enable approved provider names. Local development does not automatically read `.env`; pass it to Uvicorn or export the variables before startup:

```powershell
backend\.venv\Scripts\uvicorn.exe app.main:app --app-dir backend --env-file .env --reload
```

| Provider | Environment key | Supported context |
| --- | --- | --- |
| VirusTotal | `VIRUSTOTAL_API_KEY` | Existing file hash, IP, domain and URL reports; engine statistics |
| AbuseIPDB | `ABUSEIPDB_API_KEY` | IP report count, provider abuse-confidence score and last report time |
| AlienVault OTX | `OTX_API_KEY` | Hash/IP/domain/URL pulse mention count |
| URLhaus | `URLHAUS_AUTH_KEY` | URL/host context and existing MD5/SHA256 payload-hash records |

Set `TI_ENABLED_PROVIDERS=virustotal,abuseipdb,otx,urlhaus` only for providers approved in your lab. Empty configuration enables none. Keys stay in environment variables, never in API responses or frontend code. Docker Compose passes the same environment settings and the API image includes the local YARA rules. Provider configuration is visible through `GET /api/threat-intelligence/providers` without exposing keys.

Administrators and analysts explicitly call `POST /api/threat-intelligence/enrich` with `value`, optional `kind` (`auto`, `ip`, `domain`, `hash`, `url`), selected `providers` (default local only), and optional `incident_id`. Viewers cannot initiate enrichment. Each attempt stores its source, retrieval time, expiry, confidence (null when not supplied), status, requesting user, context and associated incident. Dates are UTC. Provider engine/mention counts are not converted to invented confidence values; AbuseIPDB's score remains labeled as a provider abuse-confidence score rather than a malware probability.

`TI_CACHE_TTL_SECONDS` defaults to 3,600 seconds and is bounded to 60?86,400. Fresh external results are reused without another request. Linking an existing cached result to a different incident creates a snapshot preserving its original retrieval time and expiry. Provider errors and rate limits have a short 60-second cache. Disabled, unconfigured, unsupported and non-applicable states are reported explicitly. Historical records and expiry state are available through `GET /api/threat-intelligence/history?incident_id=1`.

`POST /api/files/{id}/reputation` looks up the stored SHA-256 (local plus VirusTotal by default), never the file bytes. File uploads themselves make no external requests. The dashboard's hash-reputation button is a separate, explicit action. Indicators can still be confidential even when they are hashes: select only sources and indicators you are authorized to disclose.

Adapters use fixed HTTPS provider destinations, certificate validation, an eight-second HTTP timeout, no redirects, and a 1 MB response cap. They do not resolve or visit indicator URLs, submit indicators, request rescans, download payloads or upload files. Non-public IP literals remain local. Provider failures return sanitized statuses; raw error bodies and keys are not exposed. The API references are [VirusTotal existing file reports](https://docs.virustotal.com/reference/file-info), [AbuseIPDB checks](https://docs.abuseipdb.com/), the [official OTX SDK](https://github.com/AlienVault-OTX/OTX-Python-SDK), and [URLhaus query documentation](https://urlhaus-api.abuse.ch/). API access and use remain subject to provider terms and quotas.

A provider match is investigation context only. No enrichment result changes the file review score, declares an IP malicious, creates an alert or triggers a block/response. Associate it with a case, validate supporting evidence, and use the existing administrator approval workflow for any simulated response. External adapters are tested with mocked HTTP responses; live provider credentials have not been configured or used automatically.

## Backend package layout

The implemented backend is organized under the requested package structure. `app/main.py` only creates the application, installs middleware, registers routers, initializes the existing database tables and mounts built frontend assets.

| Package | Implemented responsibility |
| --- | --- |
| `api/` | Authentication, log ingestion, alerts, incident cases, file analysis, evidence references, reports, intelligence, collection, ML and dashboard routes |
| `schemas/` | Validated authentication, incident mutation, intelligence, log and Windows-event request types |
| `models/` | Shared SQLAlchemy models grouped into accounts, events, incidents, files and intelligence |
| `security/` | Argon2id hashing, revocable sessions, role dependencies and audit recording |
| `detection/` | Existing rule engine, trained anomaly/text baselines, correlation and MITRE mapping |
| `collectors/` | Windows ingestion service and Linux/Suricata normalization helpers; the live Windows forwarder remains in top-level `collectors/` |
| `malware/` | Static file scoring, PE headers/imports/section inspection and YARA scanning |
| `intelligence/` | Source-attributed local IOC management, caching, incident links and fixed-endpoint reputation adapters |
| `forensics/` | Evidence-reference snapshots, association history and case timeline recording |
| `soar/` | Simulation playbook creation, administrator approvals and existing optional notification adapter |
| `services/` | Incident lifecycle, report rendering, upload bounds, serialization, explanations and realtime notifications |

`config.py` centralizes shared paths and database/CORS configuration. The simulation steps are in `playbooks/incident_review.json`, included in the API image. Small compatibility modules preserve earlier imports (`app.auth`, `app.detector`, `app.machine_learning`, etc.) while new code uses the packages. The `models.py` and `intelligence.py` files have become packages with compatible exports. Existing CLI entry points for administrator creation and model training remain available.

`.github/workflows/ci.yml` configures backend tests on Linux/Windows, mocked Windows collector checks and the frontend build. These workflows run when committed/pushed to GitHub; local validation does not establish that a hosted CI run has passed. [SECURITY.md](../SECURITY.md) records the learning-lab security/reporting policy.

## Incident investigation lifecycle

Each case has a stable display ID (`INC-000001`), numeric API ID, severity, assigned analyst, status, optimistic version, related alerts, evidence references, append-only notes and activity timeline, final disposition, recovery documentation, final report summary and lessons learned.

New manual or correlated cases are assigned to their creating analyst/administrator unless a valid analyst is supplied. Existing incidents preserve their IDs and metadata. Legacy `open` status is presented as `new` without rewriting rows during reads; new case metadata is created lazily when a case is edited. Existing finding memberships remain available as related alerts. Unknown historical authors are shown as unrecorded rather than invented.

The backend enforces these transitions independently of the dashboard:

| Current status | Permitted next status | Required context |
| --- | --- | --- |
| `new` | `triage` | Analyst rationale |
| `triage` | `investigating` or `false_positive` | Active assigned analyst before investigation; rationale for either decision |
| `investigating` | `confirmed` or `false_positive` | Supporting evidence/alert reference before confirmation; analyst rationale |
| `confirmed` | `containment` | At least one administrator-approved simulated response |
| `containment` | `recovery` | Documented recovery steps |
| `recovery` | `closed` | Final report summary, lessons learned and recorded disposition |
| `false_positive` | `closed` | Final report summary and lessons learned; no containment/recovery requirement |
| `closed` | None | Read-only; reopening is not implemented |

`confirmed` and `false_positive` record the disposition separately from the current workflow status, so it remains visible after closure. A reputation result never changes disposition or advances the workflow. A false-positive disposition or closure cancels pending response requests and pending containment/isolation steps; previously recorded simulations remain in the history. Approving a response records a simulation and does not itself move the case into Containment or execute a host action.

Administrators and SOC Analysts can investigate, assign, add notes/evidence, edit metadata and advance stages. Only administrators approve simulations. Viewers can read case summaries and download summary PDFs, but cannot access detailed investigation notes, evidence associations or timelines. Analyst/administrator PDFs contain the detailed case report, including related alerts, notes, reference identifiers, timeline, associated intelligence and closure documentation. Viewer PDFs omit investigation details.

Key endpoints:

| Method/path | Purpose |
| --- | --- |
| `POST /api/incidents` | Create case; optional `finding_ids` and `assigned_analyst_id` |
| `GET /api/incidents` | Summaries; optional `status`, `assigned_analyst_id`, `limit` and `offset` |
| `GET /api/incidents/workflow` | Stage transition map and gate descriptions |
| `GET /api/incidents/{id}` | Investigation detail, version, allowed transitions and associated context |
| `POST /api/incidents/{id}/assign` | Assign active analyst/administrator |
| `POST /api/incidents/{id}/metadata` | Update title, severity or description |
| `POST /api/incidents/{id}/transition` | Record stage and rationale; closure/recovery fields as required |
| `POST /api/incidents/{id}/notes` | Append investigation note |
| `POST /api/incidents/{id}/evidence` | Link a finding, collected event, analyzed file or external reference |
| `GET /api/incidents/{id}/notes` | Paginated notes (`offset`, `limit`, maximum 500 per page) |
| `GET /api/incidents/{id}/timeline` | Paginated activity (`offset`, `limit`, maximum 500 per page) |
| `GET /api/incidents/{id}/evidence/history` | Evidence association history, not original-file custody |
| `POST /api/incidents/{id}/response-requests` | Request a simulated response |
| `POST /api/response-requests/{id}/approve` | Administrator approval, recorded on the case timeline |
| `GET /api/response-requests?incident_id=1` | Approval history for one case |
| `GET /api/incidents/{id}/report.pdf` | Role-appropriate printable case report |

Metadata, notes, evidence and transition requests require the `expected_version` from the current case detail. Assignment accepts it as well; it remains optional for compatibility with the earlier assignment endpoint. Every mutation compares the stored version and status, including server-initiated approval/intelligence associations. Stale or conflicting edits return **409** and roll back their changes. Refresh the case and review the current state before retrying; the dashboard does not silently retry mutations.

Example transition body:

```json
{
  "status": "triage",
  "expected_version": 1,
  "reason": "Assigned analyst is validating the originating alert."
}
```

Internal evidence uses `kind` (`finding`, `event`, or `file`), `reference_id`, `label` and `expected_version`. The server checks that the record exists and derives its integrity identifier. Files reference their previously computed SHA-256; events hash the stored normalized JSON; findings hash their metadata snapshot. External references use `kind: external`, a `reference` string, label and optional analyst-supplied SHA-256. They are stored without visiting the reference or treating the supplied checksum as verified. Duplicate associations return 409.

Case notes and timeline entries cannot be edited/deleted through the API. Evidence snapshots and association history are additive, but this is not an original-file evidence vault or a complete forensic chain of custody. Database administrators can still alter local storage. Reference-only associations still do not preserve original bytes. The evidence vault below adds preserved originals and integrity verification; physical acquisition and externally anchored custody remain outside the application.

Case detail and PDF responses include the latest 200 notes and first 500 activity records; counts indicate when additional API pages are needed. The dashboard displays these bounded views. The new `incident_cases`, `incident_notes`, `case_events` and `case_evidence` tables are additive; restart the API to create them. No existing incident data is deleted or reset.

## Evidence vault and digital-forensics records

The evidence vault preserves uploaded originals independently of file-triage metadata. Administrators and SOC Analysts can collect, inspect and export evidence for an incident; Viewers cannot access vault metadata, originals, manifests or working copies. Each artifact records:

- Generated evidence ID and incident ID, original basename and declared acquisition source.
- Declared collection time normalized to UTC, server receipt time and uploader's authenticated identity/name.
- Original SHA-256 and size, current recorded custodian, opaque storage reference and optimistic version.
- Integrity-check history with expected/observed hashes, append-only notes and custody entries.
- Separate working-copy identifiers, hashes, timestamps and static-analysis results.

Collection uses `POST /api/incidents/{id}/evidence/upload` with multipart `file`, `source`, `collected_at` (UTC offset required), `expected_case_version` and optional known `expected_sha256`. The known hash is checked before preservation; a mismatch returns 422. Files are limited to 20 MB for this lab. The collector identity is the authenticated uploader; the application does not infer or certify who physically acquired evidence before upload.

Originals are stored under generated UUID directories, never under uploaded filenames. New files use exclusive creation, flush/fsync and a read-only permission/attribute after writing. There is no API to overwrite or delete an original. The default root is ignored `data/evidence/`; set `EVIDENCE_VAULT_DIR` to an appropriate private storage directory. Docker Compose stores it under the persistent API data volume. Back up the database and vault together; neither encryption nor WORM/object-lock storage is supplied by this local implementation.

A filesystem write and database commit cannot form one atomic transaction here. Storage/database failures may leave inaccessible partial or unreferenced UUID objects. Preserve them for administrator reconciliation rather than automatically deleting potential evidence. A failed initial verification retains a failed evidence record for investigation. Operating-system administrators can change permissions and files; read-only attributes are an application safeguard, not tamper-proof storage.

The custody ledger links entries using SHA-256 over canonical JSON containing evidence ID, sequence, actor, action, details, timestamp and previous entry hash. The evidence row stores the current head/sequence, and collection metadata is checked against the first entry. This detects inconsistent entries, accidental tail deletion and changes to the stored metadata baseline. The chain is entirely local and not externally signed/anchored; an administrator who can rewrite both records and hashes remains outside this protection. Custody transfers are declared application handovers from the current custodian or an administrator to an active analyst. Recipient acknowledgement and off-platform physical movement are explicitly not inferred.

Useful endpoints (all require an Administrator or SOC Analyst session):

| Endpoint | Behavior |
| --- | --- |
| `GET /api/evidence-vault?incident_id=1` | List preserved evidence metadata |
| `GET /api/evidence-vault/{id}` | Metadata, custody validation/history, latest 100 verification records, latest 200 notes and working-copy results |
| `POST /api/evidence-vault/{id}/verify` | Rehash original and record verified/mismatch/missing/unreadable/oversized result |
| `GET /api/evidence-vault/{id}/original` | Verify and return the same checked bytes as a non-executable attachment; refuse on failed integrity or inconsistent custody |
| `POST /api/evidence-vault/{id}/analyze` | Verify original, create/verify a separate working copy, then run static inspection on that copy |
| `POST /api/evidence-vault/{id}/notes` | Append analyst note |
| `POST /api/evidence-vault/{id}/transfer` | Record custodian handover with recipient ID and reason |
| `GET /api/evidence-vault/{id}/manifest` | Export JSON metadata, verification results, custody, notes and copy records with a manifest digest |

Verify/analyze requests send `expected_version` from the artifact record. Notes additionally send `content`; transfers send `recipient_id` and `reason`. Stale mutations return 409. Original downloads, verification and manifests remain available after case closure for long-term integrity review; they append evidence-specific observations without changing the closed case's disposition or notes. New collections, working-copy analysis, notes and transfers require an open case.

Analysis never executes evidence. It reads a verified working copy and stores the existing static PE/string/YARA results. The original remains untouched. A parser failure is recorded against the working copy instead of substituting a clean verdict. Case reports now list preserved artifacts and their last recorded integrity check; report generation does not itself rehash originals.

Manifest export performs a fresh original hash check when custody is valid, then records the export. Its `manifest_sha256` is SHA-256 of the enclosed `manifest` serialized with sorted keys, ASCII escaping, separators `(',', ':')`, and no indentation; the envelope is excluded. An inconsistent custody chain can still be exported as a diagnostic manifest with `export_recorded_in_custody: false`. Such a digest proves the consistency of that exported JSON, not the authenticity of the original source or legal custody.

The dashboard supports collection, original verification/download, working-copy inspection, evidence notes, custody handovers and manifest export. Importing structured Autopsy or Volatility 3 results remains future work. Their exported reports can currently be preserved as ordinary evidence files; the application neither invokes those tools nor claims to parse their result schemas.

## Versioned SOAR workflows

The SOAR registry stores immutable playbook versions. A definition has `name`, sequential `version` and 1?20 typed steps. Allowed actions are `escalate`, `preserve_evidence`, `contain_indicator`, `isolate_host`, `notify_analyst` and `verify_evidence`. No shell commands, executable paths, arbitrary network requests, firewall/EDR connectors or file execution are accepted. The bundled `playbooks/incident_review.json` is registered at startup; changing its content requires a version increment. New cases automatically queue the bundled version for review, without executing it. Publishing other versions does not silently change which bundled version is queued.

Each run freezes the selected steps, playbook version/hash, case/inputs, targets and dry-run flag into a SHA-256-identified snapshot. Runtime validation checks the registry, snapshot, inputs and step policy before execution. Administrator decisions record actor, rationale, time and the exact snapshot hash. Existing versions and run inputs cannot be edited through the API.

`dry_run` defaults to **true**. A dry run records plans and attempt logs only, including skipping actual evidence verification. Every non-dry run requires an administrator's approval of its exact snapshot. Approved containment/isolation/notifications/escalation/preservation steps still only record simulations; they never modify hosts, move originals or send external messages. The one actual safe operation is `verify_evidence`, which checks an evidence artifact belonging to the same incident and records its SHA-256 result. A pure verification/escalation approval does not authorize the incident's Containment stage.

Legacy case-response approvals remain available for prior workflows but do not authorize a new versioned run. Approving a versioned run containing containment/isolation records a compatible case-level authorization, so that approval can satisfy the existing Containment gate. Actual versioned step results are recorded separately; approval itself does not imply execution.

| Endpoint | Permission / purpose |
| --- | --- |
| `GET /api/soar/playbooks` | Analyst/admin: version registry and definition hashes |
| `POST /api/soar/playbooks` | Admin: publish the next immutable version |
| `POST /api/soar/runs` | Analyst/admin: request an incident-bound run |
| `GET /api/soar/runs?incident_id=1` | Analyst/admin: run history |
| `GET /api/soar/runs/{id}` | Snapshot, per-step attempts, approval history and latest 200 execution log entries |
| `GET /api/soar/runs/{id}/logs?offset=0&limit=200` | Paginated full execution log (maximum 500 per page) |
| `POST /api/soar/runs/{id}/decision` | Admin: approve/reject with rationale and expected revision |
| `POST /api/soar/runs/{id}/execute` | Analyst/admin: execute or retry ready/failed run with expected revision |
| `POST /api/soar/runs/{id}/cancel` | Requester/admin: cancel an uncompleted, non-running run with rationale |
| `POST /api/soar/runs/{id}/recover` | Admin: recover an interrupted run only after its execution lease expires |

Example run request:

```json
{
  "incident_id": 1,
  "playbook_id": 1,
  "dry_run": true,
  "reason": "Review the predefined lab response workflow",
  "idempotency_key": "lab-review-request-001"
}
```

Supply `evidence_id` for a playbook containing `verify_evidence`. Run requests with the same requester/key and identical inputs return the same run; reusing a key for different inputs returns 409. Decisions/execution/recovery/cancellation use `expected_revision`, preventing duplicate or stale state changes. The dashboard retains a request key across a failed network request until it receives a successful run acknowledgement.

Run states are pending approval, ready, running, succeeded, failed or cancelled. Each step persists an attempt-start record before acting and a result afterward. Completed steps are skipped on retry. Policies allow 1?3 attempts and bounded exponential backoff (initial delay 0?30 seconds); requests before the recorded retry time or after budget exhaustion return 409. Integrity mismatches and invalid action/custody preconditions do not retry automatically. Retries are explicitly requested by an analyst through the dashboard/API; no background scheduler or broker is required or claimed.

Executions use a persisted two-minute lease and fencing token, renewed between steps. Concurrent execution attempts are rejected. If a process stops after recording a step start, an administrator can recover the expired lease; the interrupted attempt remains logged, completed steps stay complete and the remaining attempt budget is respected. Only the predefined safe/simulated handlers are used, so recovery cannot repeat a destructive host action. Case closure/false-positive disposition is blocked while a run is active and cancels queued/failed runs afterward.

The automation dashboard exposes version selection, dry-run creation, administrator decisions, step outcomes, retry times/budgets, cancellation, lease recovery, immutable snapshots and approval/execution history. All registry/run/attempt tables are additive. Restart the backend to initialize them and register the bundled playbook. External SMTP case notifications, if separately configured through the older notification adapter, are not actions executed by this SOAR engine.

## SOC workspace and offline Wazuh integration (Modules 9–10)

The React workspace now has Overview, Events, Alerts, Incidents, MITRE ATT&CK, Threat intelligence, File analysis, Evidence vault, Automation, Reports, Settings and Audit logs pages. Counts come from persisted records; the proposed illustrative dashboard values are not seeded. Role-aware navigation complements independent API authorization. Analysts see their own audit activity; administrators see global activity and settings. Evidence and automation retain their analyst/admin restrictions.

Events supports paginated search by text, source, host, event ID and time. Newly accepted log uploads are retained as normalized records alongside existing Windows collection records; older uploads that were never stored cannot be reconstructed. Alert triage records analyst confidence, rationale and review history with version checks. Unknown confidence stays unknown. The MITRE page shows observed technique mappings and related findings, rather than claiming complete defensive coverage. Reports offers current management totals as JSON/CSV/PDF and existing investigation reports.

For the initial Wazuh lab workflow:

1. Open **Events → Wazuh exports** and download the explicitly synthetic sample, or select an authorized export.
2. Import JSON, NDJSON or an indexer search response using a stable instance label. Limits are 4 MB, 500 alerts and 64 KB per alert. No Wazuh credentials or live SIEM deployment are required.
3. Select related imported alerts and preview correlation. Explicitly create/update cases only after reviewing the groups. Rules group the same instance/agent/source IP (or rule when no source IP exists) within anchored ten-minute windows. Unrelated alerts are left separate.
4. Investigate the resulting New cases using the existing lifecycle, evidence and simulated-response controls.

Import retains original source JSON, source identifiers, timestamps, rule details and all supplied MITRE technique IDs. Reimporting identical instance/alert IDs is idempotent; changed content under the same identity is rejected. Wazuh rule levels map to local display severity (0–4 low, 5–9 medium, 10–12 high, 13–15 critical); they are not confidence scores or confirmed-malicious verdicts. Agent IP is not substituted for an absent source IP. Correlation reuses compatible open cases, prevents duplicate links and leaves closed/false-positive cases unchanged. Import/correlation performs no external notifications or destructive host actions.

Wazuh documents its alert JSON in the [external integration guide](https://documentation.wazuh.com/current/user-manual/manager/integration-with-external-apis.html) and its indexed alert data in the [indexer indices guide](https://documentation.wazuh.com/current/user-manual/wazuh-indexer/wazuh-indexer-indices.html). Export only authorized lab data. Live Wazuh polling, Splunk, Sentinel and Elastic adapters remain future work.

Important endpoints: `POST /api/siem/wazuh/import`, `GET /api/siem/wazuh/alerts`, `POST /api/siem/wazuh/correlate`, `GET /api/events/search`, `GET /api/alerts/search`, `POST /api/alerts/{id}/triage`, and `GET /api/reports/management[.csv|.pdf]`. Restart the backend to initialize the additive tables. Sample data is imported only when explicitly requested.

## Professional reporting and measured evaluation (Modules 11–12)

Incident PDFs now include executive summary/business impact, case information, linked detection evidence, chronological source/case activity, supported MITRE mappings, IOC context, forensic integrity records, root cause, response actions, recommendations and limitations. Page footers identify the case, export scope and page number. Unrecorded conclusions remain unestablished rather than being inferred from alert severity or case disposition.

In **Incidents**, open a case and complete **Professional report narrative** before closure. An analyst/admin can record an executive summary, business impact, root-cause status (unknown/hypothesis/analyst-confirmed), supporting findings, recommendations and uncertainty. Saves require the current case version; closed cases remain read-only. Narrative revisions are retained in case timeline data. Supporting evidence must be cited in the analyst text; a selected status is an analyst assertion, not automated proof.

`POST /api/incidents/{id}/report-narrative` saves these fields with `expected_version`. `GET /api/incidents/{id}/report.pdf` renders the report; `GET /api/incidents/{id}/report.json` exports its structured snapshot. Viewer exports remain summary-only and omit private narratives and investigation/evidence/response histories. Analysts/admins receive only explicitly case-linked records. Linked Wazuh source events/rules and all stored technique mappings are included; older rules may lack event-level lineage. Integrity results are recorded checks, not a fresh verification during export. Original-file hashes and local custody validation do not prove off-platform custody. Response approvals, dry runs, simulated steps and recorded outcomes are labeled separately.

Reports disclose the latest-200-note/first-500-case-activity detail limits and refer to paginated APIs for the rest. Source timestamps, ingestion timestamps and case actions have different meanings; their chronology does not itself establish an attacker sequence. No reputation service is queried during report generation.

See [measured results](../benchmarks/RESULTS.md), [reproduction and methodology](../benchmarks/README.md), and [dataset description](../datasets/README.md). These repository artifacts contain actual precision/recall/F1/FPR, alert persistence delay, ingestion throughput, API timings, hardware/software metadata, dataset/source hashes and statement/branch coverage. The synthetic ML baselines currently underperform the rules on held-out F1; they remain review indicators and have not justified replacing rules. No real-world accuracy claim is made.

Development/test setup now requires `python -m pip install -r backend/requirements-dev.txt` (adds coverage.py and PDF extraction checks). The complete suite passes **123 tests**, and CI measures backend coverage separately on Linux/Windows. Frontend build and local browser checks validate the report narrative form; frontend test coverage is not included in the backend percentage. Restart the backend to initialize the additive `report_narratives` table.
