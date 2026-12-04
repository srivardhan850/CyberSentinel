# Evaluation methodology and reproduction

Run from the repository root using a Python environment with the development requirements installed. On this Windows workspace, the existing interpreter is `backend\.venv\Scripts\python.exe`; replace `python` below with that path when needed.

```powershell
python -m pip install -r backend/requirements-dev.txt
python -m coverage run -m pytest -q
python -m coverage report
python -m coverage json
python benchmarks/evaluate.py
python benchmarks/summarize.py
```

Run tests and the benchmark sequentially, with no other project workloads intentionally running. `evaluate.py` accepts `--repeats 1..20` (default 3) and `--output <directory>`. The default writes actual ML/performance measurements to this folder. It uses a fresh temporary file-backed SQLite database, temporary trained models and a synthetic analyst identity; it does not use the configured project database or replace deployed models. Temporary resources are removed after the process. Run it as a fresh Python process so its environment configuration precedes application imports. No external providers, SMTP or host actions are enabled.

The dataset and grouped training/test split are described in [datasets/README.md](../datasets/README.md). Read [RESULTS.md](RESULTS.md) alongside its raw JSON files; the summary is generated directly from those measurements. Committing these artifacts makes them available with the repository. This work does not push or publish to a remote GitHub repository.

## Detection quality

A positive prediction means one labeled window is flagged, not a confirmed compromise. Rules flag when any finding is emitted. Isolation Forest uses its fixed anomaly threshold; logistic regression uses its fixed class threshold. The confusion matrix always uses labels [0, 1]. For each detector:

- Precision = TP / (TP + FP).
- Recall = TP / (TP + FN).
- F1 = 2 * precision * recall / (precision + recall).
- False positive rate = FP / (FP + TN).

Precision/recall/F1 use zero when the respective denominator is zero; FPR is null if no benign examples exist. The raw confusion matrices make all denominators reviewable. Evaluation wall time includes parsing/features but is not ingestion latency. No test-set threshold tuning or invented accuracy values are used.

## Timing and throughput

The benchmark sends every held-out window in dataset order for three sequential repetitions by default. Three initial warm-up requests are excluded; their records remain in the isolated database. Repeated ingestion intentionally creates additional records. The production log route runs rules, persistence and trained ML previews. Timing uses `perf_counter`, with no coverage instrumentation during the benchmark.

Ingestion throughput is total returned normalized-event counts divided by measured request-loop wall seconds. It includes client request handling, authentication, database writes, rule processing, ML previews and JSON serialization. It is a single-client smoke measurement, not maximum capacity.

Detection latency is handler entry after FastAPI validation/authentication to the database commit containing the batch's findings. The route exposes this monotonic interval in `processing.ingestion_to_persisted_alert_ms`. There is one sample per alert-producing request, not per event/finding. No-alert requests return null. This excludes source event age, collector scheduling, request transfer/authentication, broadcast and subsequent ML work. Do not describe it as source-to-alert or end-to-end detection delay.

API response measurements are TestClient wall times: median, p95, min, max and sample counts. Read endpoints each get one excluded warm-up and 20 measured requests after ingestion. TestClient is in-process ASGI; network/TLS, a reverse proxy and browser rendering are excluded. No concurrency, sustained-load, cold-start or external-service claims are supported. NumPy percentiles use its default linear interpolation.

## Coverage and provenance

Coverage.py measures statements and branches under `backend/app` during the complete pytest suite. The summary separates statement coverage, branch coverage and the combined coverage.py percentage. The raw JSON has per-file covered/missing lines and branches. Frontend JavaScript, collector PowerShell, dependencies and separately launched processes are outside that percentage. A covered line is not proof of a valid security control.

CI runs the backend suite with coverage on Linux and Windows, saves a per-OS JSON artifact and builds the frontend. Performance benchmarks are intentionally manual because shared-runner timing would not be comparable to this laptop. The checked-in measurements identify total RAM, CPU model/logical CPUs, OS, interpreter/library versions, dataset hash, base Git revision, dirty status and SHA-256 hashes of evaluated backend/benchmark sources. No machine hostname, credentials or production telemetry are included. Background load, thermal state and power settings are uncontrolled; repeat locally before comparing changes.

## Reporting validation

Tests extract PDF text rather than merely checking a PDF header. They cover all required sections, literal untrusted markup, long-text pagination, case membership, role-based redaction, optimistic narrative edits, closed-case protection, multiple MITRE mappings, source-event lineage, expired intelligence, vault verification and distinct dry-run/approved simulated actions. Reports use recorded integrity checks without silently rehashing originals. Existing notes/timeline pagination limits are disclosed in each analyst report.
