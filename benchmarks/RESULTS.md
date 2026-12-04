# Measured lab results

Measured (UTC): 2026-12-04T12:53:14.040326+00:00. This is a synthetic local smoke evaluation, not production accuracy or capacity.

Base Git revision: `b741267b59e701660926bf4935ddeffba14d2fbd`; working tree dirty: `True`. These measurements include the uncommitted Modules 1–12 implementation, not just that base revision.

## Hardware and execution environment

- CPU: 12th Gen Intel(R) Core(TM) i3-1220P; 12 logical processors.
- Total physical RAM: 7.69 GiB (not available/allocated RAM).
- OS: Windows-10-10.0.26300-SP0; architecture: AMD64.
- Python 3.10.10; scikit-learn 1.7.2; NumPy 2.2.6; FastAPI 0.115.6; SQLAlchemy 2.0.36.
- Temporary file-backed SQLite, one sequential in-process TestClient, trained synthetic ML previews enabled. Background load and power settings uncontrolled.

## Detection quality

Dataset SHA-256: `1d6e3f082eec69605dc3ed290cd536032a21e6a4192a6c56a85a882123357c97`. Unit: one labeled log window. Training: 192 windows; held-out: 96 windows. Held-out class counts: {'0': 72, '1': 24} (0 benign, 1 malicious).

| Detector | Precision | Recall | F1 | False positive rate | TN / FP / FN / TP |
| --- | ---: | ---: | ---: | ---: | --- |
| rules | 0.6667 | 1.0000 | 0.8000 | 0.1667 | 60 / 12 / 0 / 24 |
| isolation_forest | 1.0000 | 0.2500 | 0.4000 | 0.0000 | 72 / 0 / 18 / 6 |
| tfidf_logistic_regression | 0.1667 | 0.5000 | 0.2500 | 0.8333 | 12 / 60 / 12 / 12 |

A window is positive if any rule finding is emitted; model predictions use the same window labels. Metrics do not describe per-alert correctness, independent real-world data, or calibrated confidence. Family holdout reduces direct template leakage but does not eliminate synthetic generator bias.

## Processing measurements

288 measured ingestion requests, 2220 normalized events, 360 findings; 3 repeats of the held-out windows. Three initial warm-up requests excluded from timing, retained in the temporary database.

Ingestion throughput: **383.13 events/second** across 5.794 seconds, including the whole sequential request loop and ML previews. This is not a saturation/load test.

| Measurement | Samples | Median (ms) | p95 (ms) |
| --- | ---: | ---: | ---: |
| Ingestion API response | 288 | 18.867 | 28.095 |
| Handler entry to persisted alerts | 108 | 7.807 | 13.309 |
| /api/dashboard/overview | 20 | 11.251 | 12.557 |
| /api/events/search?limit=50 | 20 | 14.945 | 16.960 |
| /api/alerts/search?limit=50 | 20 | 66.878 | 82.620 |

Detection delay measures one request-level interval for alert-producing batches, from validated handler entry to database commit. It excludes request transfer, authentication, source/collector delay and the subsequent ML preview. Benign batches with no alerts are excluded rather than assigned zero delay. API timings include in-process authentication and serialization, but exclude TCP/TLS/reverse-proxy overhead.

## Automated coverage

Coverage timestamp: 2026-12-04T18:09:33.428657. Backend application statements and branches measured with coverage.py 7.16.2.

- Statement coverage: 3085/3306 = 93.32%.
- Branch coverage: 588/734 = 80.11%.
- Combined coverage.py total: 90.92%.
- Scope is backend/app only; frontend JavaScript, collector PowerShell, dependency code and subprocess code are not counted. Coverage is exercised code, not proof of correctness.

See [methodology and reproduction](README.md), [dataset description](../datasets/README.md), and the raw [ML](ml_evaluation.json), [performance](performance.json), and [coverage](coverage.json) measurements.
