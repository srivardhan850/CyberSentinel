"""Render the checked-in measurements without hand-copying headline numbers."""
import json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
base=ROOT/"benchmarks"
ml=json.loads((base/"ml_evaluation.json").read_text())
perf=json.loads((base/"performance.json").read_text())
coverage=json.loads((base/"coverage.json").read_text())
env=perf["environment"];totals=coverage["totals"]
lines=["# Measured lab results","",f"Measured (UTC): {perf['evaluated_at_utc']}. This is a synthetic local smoke evaluation, not production accuracy or capacity.","",
       f"Base Git revision: `{perf['git_head']}`; working tree dirty: `{perf['working_tree_dirty']}`. These measurements include the uncommitted Modules 1–12 implementation, not just that base revision.","",
       "## Hardware and execution environment","",
       f"- CPU: {env.get('cpu_model') or env['cpu']}; {env['logical_cpus']} logical processors.",
       f"- Total physical RAM: {env['ram_bytes']/1024**3:.2f} GiB (not available/allocated RAM)." if env['ram_bytes'] else "- Physical RAM unavailable.",
       f"- OS: {env['os']}; architecture: {env['machine_architecture']}.",
       f"- Python {env['python']}; scikit-learn {env['sklearn']}; NumPy {env['numpy']}; FastAPI {env['fastapi']}; SQLAlchemy {env['sqlalchemy']}.",
       "- Temporary file-backed SQLite, one sequential in-process TestClient, trained synthetic ML previews enabled. Background load and power settings uncontrolled.","",
       "## Detection quality","",
       f"Dataset SHA-256: `{ml['dataset_sha256']}`. Unit: one labeled log window. Training: {ml['train_size']} windows; held-out: {ml['test_size']} windows. Held-out class counts: {ml['test_class_counts']} (0 benign, 1 malicious).", "",
       "| Detector | Precision | Recall | F1 | False positive rate | TN / FP / FN / TP |","| --- | ---: | ---: | ---: | ---: | --- |"]
for name,result in ml["results"].items():
    cm=result["confusion_matrix"]
    lines.append(f"| {name} | {result['precision']:.4f} | {result['recall']:.4f} | {result['f1']:.4f} | {result['false_positive_rate']:.4f} | {cm['tn']} / {cm['fp']} / {cm['fn']} / {cm['tp']} |")
lines += ["","A window is positive if any rule finding is emitted; model predictions use the same window labels. Metrics do not describe per-alert correctness, independent real-world data, or calibrated confidence. Family holdout reduces direct template leakage but does not eliminate synthetic generator bias.","",
          "## Processing measurements","",f"{perf['ingestion']['requests']} measured ingestion requests, {perf['ingestion']['events']} normalized events, {perf['ingestion']['alerts']} findings; {perf['repeats']} repeats of the held-out windows. Three initial warm-up requests excluded from timing, retained in the temporary database.","",
          f"Ingestion throughput: **{perf['ingestion']['events_per_second']:.2f} events/second** across {perf['ingestion']['wall_seconds']:.3f} seconds, including the whole sequential request loop and ML previews. This is not a saturation/load test.","",
          "| Measurement | Samples | Median (ms) | p95 (ms) |","| --- | ---: | ---: | ---: |"]
for label,result in [("Ingestion API response",perf["ingestion"]["request_time"]),("Handler entry to persisted alerts",perf["detection_latency"]),*perf["api_response_times"].items()]:
    lines.append(f"| {label} | {result['samples']} | {result['median_ms']:.3f} | {result['p95_ms']:.3f} |")
lines += ["","Detection delay measures one request-level interval for alert-producing batches, from validated handler entry to database commit. It excludes request transfer, authentication, source/collector delay and the subsequent ML preview. Benign batches with no alerts are excluded rather than assigned zero delay. API timings include in-process authentication and serialization, but exclude TCP/TLS/reverse-proxy overhead.","",
          "## Automated coverage","",f"Coverage timestamp: {coverage['meta']['timestamp']}. Backend application statements and branches measured with coverage.py {coverage['meta']['version']}.","",
          f"- Statement coverage: {totals['covered_lines']}/{totals['num_statements']} = {100*totals['covered_lines']/totals['num_statements']:.2f}%.",
          f"- Branch coverage: {totals['covered_branches']}/{totals['num_branches']} = {100*totals['covered_branches']/totals['num_branches']:.2f}%.",
          f"- Combined coverage.py total: {totals['percent_covered']:.2f}%.",
          "- Scope is backend/app only; frontend JavaScript, collector PowerShell, dependency code and subprocess code are not counted. Coverage is exercised code, not proof of correctness.","",
          "See [methodology and reproduction](README.md), [dataset description](../datasets/README.md), and the raw [ML](ml_evaluation.json), [performance](performance.json), and [coverage](coverage.json) measurements.",""]
(base/"RESULTS.md").write_text("\n".join(lines),encoding="utf-8")
print("Updated benchmarks/RESULTS.md")
