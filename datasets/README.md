# Dataset description

`synthetic_windows.jsonl` contains 288 inert, hand-labeled log windows across 24 scenario families, with 12 variants per family. Half the families are benign and half malicious by the generator's classroom scenario definition. Labels are not independent analyst adjudications of real attacks.

Each JSONL row has a unique `id`, a scenario-family `group`, a `label` (0 benign, 1 malicious), a provenance string and multiline `content`. The evaluation unit is a whole window, which can contain several normalized events. A detector need only emit one finding to mark a window positive. This does not measure correctness of individual findings or identify which event caused a detection.

Sources include synthetic Windows authentication/account/task/process events, web access logs, firewall port activity and outbound-volume records. Benign scenarios include typos, approved account/task changes, night shifts, maintenance scripts and backups. Malicious scenarios contain inert indicators for repeated failures, encoded scripting, audit clearing, credential access, recovery inhibition, remote/proxy execution, scheduled tasks, unusual outbound activity, port sweeps and web attack patterns. Strings are not executed. The generator uses documentation/lab addresses and synthetic host/user identifiers; it collects no telemetry.

Reproduce from the repository root:

```powershell
python datasets/generate_synthetic.py
```

The deterministic generator is [generate_synthetic.py](generate_synthetic.py). Compare the generated file SHA-256 with `benchmarks/ml_evaluation.json` before comparing results. Generation changes can invalidate an old evaluation even when filenames match.

The fixed split uses GroupShuffleSplit with random_state 42 and a requested 30% test-family fraction, rounded to whole groups. It yields 192 training and 96 held-out windows. Entire scenario families stay on one side; normalized document duplicates across the boundary are rejected. TF-IDF vocabulary/classifier training uses training data only; Isolation Forest fits benign training windows only. Both partitions must contain both labels. IDs, groups, class counts, dataset hash, thresholds and environment are recorded in the raw report. No seed or threshold is selected based on the test score.

These small, balanced synthetic scenarios underrepresent normal operational diversity, class imbalance, unseen attacks, noise, source drift and adversarial evasion. Shared generator assumptions can remain across families. A held-out family may be unlike any training family. No external corpus, cross-validation or production validation is claimed. Future evaluation should use authorized independently labeled lab telemetry, documented analyst agreement and a new untouched test partition.
