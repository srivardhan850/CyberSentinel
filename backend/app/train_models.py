"""Train locally and publish measured, held-out metrics. Never trains via API."""
import argparse
import hashlib
import json
import os
import platform
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score
from sklearn.model_selection import GroupShuffleSplit

from .detector import detect
from .machine_learning import SCHEMA_VERSION, FEATURE_NAMES, features, document, fit_models, model_directory

ROOT = Path(__file__).resolve().parents[2]


def load_dataset(path):
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if len(rows) < 40:
        raise ValueError("Provide at least 40 labeled windows.")
    ids = set()
    for row in rows:
        if not isinstance(row.get("id"), str) or row["id"] in ids:
            raise ValueError("Each row requires a unique string id.")
        ids.add(row["id"])
        if type(row.get("label")) is not int or row["label"] not in (0, 1) or not isinstance(row.get("content"), str) or not row["content"].strip() or not isinstance(row.get("group"), str) or not row["group"].strip():
            raise ValueError("Each row needs content, group and a 0/1 label.")
    return rows


def split_dataset(rows):
    # Fixed split: do not select a seed based on the held-out score.
    train, test = next(GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=42).split(rows, groups=[r["group"] for r in rows]))
    training, heldout = [rows[i] for i in train], [rows[i] for i in test]
    if any({r["label"] for r in subset} != {0, 1} for subset in (training, heldout)):
        raise ValueError("Both partitions must contain benign and malicious windows; revise dataset groups, not the score-based seed.")
    fingerprints = lambda subset: {hashlib.sha256(document(r["content"]).encode()).hexdigest() for r in subset}
    if fingerprints(training) & fingerprints(heldout):
        raise ValueError("Duplicate normalized documents cross the train/test boundary.")
    return training, heldout


def metrics(y, predicted, seconds):
    tn, fp, fn, tp = confusion_matrix(y, predicted, labels=[0, 1]).ravel()
    return {"precision": float(precision_score(y, predicted, zero_division=0)), "recall": float(recall_score(y, predicted, zero_division=0)),
            "f1": float(f1_score(y, predicted, zero_division=0)), "false_positive_rate": float(fp / (fp + tn)) if fp+tn else None,
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
            "evaluation_seconds": seconds, "windows_per_second": len(y)/seconds if seconds else None}


def train(dataset, output, report_path):
    rows = load_dataset(dataset)
    training, heldout = split_dataset(rows)
    started = time.perf_counter()
    bundle = fit_models([r["content"] for r in training], [r["label"] for r in training])
    fit_seconds = time.perf_counter() - started
    contents, y = [r["content"] for r in heldout], [r["label"] for r in heldout]
    evaluations = {}
    # Timings include parsing / feature extraction, not HTTP or collection latency.
    for name in ("rules", "isolation_forest", "tfidf_logistic_regression"):
        start = time.perf_counter()
        if name == "rules":
            predictions = [int(bool(detect(c))) for c in contents]
        elif name == "isolation_forest":
            predictions = (bundle["isolation_forest"].predict(np.array([features(c) for c in contents])) == -1).astype(int)
        else:
            predictions = bundle["text_baseline"].predict([document(c) for c in contents])
        evaluations[name] = metrics(y, predictions, time.perf_counter()-start)
    report = {
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(), "dataset": dataset.name,
        "dataset_sha256": hashlib.sha256(dataset.read_bytes()).hexdigest(),
        "dataset_kind": sorted({r.get("provenance", "unspecified") for r in rows}),
        "unit": "one labeled log window", "seed": 42, "train_size": len(training), "test_size": len(heldout),
        "train_groups": sorted({r["group"] for r in training}), "test_groups": sorted({r["group"] for r in heldout}),
        "train_ids": [r["id"] for r in training], "test_ids": [r["id"] for r in heldout],
        "train_class_counts": {str(label): sum(r["label"] == label for r in training) for label in (0,1)},
        "test_class_counts": {str(label): y.count(label) for label in (0,1)},
        "methodology": "Fixed grouped split requesting 30% of scenario families for testing (rounded up to whole groups). TF-IDF and Logistic Regression fit only training data. Isolation Forest fits benign training windows only. No test-set threshold tuning; anomaly threshold 0, classifier threshold 0.5. Rules flag a window when any finding is emitted. Built-in rule defaults are used, not per-user suppressions.",
        "features": FEATURE_NAMES, "training_seconds": fit_seconds, "results": evaluations,
        "environment": {"python": platform.python_version(), "sklearn": sklearn.__version__, "numpy": np.__version__,
                        "os": platform.platform(), "cpu": platform.processor(), "cpu_model":cpu_model(), "logical_cpus": os.cpu_count(),
                        "ram_bytes": physical_memory()},
        "limitations": ["Synthetic, hand-labeled scenario windows are a smoke evaluation, not real-world accuracy.",
                        "Scenario-family holdout and duplicate checks reduce template leakage but cannot remove generator bias.",
                        "Anomaly means unusual relative to training, not malicious. Class scores are not calibrated probabilities.",
                        "Missing timestamps default off-hours fraction to zero; missing ports/bytes default to zero.",
                        "Window counts are comparable only at similar collection durations. Latency is model batch evaluation time, not end-to-end detection delay.",
                        "No cross-validation, independent external corpus or deployment drift evaluation has been performed."]}
    output.mkdir(parents=True, exist_ok=True)
    model_id = uuid.uuid4().hex
    artifact = output / f"{model_id}.joblib"
    joblib.dump(bundle, artifact)
    metadata = {"schema_version": SCHEMA_VERSION, "model_id": model_id, "sklearn_version": sklearn.__version__,
                "artifact": artifact.name, "artifact_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
                "evaluation": report}
    temporary = output / f"{model_id}.json.tmp"
    temporary.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    os.replace(temporary, output / "latest.json")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def cpu_model():
    if sys.platform=="win32":
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                return winreg.QueryValueEx(key,"ProcessorNameString")[0].strip()
        except OSError:pass
    return platform.processor() or None


def physical_memory():
    if sys.platform == "win32":
        import ctypes
        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [(name, ctypes.c_ulonglong) for name in ("total", "available", "page_total", "page_available", "virtual_total", "virtual_available", "extended")]
        status = MemoryStatus()
        status.length = ctypes.sizeof(status)
        return int(status.total) if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)) else None
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, default=ROOT / "datasets" / "synthetic_windows.jsonl")
    parser.add_argument("--output", type=Path, default=model_directory())
    parser.add_argument("--report", type=Path, default=ROOT / "benchmarks" / "ml_evaluation.json")
    args = parser.parse_args()
    result = train(args.dataset, args.output, args.report)
    print(json.dumps({"train_size": result["train_size"], "test_size": result["test_size"], "results": result["results"]}, indent=2))


if __name__ == "__main__":
    main()
