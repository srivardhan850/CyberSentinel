"""Small, reproducible ML baselines; indicators for analyst review only."""
import hashlib
import json
import os
import re
from functools import lru_cache
from pathlib import Path

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from ..detection.rule_engine import parse_logs

FEATURE_NAMES = ["failed_login_count", "distinct_destination_ports", "event_count", "off_hours_fraction",
                 "outbound_bytes", "suspicious_process_count"]
SCHEMA_VERSION = 1
from ..config import ROOT_DIR
DEFAULT_MODEL_DIR = ROOT_DIR / "data" / "ml"


def model_directory():
    return Path(os.getenv("ML_MODEL_DIR", str(DEFAULT_MODEL_DIR)))


def features(content):
    events = parse_logs(content)
    times = [e.timestamp for e in events if e.timestamp]
    byte_values = re.findall(r'\bbytes_out["\s]*[=:]["\s]*(\d+)', content, re.I)
    # Saturate implausibly large counters before conversion to numeric model input.
    outbound = min(2**63-1, sum(min(int(v), 2**63-1) if len(v) <= 19 else 2**63-1 for v in byte_values))
    suspicious = sum(bool(re.search(r"(?i)(?:powershell.*(?:-enc|frombase64string)|mshta\.exe|mimikatz|vssadmin\.exe.*delete)", e.text)) for e in events)
    return [sum(e.failed_auth for e in events), len({e.dest_port for e in events if e.dest_port}), len(events),
            sum(t.hour < 6 or t.hour >= 22 for t in times) / len(times) if times else 0.0, outbound, suspicious]


def document(content):
    # Remove per-record identifiers and timestamps that would encourage memorization.
    text = re.sub(r'"(?:record_id|timestamp|host|IpAddress|TargetUserName|SubjectUserName)"\s*:\s*(?:"[^"]*"|\d+)', '"identity":"redacted"', content)
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "ip_address", text)
    return text


def fit_models(contents, labels):
    values = np.array([features(c) for c in contents], dtype=float)
    y = np.array(labels)
    if set(y.tolist()) != {0, 1} or sum(y == 0) < 10:
        raise ValueError("Training requires both labels and at least ten benign windows.")
    anomaly = IsolationForest(n_estimators=100, contamination=0.05, random_state=42, n_jobs=1)
    anomaly.fit(values[y == 0])
    baseline = make_pipeline(TfidfVectorizer(ngram_range=(1, 2), max_features=10000, sublinear_tf=True),
                             LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42))
    baseline.fit([document(c) for c in contents], y)
    return {"isolation_forest": anomaly, "text_baseline": baseline}


def model_status():
    path = model_directory() / "latest.json"
    if not path.exists():
        return {"trained": False, "detail": "Run python -m backend.app.train_models to train and evaluate the baselines."}
    try:
        metadata = json.loads(path.read_text(encoding="utf-8"))
        compatible = metadata["schema_version"] == SCHEMA_VERSION and metadata["sklearn_version"] == sklearn.__version__
        filename = metadata.get("artifact", "")
        if not re.fullmatch(r"[a-f0-9]{32}\.joblib", filename) or not (model_directory() / filename).is_file():
            return {"trained": False, "detail": "Model artifact is missing or invalid. Retrain locally."}
        return {**metadata, "trained": compatible, "detail": "Ready for analyst review." if compatible else "Model version mismatch. Retrain with this environment."}
    except (OSError, ValueError, KeyError):
        return {"trained": False, "detail": "Model metadata is invalid. Retrain locally."}


@lru_cache(maxsize=2)
def load_bundle(path, digest):
    file = Path(path)
    if hashlib.sha256(file.read_bytes()).hexdigest() != digest:
        raise ValueError("Model artifact integrity check failed.")
    # Only locally generated files in ML_MODEL_DIR are accepted. Never load uploaded pickle/joblib files.
    return joblib.load(file)


def score(content):
    status = model_status()
    if not status["trained"]:
        return {"available": False, "detail": status["detail"]}
    filename = status.get("artifact", "")
    if not re.fullmatch(r"[a-f0-9]{32}\.joblib", filename):
        return {"available": False, "detail": "Invalid local model artifact name."}
    try:
        bundle = load_bundle(str(model_directory() / filename), status["artifact_sha256"])
        values = features(content)
        anomaly = float(bundle["isolation_forest"].decision_function([values])[0])
        probability = float(bundle["text_baseline"].predict_proba([document(content)])[0, 1])
        return {"available": True, "model_id": status["model_id"], "features": dict(zip(FEATURE_NAMES, values)),
                "isolation_forest": {"anomalous": anomaly < 0, "decision_score": anomaly},
                "logistic_regression": {"flagged": probability >= 0.5, "positive_class_score": probability},
                "limitations": "Experimental model scores, not calibrated threat probabilities. Synthetic-data results do not establish real-world accuracy. No response is executed."}
    except (OSError, ValueError, KeyError):
        return {"available": False, "detail": "Local model is missing, incompatible or failed its integrity check. Retrain locally."}
