import json
from pathlib import Path

import joblib
import pytest

from app.machine_learning import features, score, model_status, load_bundle, document
from app.train_models import load_dataset, split_dataset, train

DATASET = Path(__file__).resolve().parents[2] / "datasets" / "synthetic_windows.jsonl"


@pytest.fixture(scope="module")
def trained(tmp_path_factory):
    directory = tmp_path_factory.mktemp("models")
    report = train(DATASET, directory, directory / "report.json")
    return directory, report


def test_group_split_and_training_only_vocabulary(trained):
    directory, report = trained
    assert not set(report["train_groups"]) & set(report["test_groups"])
    assert not set(report["train_ids"]) & set(report["test_ids"])
    metadata = json.loads((directory / "latest.json").read_text())
    bundle = joblib.load(directory / metadata["artifact"])
    training, heldout = split_dataset(load_dataset(DATASET))
    assert bundle["isolation_forest"].max_samples_ == sum(r["label"] == 0 for r in training)
    vocabulary = bundle["text_baseline"].steps[0][1].vocabulary_
    train_documents = "\n".join(document(r["content"]) for r in training).lower()
    for token in vocabulary:
        assert all(part in train_documents for part in token.split())
    for metrics in report["results"].values():
        assert sum(metrics["confusion_matrix"].values()) == len(heldout)
        assert all(0 <= metrics[key] <= 1 for key in ("precision","recall","f1","false_positive_rate"))


def test_inference_is_reproducible_and_separate_from_rules(trained, monkeypatch):
    directory, _ = trained
    monkeypatch.setenv("ML_MODEL_DIR",str(directory))
    content = load_dataset(DATASET)[0]["content"]
    assert model_status()["trained"]
    first, second = score(content), score(content)
    assert first == second and first["available"]
    assert set(first["features"]) == set(("failed_login_count","distinct_destination_ports","event_count","off_hours_fraction","outbound_bytes","suspicious_process_count"))
    assert 0 <= first["logistic_regression"]["positive_class_score"] <= 1


def test_numeric_features():
    logs = "\n".join(f"2026-01-01T01:00:00Z firewall SRC=192.0.2.1 DPT={port}" for port in (80,443))
    logs += "\nnetwork bytes_out=12345\nprocess=powershell.exe -enc REDACTED"
    result = features(logs)
    assert result[1:] == [2,4,1.0,12345,1]
    assert features("network bytes_out=" + "9"*5000)[4] == 2**63-1


def test_duplicate_documents_across_groups_are_rejected():
    rows = [{"id":str(i),"group":f"group-{i}","label":i%2,"content":"identical document"} for i in range(40)]
    with pytest.raises(ValueError, match="Duplicate normalized documents"):
        split_dataset(rows)


def test_tampered_artifact_is_rejected(trained,tmp_path,monkeypatch):
    directory, _ = trained
    metadata = json.loads((directory / "latest.json").read_text())
    (tmp_path / "latest.json").write_text(json.dumps(metadata))
    (tmp_path / metadata["artifact"]).write_bytes(b"invalid artifact")
    monkeypatch.setenv("ML_MODEL_DIR",str(tmp_path))
    load_bundle.cache_clear()
    result = score("test window")
    assert not result["available"] and "integrity" in result["detail"]
