import hashlib
import json

import joblib
import numpy as np
import pytest

from train_lstm import VOCAB_SIZE, DnsLstm
from train_models import ARTIFACTS, training_fingerprints, training_names, verify_artifact_manifest


class ConstantClassifier:
    def __init__(self, value):
        self.value = value

    def set_params(self, **kwargs):
        return self

    def predict(self, rows):
        return np.full(len(rows), self.value)


class IdentityScaler:
    def transform(self, rows):
        return rows


def write_valid_manifest(path):
    artifacts = {}
    for filename in ARTIFACTS:
        content = filename.encode()
        (path / filename).write_bytes(content)
        artifacts[filename] = hashlib.sha256(content).hexdigest()
    (path / "training_manifest.json").write_text(json.dumps({
        "version": 2, "artifacts": artifacts,
        "sources": [{"path": "capture.csv", "sha256": "a" * 64}],
        "leakage": {"names": ["b" * 64], "domains": ["c" * 64], "sessions": ["d" * 64]},
        "model_versions": {"python": "3.11", "pandas": "2", "scikit_learn": "1", "torch": "2"},
    }), encoding="utf-8")


def test_artifact_verification_accepts_complete_matching_manifest(tmp_path):
    write_valid_manifest(tmp_path)

    assert verify_artifact_manifest(tmp_path) == {"a" * 64}


def test_artifact_verification_rejects_modified_artifact(tmp_path):
    write_valid_manifest(tmp_path)
    (tmp_path / ARTIFACTS[0]).write_bytes(b"changed")

    with pytest.raises(ValueError, match="does not match"):
        verify_artifact_manifest(tmp_path)


def test_hybrid_loader_rejects_tampered_artifacts_before_deserialization(tmp_path, monkeypatch):
    write_valid_manifest(tmp_path)
    (tmp_path / ARTIFACTS[0]).write_bytes(b"tampered")
    import hybrid_model

    def forbidden_load(*args, **kwargs):
        raise AssertionError("unverified artifact was deserialized")

    monkeypatch.setattr(hybrid_model.joblib, "load", forbidden_load)
    with pytest.raises(ValueError, match="does not match"):
        hybrid_model.HybridEnsemble(tmp_path)


def test_artifact_verification_rejects_missing_or_incomplete_provenance(tmp_path):
    with pytest.raises((ValueError, OSError, json.JSONDecodeError)):
        verify_artifact_manifest(tmp_path)
    (tmp_path / "training_manifest.json").write_text('{"version": 1}', encoding="utf-8")
    with pytest.raises(ValueError, match="Invalid training provenance"):
        verify_artifact_manifest(tmp_path)


def test_hybrid_model_loads_verified_artifacts_and_scores_names(tmp_path):
    torch = pytest.importorskip("torch")
    joblib.dump(ConstantClassifier(0), tmp_path / "rf_model.joblib")
    joblib.dump(ConstantClassifier(-1), tmp_path / "iso_forest.joblib")
    joblib.dump(IdentityScaler(), tmp_path / "scaler.joblib")
    model = DnsLstm(VOCAB_SIZE)
    torch.save(model.state_dict(), tmp_path / "lstm_model.pth")
    artifacts = {filename: hashlib.sha256((tmp_path / filename).read_bytes()).hexdigest()
                 for filename in ARTIFACTS}
    (tmp_path / "training_manifest.json").write_text(json.dumps({
        "version": 2,
        "artifacts": artifacts,
        "sources": [{"path": "synthetic-training.csv", "sha256": "a" * 64}],
        "leakage": {"names": [], "domains": [], "sessions": []},
        "model_versions": {"python": "3.11", "pandas": "2", "scikit_learn": "1", "torch": "2"},
    }), encoding="utf-8")

    from hybrid_model import HybridEnsemble

    result = HybridEnsemble(tmp_path).predict("www.example.com")

    assert result["rf_pred"] == 0
    assert result["iso_pred"] == 1
    assert 0 <= result["lstm_prob"] <= 1


def test_training_manifest_records_only_hashed_labeled_session_domains(tmp_path):
    capture = tmp_path / "training.csv"
    capture.write_text(
        "timestamp,client,server,qname,qtype\n"
        "1,192.0.2.10,192.0.2.53,a.tunnel.example.com,A\n"
        "2,192.0.2.10,192.0.2.53,b.tunnel.example.com,TXT\n",
        encoding="utf-8",
    )
    benign = tmp_path / "benign.csv"
    benign.write_text(
        "timestamp,client,server,qname,qtype\n"
        "3,192.0.2.11,192.0.2.53,www.benign.example.net,A\n",
        encoding="utf-8",
    )
    manifest = tmp_path / "train.json"
    manifest.write_text(json.dumps({
        "role": "train",
        "captures": [{"path": "training.csv", "sessions": [{"domain": "tunnel.example.com"}]},
                     {"path": "benign.csv", "sessions": []}],
    }), encoding="utf-8")

    names, sources, ambiguous, positive_sessions, domains, benign_groups = training_names(manifest, None)
    leakage = training_fingerprints(positive_sessions, domains, benign_groups, names[0])

    assert names[1] == {"a.tunnel.example.com", "b.tunnel.example.com"}
    assert names[0] == {"www.benign.example.net"}
    assert len(sources) == 2
    assert all(source["path"] in {"training.csv", "benign.csv"} for source in sources)
    assert ambiguous == 0
    assert len(leakage["domains"]) == 3
    assert "tunnel.example.com" not in str(leakage)


def test_training_fingerprints_include_only_benign_domains_used_by_sampling():
    positive = [{"a.tunnel.example.com", "b.tunnel.example.com"}]
    domains = ["tunnel.example.com"]
    benign_groups = [{"used.example.net", "not-sampled.example.org"}]
    leakage = training_fingerprints(positive, domains, benign_groups, {"used.example.net"})

    assert len(leakage["names"]) == 3
    assert len(leakage["domains"]) == 3
