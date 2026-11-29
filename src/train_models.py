"""Build a set of models from labeled training captures and record their sources."""

import csv
import json
import platform
import random
import re
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Iterator

from dns_sentinel.dns_events import Session, normalize_name, read_queries
from features import extract_features
from project_paths import sha256_file
from split_integrity import fingerprint_sessions, merge_fingerprints

ARTIFACTS = ("rf_model.joblib", "iso_forest.joblib", "scaler.joblib", "lstm_model.pth")


def read_domain_column(path: Path) -> Iterator[str]:
    """Read valid names from a CSV file's ``Domain`` column."""
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if "Domain" not in (reader.fieldnames or ()):
            raise ValueError(f"{path}: missing Domain column")
        for row in reader:
            if name := normalize_name(row["Domain"] or ""):
                yield name


def verify_artifact_manifest(output: Path) -> set[str]:
    """Validate a model directory and return its training source digests."""
    manifest_data = load_training_manifest(output)
    return {source["sha256"] for source in manifest_data["sources"]}


def load_training_manifest(output: Path) -> dict[str, Any]:
    """Read and validate artifact hashes and model-training provenance."""
    manifest_data = json.loads((output / "training_manifest.json").read_text(encoding="utf-8"))
    if (manifest_data.get("version") not in {1, 2}
            or set(manifest_data.get("artifacts", {})) != set(ARTIFACTS)
            or not isinstance(manifest_data.get("sources"), list) or not manifest_data["sources"]):
        raise ValueError("Invalid training provenance")
    for source in manifest_data["sources"]:
        if (not isinstance(source, dict) or not source.get("path")
                or not re.fullmatch(r"[0-9a-f]{64}", source.get("sha256", ""))):
            raise ValueError("Invalid training source provenance")
    for filename in ARTIFACTS:
        if not re.fullmatch(r"[0-9a-f]{64}", manifest_data["artifacts"].get(filename, "")):
            raise ValueError(f"Invalid artifact digest: {filename}")
        if sha256_file(output / filename) != manifest_data["artifacts"][filename]:
            raise ValueError(f"Model artifact does not match training provenance: {filename}")
    if manifest_data["version"] >= 2:
        leakage = manifest_data.get("leakage", {})
        if set(leakage) != {"names", "domains", "sessions"}:
            raise ValueError("Model provenance has no domain/session leakage fingerprints")
        for values in leakage.values():
            if (not isinstance(values, list)
                    or any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in values)):
                raise ValueError("Invalid model leakage fingerprints")
        if not {"python", "pandas", "scikit_learn", "torch"} <= set(manifest_data.get("model_versions", {})):
            raise ValueError("Model provenance is missing training dependency versions")
    return manifest_data


def training_names(manifest: Path, benign_domains: Path | None = None) -> tuple[
    dict[int, set[str]], list[dict[str, str]], int, list[set[str]], list[str | None], list[set[str]]
]:
    """Load labeled training names and source information from a training manifest."""
    manifest_data = json.loads(manifest.read_text(encoding="utf-8"))
    if manifest_data["role"] != "train" or not manifest_data["captures"]:
        raise ValueError("Training manifest requires role 'train' and a nonempty captures list")
    names_by_label: dict[int, set[str]] = {0: set(), 1: set()}
    source_records: list[dict[str, str]] = []
    positive_session_names = []
    positive_session_domains = []
    benign_source_groups = []
    for capture in manifest_data["captures"]:
        capture_path = (manifest.parent / capture["path"]).resolve()
        sessions = [Session(**fields) for fields in capture["sessions"]]
        matched_sessions = set()
        matched_names = [set() for _ in sessions]
        benign_names = set()
        first_query_time = None
        for query in read_queries(capture_path):
            if first_query_time is None:
                first_query_time = query.timestamp
            if not sessions:
                names_by_label[0].add(query.name)
                benign_names.add(query.name)
                continue
            matching_sessions = [session_index for session_index, session in enumerate(sessions)
                                 if session.matches(query, query.timestamp - first_query_time)]
            if len(matching_sessions) > 1:
                raise ValueError(f"{capture_path}: a query matched more than one labeled training session")
            if matching_sessions:
                session_index = matching_sessions[0]
                matched_sessions.add(session_index)
                names_by_label[1].add(query.name)
                matched_names[session_index].add(query.name)
        if first_query_time is None or len(matched_sessions) != len(sessions):
            raise ValueError(f"{capture_path}: missing DNS queries or labeled session did not match")
        positive_session_names.extend(matched_names)
        positive_session_domains.extend(session.domain for session in sessions)
        if benign_names:
            benign_source_groups.append(benign_names)
        source_records.append({"path": capture_path.name, "sha256": sha256_file(capture_path)})
    if benign_domains:
        csv_domains = set(read_domain_column(benign_domains))
        names_by_label[0].update(csv_domains)
        benign_source_groups.append(csv_domains)
        source_records.append({"path": benign_domains.name, "sha256": sha256_file(benign_domains)})
    if len({source["sha256"] for source in source_records}) != len(source_records):
        raise ValueError("Duplicate training source content")
    ambiguous_names = names_by_label[0] & names_by_label[1]
    names_by_label[0] -= ambiguous_names
    names_by_label[1] -= ambiguous_names
    positive_session_names = [
        {name for name in values if name not in ambiguous_names} for values in positive_session_names
    ]
    benign_source_groups = [
        {name for name in values if name not in ambiguous_names} for values in benign_source_groups
    ]
    if not all(names_by_label.values()):
        raise ValueError("Training needs both benign and positive query names")
    return (names_by_label, source_records, len(ambiguous_names), positive_session_names,
            positive_session_domains, benign_source_groups)


def training_fingerprints(positive_sessions: list[set[str]], positive_session_domains: list[str | None],
                          benign_groups: list[set[str]], sampled_benign: list[str]) -> dict[str, list[str]]:
    """Fingerprint the actual benign rows sampled plus every labeled positive session."""
    sampled = set(sampled_benign)
    used_benign_groups = [group & sampled for group in benign_groups]
    return merge_fingerprints(
        fingerprint_sessions(positive_sessions, positive_session_domains),
        fingerprint_sessions(used_benign_groups),
    )


def main() -> None:
    """Train the optional ensemble and write a versioned provenance manifest."""
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--benign-domains", type=Path, help="Optional source CSV with a Domain column")
    parser.add_argument("--output", type=Path, required=True, help="New directory for the trained models")
    args = parser.parse_args()
    try:
        (names_by_label, source_records, ambiguous_count, positive_session_names,
         positive_session_domains, benign_source_groups) = training_names(
            args.manifest, args.benign_domains
        )
        import pandas as pd
        import sklearn
        import torch

        from train_isolation_forest import train as train_isolation_forest
        from train_lstm import train as train_lstm
        from train_random_forest import train as train_random_forest

        output = args.output.resolve()
        if output.exists():
            raise ValueError(f"Model directory already exists: {output}")
        output.parent.mkdir(parents=True, exist_ok=True)
        seed = 42
        benign_sample = random.Random(seed).sample(
            sorted(names_by_label[0]), min(len(names_by_label[0]), len(names_by_label[1]) * 2)
        )
        leakage = training_fingerprints(
            positive_session_names, positive_session_domains, benign_source_groups, benign_sample
        )
        rows = [{**extract_features(name), "label": label}
                for label, domains in enumerate((benign_sample, sorted(names_by_label[1]))) for name in domains]
        training_frame = pd.DataFrame(rows)
        torch.set_num_threads(1)
        with TemporaryDirectory(dir=output.parent) as scratch:
            staging_directory = Path(scratch) / "models"
            staging_directory.mkdir()
            for model_name, train_model in (
                ("Random Forest", train_random_forest),
                ("Isolation Forest", train_isolation_forest),
                ("character LSTM", train_lstm),
            ):
                print(f"Fitting {model_name}...", flush=True)
                train_model(training_frame, staging_directory, seed)
            metadata = {
                "version": 2, "seed": seed, "sources": source_records, "leakage": leakage,
                "rows": {"benign": len(benign_sample), "tunnel": len(names_by_label[1]),
                         "excluded_ambiguous": ambiguous_count},
                "model_versions": {
                    "python": platform.python_version(), "pandas": pd.__version__,
                    "scikit_learn": sklearn.__version__, "torch": torch.__version__,
                },
                "artifacts": {
                    filename: sha256_file(staging_directory / filename) for filename in ARTIFACTS
                },
            }
            (staging_directory / "training_manifest.json").write_text(
                json.dumps(metadata, indent=2), encoding="utf-8"
            )
            staging_directory.rename(output)
        print(f"Wrote {len(training_frame):,} training rows' model artifacts to {output}")
    except (ValueError, TypeError, KeyError, OSError, ImportError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
