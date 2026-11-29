"""Replay labeled captures through the same detector used by the dashboard."""

import json
from argparse import ArgumentParser
from collections import defaultdict
from collections.abc import Iterator, Sequence
from dataclasses import asdict
from itertools import islice
from pathlib import Path
from statistics import median
from typing import Any

from behavior_observer import MIN_NEW_FRACTION, OBSERVATION_INTERVALS, BehaviorObserver
from dns_sentinel.detector import Detector, Policy, add_policy_arguments, policy_from_args
from dns_sentinel.dns_events import Query, Session, read_queries
from project_paths import RAW_DATA_DIR, ROOT, sha256_file
from split_integrity import (
    fingerprint_sessions,
    merge_fingerprints,
    require_capture_disjoint,
    require_disjoint,
)

EvaluationCase = tuple[Path, list[Session]]


def load_cases(manifest: Path | None) -> tuple[str, list[EvaluationCase]]:
    """Load bundled synthetic traces or a labeled capture manifest."""
    if manifest is None:
        examples = ROOT / "examples"
        return "demo", [(examples / "normal.csv", []), (examples / "tunnel-like.csv", [Session()])]
    data = json.loads(manifest.read_text(encoding="utf-8"))
    if data["role"] not in {"validation", "test"} or not data["captures"]:
        raise ValueError("Manifest requires role (validation or test) and a nonempty captures list")
    return data["role"], [
        ((manifest.parent / capture["path"]).resolve(),
         [Session(**session) for session in capture["sessions"]])
        for capture in data["captures"]
    ]


class EvaluationCooldown:
    """Suppress repeated evaluation alerts using the detector's cooldown policy."""

    def __init__(self, seconds: float) -> None:
        self.seconds = seconds
        self.alerted_at = {}

    def new_alert(self, verdict: Any, now: float) -> bool:
        query = verdict.query
        key = (query.client, verdict.group_kind, verdict.group_value)
        if key in self.alerted_at and now - self.alerted_at[key] < self.seconds:
            return False
        self.alerted_at[key] = now
        return True


def iter_scored_queries(path: Path, ensemble: Any) -> Iterator[tuple[Query, dict[str, Any] | None]]:
    """Yield query events and optional cached model scores in bounded batches."""
    queries = iter(read_queries(path))
    if ensemble is None:
        for query in queries:
            yield query, None
        return
    while batch := list(islice(queries, 256)):
        scores = ensemble.predict_many(list(dict.fromkeys(query.name for query in batch)))
        for query in batch:
            yield query, scores[query.name]


def evaluate_capture(path: Path, sessions: Sequence[Session], policy: Policy, ensemble: Any,
                     observe_behavior: bool = False) -> dict[str, Any]:
    """Replay one capture and collect per-method session catches and alerts."""
    behavior = Detector(policy=policy)
    hybrid = Detector(policy=policy) if ensemble else None
    observer = BehaviorObserver(max_groups=policy.max_groups) if observe_behavior else None
    name_baseline = EvaluationCooldown(policy.cooldown)
    ensemble_baseline = EvaluationCooldown(policy.cooldown)
    methods = ["name_length", "behavior"]
    if hybrid:
        methods += ["ensemble_votes", "behavior_with_models"]
    if observer:
        methods += ["name_independent", "current_or_observed"]
    alerts = defaultdict(list)
    session_starts = [None] * len(sessions)
    first_query = last_query = None
    query_count = 0
    max_backward_jump = 0.0
    for query, model in iter_scored_queries(path, ensemble):
        if first_query is None:
            first_query = query.timestamp
            last_query = first_query
        max_backward_jump = max(max_backward_jump, last_query - query.timestamp)
        last_query = max(last_query, query.timestamp)
        query_count += 1
        elapsed = query.timestamp - first_query
        matching = []
        for index, session in enumerate(sessions):
            if session.matches(query, elapsed):
                matching.append(index)
                if session_starts[index] is None:
                    session_starts[index] = session.start if session.start is not None else elapsed
        if len(matching) > 1:
            raise ValueError(f"{path}: a query matched more than one labeled session")
        verdict = behavior.process(query)
        hits = {
            "name_length": verdict.baseline_hit and name_baseline.new_alert(verdict, last_query),
            "behavior": verdict.new_alert,
        }
        if hybrid:
            result = hybrid.process(query, model)
            votes = sum(result.model[key] for key in ("rf_pred", "iso_pred", "lstm_pred"))
            hits["ensemble_votes"] = votes >= 1 and ensemble_baseline.new_alert(result, last_query)
            hits["behavior_with_models"] = result.new_alert
        if observer:
            hits["name_independent"] = observer.process(query) is not None
            current_method = "behavior_with_models" if hybrid else "behavior"
            hits["current_or_observed"] = hits[current_method] or hits["name_independent"]
        for method, hit in hits.items():
            if hit:
                alerts[method].append((elapsed, matching))

    if first_query is None:
        raise ValueError(f"{path}: no supported DNS queries")
    metrics = {}
    for method in methods:
        delays = [None] * len(sessions)
        unmatched = 0
        for elapsed, matching in alerts[method]:
            if not matching:
                unmatched += 1
            for index in matching:
                if delays[index] is None:
                    delays[index] = round(elapsed - session_starts[index], 3)
        metrics[method] = {"alerts": len(alerts[method]), "unmatched_alerts": unmatched,
                           "session_delays_seconds": delays}
    return {
        "capture": path.name, "queries": query_count, "query_span_seconds": last_query - first_query,
        "sessions": len(sessions), "sessions_without_matching_queries": session_starts.count(None),
        "groups_evicted": max(behavior.evicted_groups, hybrid.evicted_groups if hybrid else 0),
        "window_events_evicted": max(behavior.truncated_windows, hybrid.truncated_windows if hybrid else 0),
        "out_of_order_queries": behavior.late_queries,
        "max_backward_jump_seconds": max_backward_jump,
        "methods": metrics,
        **({"observation_queries_profiled": observer.evaluated_queries,
            "observation_group_evictions": observer.group_evictions,
            "observation_name_evictions": observer.name_evictions} if observer else {}),
    }


def fingerprint_cases(cases: Sequence[EvaluationCase]) -> dict[str, list[str]]:
    """Fingerprint all capture names and labeled sessions without printing the raw names."""
    fingerprints = []
    for path, sessions in cases:
        matched_names = [set() for _ in sessions]
        all_names = set()
        first = None
        matched = set()
        for query in read_queries(path):
            all_names.add(query.name)
            if first is None:
                first = query.timestamp
            elapsed = query.timestamp - first
            matches = [index for index, session in enumerate(sessions) if session.matches(query, elapsed)]
            if len(matches) > 1:
                raise ValueError(f"{path}: a query matched more than one labeled session")
            if matches:
                index = matches[0]
                matched.add(index)
                matched_names[index].add(query.name)
        if first is None:
            raise ValueError(f"{path}: no supported DNS queries")
        if len(matched) != len(sessions):
            raise ValueError(f"{path}: a labeled session matched no DNS queries")
        fingerprints.append(fingerprint_sessions(
            [all_names, *matched_names], [None, *(session.domain for session in sessions)]
        ))
    return merge_fingerprints(*fingerprints)


def summarize(results: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Calculate alert quality and session metrics over labeled replay results."""
    summary = {}
    benign_seconds = sum(row["query_span_seconds"] for row in results if not row["sessions"])
    sessions = sum(row["sessions"] for row in results)
    for method in results[0]["methods"]:
        delays = [delay for row in results for delay in row["methods"][method]["session_delays_seconds"]
                  if delay is not None]
        false_alerts = sum(row["methods"][method]["alerts"] for row in results if not row["sessions"])
        unmatched_alerts = sum(row["methods"][method]["unmatched_alerts"] for row in results)
        unmatched_in_mixed = sum(
            row["methods"][method]["unmatched_alerts"] for row in results if row["sessions"]
        )
        total_alerts = sum(row["methods"][method]["alerts"] for row in results)
        matched_alerts = total_alerts - unmatched_alerts
        # Short synthetic traces provide too little exposure to estimate daily alert volume.
        summary[method] = {
            "sessions_caught": len(delays), "sessions_total": sessions,
            "session_recall": len(delays) / sessions if sessions else None,
            "median_seconds_to_alert": median(delays) if delays else None,
            "total_alerts": total_alerts,
            "matched_alerts": total_alerts - unmatched_alerts,
            "alert_precision": matched_alerts / total_alerts if total_alerts else None,
            "unmatched_alerts": unmatched_alerts,
            "alerts_in_mixed_captures_outside_sessions": unmatched_in_mixed,
            "alerts_in_benign_captures": false_alerts,
            "benign_capture_hours": benign_seconds / 3600,
            "false_alerts_per_24h": false_alerts * 86400 / benign_seconds if benign_seconds >= 3600 else None,
            "false_alerts_per_hour": false_alerts * 3600 / benign_seconds if benign_seconds else None,
        }
    comparisons = {}
    for baseline_name, candidate_name in (("behavior", "behavior_with_models"),
                                          ("behavior", "current_or_observed")):
        if baseline_name not in summary or candidate_name not in summary:
            continue
        baseline, candidate = summary[baseline_name], summary[candidate_name]
        comparisons[f"{candidate_name}_vs_{baseline_name}"] = {
            "sessions_caught_delta": candidate["sessions_caught"] - baseline["sessions_caught"],
            "benign_alerts_delta": (candidate["alerts_in_benign_captures"]
                                    - baseline["alerts_in_benign_captures"]),
            "mixed_unmatched_alerts_delta": (
                candidate["alerts_in_mixed_captures_outside_sessions"]
                - baseline["alerts_in_mixed_captures_outside_sessions"]
            ),
        }
    if comparisons:
        summary["comparisons"] = comparisons
    return summary


def main() -> None:
    """Parse CLI options and evaluate synthetic or explicitly labeled captures."""
    parser = ArgumentParser(
        description=__doc__,
        epilog='Manifest example: {"role":"test","captures":[{"path":"normal.pcap","sessions":[]},'
               '{"path":"mixed.pcap","sessions":[{"client":"192.0.2.1","domain":"example.test","start":30,"end":90}]}]}. '
               'Session times are seconds from the first supported DNS query in the file. '
               'Use an empty session object only for a dedicated tunnel capture.',
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--manifest", type=Path, help="JSON with role and labeled captures")
    mode.add_argument("--demo", action="store_true", help="Replay examples bundled with the project")
    parser.add_argument("--models", type=Path, help="Include the ensemble and behavior with model votes")
    parser.add_argument("--observe-behavior", action="store_true",
                        help="Compare the name-independent observer alone and alongside the current detector")
    parser.add_argument("--validation-manifest", type=Path, help="Check test and validation captures are disjoint")
    parser.add_argument("--split-mode", choices=("strict-domain", "session"), default="strict-domain",
                        help="strict-domain forbids shared domains; session allows shared domains but still "
                             "forbids shared query names/sessions. Exact capture reuse is always rejected.")
    add_policy_arguments(parser)
    args = parser.parse_args()
    try:
        policy = policy_from_args(args)
        role, cases = load_cases(args.manifest)
        hashes = {sha256_file(path) for path, _ in cases}
        if len(hashes) != len(cases):
            raise ValueError("Duplicate capture content in evaluation")
        validation_hashes = set()
        validation_fingerprints = None
        test_fingerprints = fingerprint_cases(cases) if role != "demo" else None
        if args.validation_manifest:
            validation_role, validation = load_cases(args.validation_manifest)
            if role != "test" or validation_role != "validation":
                raise ValueError("Use a validation manifest with a test manifest")
            validation_hashes = {sha256_file(path) for path, _ in validation}
            require_capture_disjoint(hashes, validation_hashes, "test", "validation")
            validation_fingerprints = fingerprint_cases(validation)
            require_disjoint(test_fingerprints, validation_fingerprints, "test", "validation", args.split_mode)
        if role != "demo" and hashes & {sha256_file(path) for path in RAW_DATA_DIR.glob("*.pcapng")}:
            raise ValueError("Evaluation captures under data/raw are reserved for training; use held-out files")

        ensemble = None
        training_file_hashes_checked = False
        if args.models:
            from hybrid_model import HybridEnsemble
            from train_models import load_training_manifest

            metadata = args.models / "training_manifest.json"
            if not metadata.exists():
                raise ValueError("This model directory has no training provenance. Retrain with train_models.py.")
            provenance = load_training_manifest(args.models)
            sources = {entry["sha256"] for entry in provenance["sources"]}
            if role != "demo":
                if provenance["version"] < 2:
                    raise ValueError("Model provenance lacks domain/session fingerprints. Retrain the models.")
                require_capture_disjoint(sources, hashes | validation_hashes,
                                         "training", "evaluation")
                require_disjoint(provenance["leakage"], test_fingerprints, "training", "test", args.split_mode)
                if validation_fingerprints is not None:
                    require_disjoint(provenance["leakage"], validation_fingerprints,
                                     "training", "validation", args.split_mode)
                training_file_hashes_checked = True
            ensemble = HybridEnsemble(args.models)
        results = [evaluate_capture(path, sessions, policy, ensemble, args.observe_behavior)
                   for path, sessions in cases]
        if role != "demo" and any(row["sessions_without_matching_queries"] for row in results):
            raise ValueError("A labeled session matched no DNS queries. Check the session labels.")
        print(json.dumps({"role": role, "split_mode": args.split_mode,
                          "training_file_hashes_checked": training_file_hashes_checked,
                          "policy": asdict(policy),
                          **({"observation_policy": {"windows": [
                                  {"seconds": seconds, "minimum_new_names": count}
                                  for seconds, count in OBSERVATION_INTERVALS],
                                  "min_new_fraction": MIN_NEW_FRACTION}} if args.observe_behavior else {}),
                          "summary": summarize(results), "captures": results}, indent=2))
    except (ValueError, TypeError, KeyError, OSError, ImportError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
