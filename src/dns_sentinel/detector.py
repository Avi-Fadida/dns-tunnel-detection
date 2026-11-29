"""State and alert policy shared by live capture and replay."""

from argparse import ArgumentParser, Namespace
from collections import Counter, OrderedDict, deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from functools import lru_cache
from math import isfinite, log2
from statistics import mean, pstdev
from typing import Any

from .dns_events import Query, registered_domain


@dataclass(frozen=True)
class Policy:
    long_name: int = 60
    min_label_length: int = 20
    min_label_entropy: float = 3.5
    short_window: int = 60
    long_window: int = 600
    short_unique: int = 5
    long_unique: int = 12
    min_suspicious_fraction: float = 0.5
    cooldown: int = 600
    max_groups: int = 4096
    max_window_events: int = 512

    def __post_init__(self) -> None:
        if (self.short_window < 1 or self.long_window < self.short_window or self.cooldown < 0
                or not isfinite(self.min_label_entropy)):
            raise ValueError("Detection windows must be positive and cooldown cannot be negative")
        if self.min_label_length < 1 or self.min_label_entropy < 0:
            raise ValueError("Label feature thresholds must be nonnegative")
        if (not 1 <= self.short_unique <= self.max_window_events
                or not 1 <= self.long_unique <= self.max_window_events):
            raise ValueError("Unique name thresholds must fit within the window event limit")
        if not 0 < self.min_suspicious_fraction <= 1 or self.long_name < 1:
            raise ValueError("Use a positive length and a suspicious fraction in (0, 1]")
        if self.max_groups < 1:
            raise ValueError("The group limit must be positive")


def add_policy_arguments(parser: ArgumentParser) -> None:
    policy = Policy()
    parser.add_argument("--long-name", type=int, default=policy.long_name)
    parser.add_argument("--short-unique", type=int, default=policy.short_unique)
    parser.add_argument("--long-unique", type=int, default=policy.long_unique)
    parser.add_argument("--suspicious-fraction", type=float, default=policy.min_suspicious_fraction)
    parser.add_argument("--max-groups", type=int, default=policy.max_groups)
    parser.add_argument("--max-window-events", type=int, default=policy.max_window_events)


def policy_from_args(args: Namespace) -> Policy:
    return Policy(long_name=args.long_name, short_unique=args.short_unique, long_unique=args.long_unique,
                  min_suspicious_fraction=args.suspicious_fraction, max_groups=args.max_groups,
                  max_window_events=args.max_window_events)


@dataclass
class Window:
    events: deque[tuple[float, str, bool, str, int | None]]
    last_seen: float = 0.0
    last_alert: float = float("-inf")


@dataclass
class Verdict:
    query: Query
    group_kind: str
    group_value: str
    query_signals: tuple[str, ...]
    model: dict[str, Any] | None
    baseline_hit: bool
    severity: str
    new_alert: bool
    evidence: dict[str, Any] | None


def entropy(label: str) -> float:
    """Calculate Shannon entropy for the characters in one label."""
    counts = Counter(label)
    return -sum((n / len(label)) * log2(n / len(label)) for n in counts.values())


def behavioral_features(events: Sequence[tuple[float, str, bool, str, int | None]]) -> dict[str, Any]:
    """Describe a window for analyst context; these metrics do not independently alert."""
    count = len(events)
    if not count:
        return {}
    names = [event[1] for event in events]
    timestamps = [event[0] for event in events]
    intervals = [later - earlier for earlier, later in zip(timestamps, timestamps[1:])
                 if later > earlier]
    labels = [label for name in names for label in name.split(".") if label]
    span = max(timestamps) - min(timestamps)
    result = {
        "query_count": count,
        "unique_name_ratio": round(len(set(names)) / count, 3),
        "qtype_diversity": len({event[3] for event in events if event[3]}),
        "query_rate_per_second": round(count / span, 3) if span > 0 else None,
        "mean_label_entropy": round(mean(entropy(label) for label in labels), 3) if labels else 0.0,
        "interarrival_cv": round(pstdev(intervals) / mean(intervals), 3)
        if len(intervals) > 1 and mean(intervals) else 0.0,
    }
    sizes = [event[4] for event in events if event[4] is not None]
    if sizes:
        result["mean_query_size"] = round(mean(sizes), 1)
    return result


class Detector:
    """Maintain bounded per-client/domain windows and produce explainable verdicts."""

    def __init__(self, predict: Callable[[str], dict[str, Any]] | None = None,
                 policy: Policy | None = None) -> None:
        self.policy = policy or Policy()
        self.predict = lru_cache(maxsize=8192)(predict) if predict else None
        self.groups = OrderedDict()
        self.last_time = float("-inf")
        self.evicted_groups = 0
        self.late_queries = 0
        self.truncated_windows = 0

    def process(self, query: Query, model: dict[str, Any] | None = None) -> Verdict:
        policy = self.policy
        # Keep live state ordered even if a capture clock moves backward.
        if query.timestamp < self.last_time:
            self.late_queries += 1
        now = self.last_time = max(query.timestamp, self.last_time)
        parent = registered_domain(query.name)
        group_kind, group_value = ("domain", parent) if parent else ("server", query.server)
        key = (query.client, group_kind, group_value)
        signals = []
        baseline_hit = len(query.name) >= policy.long_name
        if baseline_hit:
            signals.append("Long query name")
        prefix = query.name[:-(len(parent) + 1)] if parent and query.name != parent else query.name
        unusual_label = any(len(label) >= policy.min_label_length and entropy(label) >= policy.min_label_entropy
                            for label in prefix.split("."))
        if unusual_label:
            signals.append("Long label with high character entropy")

        if model is None and self.predict:
            model = self.predict(query.name)
        votes = 0
        if model:
            for field_name, label in (("rf_pred", "Random Forest"), ("iso_pred", "Isolation Forest"),
                                      ("lstm_pred", "LSTM")):
                if model[field_name]:
                    signals.append(f"{label} flagged the name")
                    votes += 1
        # A length rule or one model vote can mark a query for review. Require
        # stronger query evidence before it contributes to a behavioral alert.
        suspicious = unusual_label or votes >= 2
        state = self.groups.pop(key, None)
        while self.groups:
            oldest = next(iter(self.groups.values()))
            if now - oldest.last_seen <= max(policy.long_window, policy.cooldown):
                break
            self.groups.popitem(last=False)
        if state is None:
            if len(self.groups) >= policy.max_groups:
                self.groups.popitem(last=False)
                self.evicted_groups += 1
            state = Window(deque(maxlen=policy.max_window_events))
        state.last_seen = now
        self.groups[key] = state
        while state.events and now - state.events[0][0] > policy.long_window:
            state.events.popleft()
        if len(state.events) == state.events.maxlen:
            self.truncated_windows += 1
        state.events.append((now, query.name, suspicious, query.qtype, query.size))

        evidence = None
        if suspicious:
            for seconds, minimum in ((policy.short_window, policy.short_unique),
                                     (policy.long_window, policy.long_unique)):
                events = [event for event in state.events if now - event[0] <= seconds]
                flagged = [(event[0], event[1]) for event in events if event[2]]
                distinct = len({name for _, name in flagged})
                fraction = len(flagged) / len(events)
                if distinct >= minimum and fraction >= policy.min_suspicious_fraction:
                    evidence = {"seconds": seconds, "queries": len(events),
                                "unique_suspicious": distinct, "suspicious_fraction": fraction,
                                "first_seen": flagged[0][0],
                                "behavioral_features": behavioral_features(events)}
                    break
        new_alert = evidence is not None and now - state.last_alert >= policy.cooldown
        if new_alert:
            state.last_alert = now
        severity = "alert" if evidence else "suspicious" if signals else "normal"
        return Verdict(query, group_kind, group_value, tuple(signals), model, baseline_hit,
                       severity, new_alert, evidence)
