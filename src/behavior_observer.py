"""Observe changes in DNS activity independently of query name scores."""

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from math import ceil
from typing import Any

from dns_sentinel.dns_events import Query, registered_domain

HISTORY_SECONDS = 24 * 3600
MIN_BASELINE_WINDOWS = 6
OBSERVATION_INTERVALS = ((60, 12), (3600, 30))
MIN_NEW_FRACTION = 0.75
OBSERVATION_COOLDOWN = 3600


@dataclass
class Baseline:
    samples: deque[tuple[float, int]] = field(default_factory=lambda: deque(maxlen=48))
    bucket: int | None = None
    new_names: int = 0
    flagged: bool = False
    complete: bool = False

    def advance(self, now: float, seconds: int) -> None:
        bucket = int(now // seconds)
        if self.bucket is None:
            self.bucket = bucket
        elif bucket != self.bucket:
            # Ignore the initial partial bucket and buckets that generated observations.
            if self.complete and not self.flagged:
                self.samples.append(((self.bucket + 1) * seconds, self.new_names))
            self.bucket, self.new_names, self.flagged, self.complete = bucket, 0, False, True
        while self.samples and now - self.samples[0][0] > HISTORY_SECONDS:
            self.samples.popleft()

    def reference(self) -> int | None:
        if len(self.samples) < MIN_BASELINE_WINDOWS:
            return None
        ordered = sorted(count for _, count in self.samples)
        return ordered[ceil(0.9 * len(ordered)) - 1]


@dataclass
class DomainHistory:
    names: OrderedDict[str, tuple[float, float]] = field(default_factory=OrderedDict)
    baselines: dict[int, Baseline] = field(
        default_factory=lambda: {seconds: Baseline() for seconds, _ in OBSERVATION_INTERVALS}
    )
    last_alert: float = float("-inf")


class BehaviorObserver:
    """Observe rapid growth in distinct subdomain names per client and domain."""

    def __init__(self, max_groups: int = 4096, max_names: int = 512) -> None:
        if max_groups < 1 or max_names < 1:
            raise ValueError("Observer state limits must be positive")
        self.groups = OrderedDict()
        self.max_groups = max_groups
        self.max_names = max_names
        self.last_time = float("-inf")
        self.group_evictions = 0
        self.name_evictions = 0
        self.evaluated_queries = 0

    def process(self, query: Query) -> dict[str, Any] | None:
        now = self.last_time = max(query.timestamp, self.last_time)
        domain = registered_domain(query.name)
        if not domain or domain == query.name:
            return None
        self.evaluated_queries += 1
        key = (query.client, domain)
        group = self.groups.get(key)
        if group is None:
            if len(self.groups) >= self.max_groups:
                self.groups.popitem(last=False)
                self.group_evictions += 1
            group = self.groups[key] = DomainHistory()
        self.groups.move_to_end(key)

        # Each value is the first and latest time the name was seen in the retained history.
        previous_times = group.names.pop(query.name, None)
        while group.names and now - next(iter(group.names.values()))[1] > HISTORY_SECONDS:
            group.names.popitem(last=False)
        new_name = previous_times is None or now - previous_times[1] > HISTORY_SECONDS
        if len(group.names) >= self.max_names:
            group.names.popitem(last=False)
            self.name_evictions += 1
        group.names[query.name] = (now if new_name else previous_times[0], now)
        for seconds, _ in OBSERVATION_INTERVALS:
            group.baselines[seconds].advance(now, seconds)
            group.baselines[seconds].new_names += int(new_name)
        if not new_name:
            return None

        evidence = None
        for seconds, minimum in OBSERVATION_INTERVALS:
            if len(group.names) < minimum:
                continue
            reference = group.baselines[seconds].reference()
            threshold = minimum if reference is None else max(minimum, reference * 2 + 1)
            distinct_names = new_names_in_window = 0
            for first, last in reversed(group.names.values()):
                if now - last > seconds:
                    break
                distinct_names += 1
                new_names_in_window += now - first <= seconds
            if (new_names_in_window >= threshold
                    and new_names_in_window / distinct_names >= MIN_NEW_FRACTION):
                evidence = {
                    "domain": domain, "seconds": seconds, "new_names": new_names_in_window,
                    "distinct_names": distinct_names, "threshold": threshold,
                    "baseline_reference": reference,
                    "baseline_windows": len(group.baselines[seconds].samples),
                }
                break
        if evidence is None:
            return None
        for baseline in group.baselines.values():
            baseline.flagged = True
        if now - group.last_alert < OBSERVATION_COOLDOWN:
            return None
        group.last_alert = now
        return evidence
