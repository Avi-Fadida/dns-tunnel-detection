"""Domain and session fingerprints for leakage checks between dataset splits."""

import hashlib
from collections.abc import Iterable, Mapping, Sequence

from dns_sentinel.dns_events import registered_domain

FingerprintSet = dict[str, list[str]]


def _digest(value: str) -> str:
    """Return an opaque SHA-256 fingerprint for a normalized value."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def fingerprint_sessions(session_names: Iterable[Iterable[str]],
                         session_domains: Sequence[str | None] | None = None) -> FingerprintSet:
    """Return opaque name, registered-domain, and whole-session fingerprints."""
    names = set()
    domains = set()
    sessions = set()
    for index, values in enumerate(session_names):
        normalized = sorted({value.lower().rstrip(".") for value in values if value})
        if not normalized:
            continue
        name_hashes = {_digest(value) for value in normalized}
        names.update(name_hashes)
        selector = session_domains[index] if session_domains and index < len(session_domains) else None
        if selector:
            domains.add(_digest(selector.lower().rstrip(".")))
            registered = registered_domain(selector)
            if registered:
                domains.add(_digest(registered))
        else:
            domains.update(_digest(registered_domain(value) or value) for value in normalized)
        sessions.add(_digest("\n".join(sorted(name_hashes))))
    return {"names": sorted(names), "domains": sorted(domains), "sessions": sorted(sessions)}


def merge_fingerprints(*fingerprints: Mapping[str, Iterable[str]]) -> FingerprintSet:
    return {key: sorted({value for item in fingerprints for value in item.get(key, [])})
            for key in ("names", "domains", "sessions")}


def overlap_counts(left: Mapping[str, Iterable[str]],
                   right: Mapping[str, Iterable[str]]) -> dict[str, int]:
    return {key: len(set(left.get(key, ())) & set(right.get(key, ())))
            for key in ("names", "domains", "sessions")}


def require_capture_disjoint(left: Iterable[str], right: Iterable[str],
                             left_name: str, right_name: str) -> int:
    overlap = set(left) & set(right)
    if overlap:
        raise ValueError(f"{left_name} and {right_name} reuse {len(overlap)} capture file(s)")
    return 0


def require_disjoint(left: Mapping[str, Iterable[str]], right: Mapping[str, Iterable[str]],
                     left_name: str, right_name: str, mode: str = "strict-domain") -> dict[str, int]:
    if mode not in {"strict-domain", "session"}:
        raise ValueError("Split mode must be 'strict-domain' or 'session'")
    overlap = overlap_counts(left, right)
    disallowed = overlap if mode == "strict-domain" else {
        key: overlap[key] for key in ("names", "sessions")
    }
    if any(disallowed.values()):
        details = ", ".join(f"{key}={count}" for key, count in disallowed.items() if count)
        raise ValueError(f"{left_name} and {right_name} share labeled DNS data in {mode} mode ({details})")
    return overlap
