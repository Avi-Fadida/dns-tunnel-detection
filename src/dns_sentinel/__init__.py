"""Core DNS Sentinel parsing and detection components."""

from .detector import Detector, Policy, Verdict, behavioral_features
from .dns_events import DNSCorrelation, DNSCorrelator, Query, Session, read_events, read_queries

__all__ = [
    "DNSCorrelation", "DNSCorrelator", "Detector", "Policy", "Query", "Session", "Verdict",
    "behavioral_features", "read_events", "read_queries",
]
