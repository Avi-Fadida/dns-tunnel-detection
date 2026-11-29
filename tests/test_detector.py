import pytest

from dns_sentinel.detector import Detector, Policy
from dns_sentinel.dns_events import Query


def suspicious_query(timestamp, label):
    return Query(timestamp, "192.0.2.10", "192.0.2.53", f"{label}.example.com", "TXT")


def make_detector(**kwargs):
    policy = Policy(short_window=30, long_window=120, short_unique=2, long_unique=4,
                    cooldown=60, max_window_events=32, **kwargs)
    return Detector(policy=policy)


def test_single_unusual_name_is_not_a_tunnel_alert():
    verdict = make_detector().process(suspicious_query(1, "a1b2c3d4e5f6g7h8i9j0"))

    assert verdict.severity == "suspicious"
    assert verdict.new_alert is False


def test_repeated_suspicious_unique_names_alert_with_window_evidence():
    detector = make_detector()
    detector.process(suspicious_query(1, "a1b2c3d4e5f6g7h8i9j0"))
    verdict = detector.process(suspicious_query(2, "b2c3d4e5f6g7h8i9j0a1"))

    assert verdict.new_alert is True
    assert verdict.evidence["seconds"] == 30
    assert verdict.evidence["unique_suspicious"] == 2
    assert verdict.evidence["suspicious_fraction"] == 1
    features = verdict.evidence["behavioral_features"]
    assert features["query_count"] == 2
    assert features["unique_name_ratio"] == 1
    assert features["qtype_diversity"] == 1
    assert features["query_rate_per_second"] == 2


def test_alert_cooldown_suppresses_repeat_until_interval_expires():
    detector = make_detector()
    detector.process(suspicious_query(1, "a1b2c3d4e5f6g7h8i9j0"))
    assert detector.process(suspicious_query(2, "b2c3d4e5f6g7h8i9j0a1")).new_alert
    assert not detector.process(suspicious_query(3, "c3d4e5f6g7h8i9j0a1b2")).new_alert
    detector.process(suspicious_query(123, "d4e5f6g7h8i9j0a1b2c3"))
    assert detector.process(suspicious_query(124, "e5f6g7h8i9j0a1b2c3d4")).new_alert


def test_policy_rejects_invalid_thresholds():
    try:
        Policy(short_unique=0)
    except ValueError as exc:
        assert "window event limit" in str(exc)
    else:
        raise AssertionError("invalid policy was accepted")


def test_policy_rejects_invalid_window_order_and_negative_cooldown():
    for kwargs in ({"short_window": 0}, {"short_window": 60, "long_window": 30}, {"cooldown": -1}):
        with pytest.raises(ValueError):
            Policy(**kwargs)


def test_policy_rejects_non_finite_entropy_threshold():
    with pytest.raises(ValueError):
        Policy(min_label_entropy=float("nan"))


def test_group_capacity_is_bounded_and_counts_evictions():
    detector = Detector(policy=Policy(max_groups=1, max_window_events=16))
    detector.process(Query(1, "192.0.2.1", "192.0.2.53", "a.example.com"))
    detector.process(Query(2, "192.0.2.2", "192.0.2.53", "b.example.com"))

    assert len(detector.groups) == 1
    assert detector.evicted_groups == 1
