import pytest

import evaluate_models as evaluation
from dns_sentinel.dns_events import Session
from split_integrity import require_disjoint


def test_summarize_reports_unmatched_alerts_from_mixed_captures():
    results = [{
        "query_span_seconds": 100,
        "sessions": 1,
        "methods": {
            "rules": {"alerts": 3, "unmatched_alerts": 2, "session_delays_seconds": [4.0]},
        },
    }, {
        "query_span_seconds": 3600,
        "sessions": 0,
        "methods": {
            "rules": {"alerts": 1, "unmatched_alerts": 1, "session_delays_seconds": []},
        },
    }]

    summary = evaluation.summarize(results)["rules"]

    assert summary["sessions_caught"] == 1
    assert summary["sessions_total"] == 1
    assert summary["alerts_in_benign_captures"] == 1
    assert summary["unmatched_alerts"] == 3
    assert summary["alerts_in_mixed_captures_outside_sessions"] == 2
    assert summary["matched_alerts"] == 1
    assert summary["alert_precision"] == pytest.approx(1 / 4)
    assert summary["false_alerts_per_hour"] == pytest.approx(1)


def test_summarize_reports_model_tradeoffs_against_rolling_rules():
    results = [{
        "query_span_seconds": 3600,
        "sessions": 2,
        "methods": {
            "behavior": {"alerts": 2, "unmatched_alerts": 0, "session_delays_seconds": [1, None]},
            "behavior_with_models": {"alerts": 3, "unmatched_alerts": 1, "session_delays_seconds": [1, 2]},
        },
    }]

    comparison = evaluation.summarize(results)["comparisons"]["behavior_with_models_vs_behavior"]

    assert comparison == {
        "sessions_caught_delta": 1,
        "benign_alerts_delta": 0,
        "mixed_unmatched_alerts_delta": 1,
    }


def test_session_match_accepts_subdomains_and_time_bounds():
    session = Session(client="192.0.2.10", domain="example.com", start=5, end=10)
    query = type("DNSQuery", (), {"client": "192.0.2.10", "server": "192.0.2.53",
                                  "name": "x.example.com"})()

    assert session.matches(query, 7)
    assert not session.matches(query, 11)


def test_capture_fingerprints_follow_labeled_session_domain_not_whole_file(tmp_path):
    path = tmp_path / "mixed.csv"
    path.write_text(
        "timestamp,client,server,qname,qtype\n"
        "1,192.0.2.10,192.0.2.53,a.tunnel.example.com,A\n"
        "2,192.0.2.10,192.0.2.53,b.tunnel.example.com,TXT\n"
        "3,192.0.2.10,192.0.2.53,www.other.example.net,A\n",
        encoding="utf-8",
    )

    tunnel = evaluation.fingerprint_cases([(path, [Session(domain="tunnel.example.com")])])
    same_domain = evaluation.fingerprint_cases([(path, [Session(domain="tunnel.example.com")])])
    other_domain = evaluation.fingerprint_cases([(path, [Session(domain="other.example.net")])])

    assert tunnel["domains"] == same_domain["domains"]
    assert tunnel["sessions"] == same_domain["sessions"]
    assert tunnel["domains"] != other_domain["domains"]


def test_split_fingerprints_reject_reused_domains_in_benign_captures(tmp_path):
    paths = []
    for filename, query in (("train-like.csv", "one.example.com"),
                            ("test-like.csv", "two.example.com")):
        path = tmp_path / filename
        path.write_text(
            "timestamp,client,server,qname,qtype\n"
            f"1,192.0.2.10,192.0.2.53,{query},A\n",
            encoding="utf-8",
        )
        paths.append(path)

    left = evaluation.fingerprint_cases([(paths[0], [])])
    right = evaluation.fingerprint_cases([(paths[1], [])])

    with pytest.raises(ValueError, match="domains=1"):
        require_disjoint(left, right, "validation", "test")


def test_demo_mode_always_uses_bundled_synthetic_examples(tmp_path, monkeypatch):
    for name in ("benign_baseline.pcapng", "malicious_tunnel.pcapng"):
        (tmp_path / name).touch()
    monkeypatch.setattr(evaluation, "RAW_DATA_DIR", tmp_path)

    role, cases = evaluation.load_cases(None)

    assert role == "demo"
    assert all(path.suffix == ".csv" for path, _ in cases)
