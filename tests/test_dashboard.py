import json
from queue import Queue
from threading import Thread
from time import monotonic
from types import SimpleNamespace

import dashboard
from dns_sentinel.dns_events import Query


def test_dashboard_endpoints_and_no_cache_headers():
    client = dashboard.app.test_client()

    page = client.get("/")
    status = client.get("/api/status")
    traffic = client.get("/api/live_traffic")
    alerts = client.get("/api/alerts")
    observations = client.get("/api/observations")
    reset = client.post("/api/reset")

    assert page.status_code == 200
    assert b"DNS Sentinel" in page.data
    for response in (page, status, traffic, alerts, observations, reset):
        assert response.headers["Cache-Control"] == "no-store"
    assert status.json["capture"]
    assert status.json["model_status"] in {
        "not_requested", "loaded", "loaded_legacy_provenance", "failed_rules_only",
    }
    assert "correlated_responses" in status.json
    assert "pending_transactions" in status.json
    assert isinstance(traffic.json, list)
    assert isinstance(alerts.json, list)
    assert isinstance(observations.json, list)
    assert reset.json == {"status": "success"}


def test_response_updates_alert_and_observation_rows_and_persistent_logs(tmp_path, monkeypatch):
    pending = Queue()
    monkeypatch.setattr(dashboard, "pending", pending)
    monkeypatch.setattr(dashboard, "dns_correlator", dashboard.DNSCorrelator())
    monkeypatch.setattr(dashboard, "response_rows", dashboard.OrderedDict())
    dashboard.feed.clear()
    dashboard.alerts.clear()
    dashboard.observations.clear()
    dashboard.status.update({"queries": 0, "alerts": 0, "observations": 0,
                             "responses": 0, "correlated_responses": 0,
                             "unmatched_responses": 0})

    verdict = SimpleNamespace(
        severity="alert", new_alert=True, group_kind="domain", group_value="example.com",
        query_signals=["test signal"], evidence={"test": True}, model=None,
        baseline_hit=True,
    )
    detector = SimpleNamespace(process=lambda _query: verdict, evicted_groups=0,
                               late_queries=0, truncated_windows=0)
    observation = {"domain": "example.com", "seconds": 60, "new_names": 12,
                   "distinct_names": 12, "threshold": 12, "baseline_reference": None,
                   "baseline_windows": 0}
    observer = SimpleNamespace(process=lambda _query: observation, evaluated_queries=1,
                               group_evictions=0, name_evictions=0)
    alert_log = tmp_path / "alerts.jsonl"
    observation_log = tmp_path / "observations.jsonl"
    worker = Thread(target=dashboard.score_queries,
                    args=(detector, alert_log, observer, observation_log), daemon=True)
    worker.start()

    query = Query(100.0, "192.0.2.10", "192.0.2.53", "a.example.com", "TXT",
                  transaction_id=17, client_port=53000, server_port=53)
    response = Query(100.025, query.client, query.server, query.name, query.qtype,
                     is_response=True, transaction_id=17, response_code=3, answer_count=0,
                     client_port=53000, server_port=53)
    pending.put((query, monotonic(), None))
    pending.put((response, monotonic(), None))
    pending.join()

    assert dashboard.alerts[-1]["response"] == {
        "rcode": 3, "latency_ms": 25.0, "answer_count": 0,
    }
    assert dashboard.observations[-1]["response"] == dashboard.alerts[-1]["response"]
    assert dashboard.app.test_client().get("/api/observations").json[-1]["response"]["rcode"] == 3

    alert_records = [json.loads(line) for line in alert_log.read_text().splitlines()]
    observation_records = [json.loads(line) for line in observation_log.read_text().splitlines()]
    assert [record["record_type"] for record in alert_records] == ["alert", "correlated_response"]
    assert alert_records[1]["query_id"] == alert_records[0]["query_id"]
    assert [record["record_type"] for record in observation_records] == [
        "observation", "correlated_response",
    ]
    assert observation_records[0]["query_id"] == observation_records[1]["query_id"]
    assert observation_records[1]["response"]["rcode"] == 3


def test_frontend_feed_revision_includes_response_mutations():
    script = (dashboard.Path(dashboard.app.static_folder) / "main.js").read_text(encoding="utf-8")

    assert "JSON.stringify(feed.map(item => [item.id, item.response]))" in script
