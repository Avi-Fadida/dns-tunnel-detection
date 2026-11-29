import json
import sys
from argparse import ArgumentParser
from collections import OrderedDict, deque
from pathlib import Path
from queue import Full, Queue
from threading import Lock, Thread
from time import monotonic, time
from typing import Any

from flask import Flask, Response, jsonify, render_template

from behavior_observer import BehaviorObserver
from dns_sentinel.detector import Detector, add_policy_arguments, policy_from_args
from dns_sentinel.dns_events import DNSCorrelator, Query, from_packet, read_events, resolver_rows

app = Flask(__name__, template_folder="web_app/templates", static_folder="web_app/static")
feed: deque[dict[str, Any]] = deque(maxlen=50)
alerts: deque[dict[str, Any]] = deque(maxlen=200)
observations: deque[dict[str, Any]] = deque(maxlen=200)
pending: Queue[tuple[Query, float, bytes | None]] = Queue(maxsize=2048)
dns_correlator = DNSCorrelator()
response_rows: OrderedDict[int, list[dict[str, Any]]] = OrderedDict()
lock = Lock()
status: dict[str, Any] = {
    "capture": "not_started", "interface": None, "last_packet": None, "last_query": None,
    "queries": 0, "dropped": 0, "errors": 0, "last_error": None, "processing_ms": None,
    "evicted_groups": 0, "late_queries": 0, "truncated_windows": 0,
    "models": False, "model_status": "not_requested", "model_error": None,
    "model_provenance_version": None, "model_versions": None,
    "alerts": 0, "source": "Scapy · UDP port 53",
    "responses": 0, "correlated_responses": 0, "unmatched_responses": 0,
    "dns_retransmissions": 0, "expired_transactions": 0, "evicted_transactions": 0,
    "last_response_ms": None, "pending_transactions": 0,
    "observe_behavior": False, "observations": 0, "observation_queries": 0,
    "observation_group_evictions": 0, "observation_name_evictions": 0,
}


def submit(query: Query, packet_bytes: bytes | None = None) -> None:
    """Queue a DNS event without blocking the capture callback."""
    try:
        pending.put_nowait((query, monotonic(), packet_bytes))
    except Full:
        with lock:
            status["dropped"] += 1


def packet_callback(packet: Any) -> None:
    """Parse one Scapy packet and enqueue supported DNS traffic."""
    try:
        with lock:
            status["last_packet"] = float(packet.time)
        event = from_packet(packet)
        if event is not None:
            submit(event, packet.original[:512] if not event.is_response else None)
    except Exception as exc:
        record_error(exc, "Packet parsing")


def record_error(exc: Exception | str, stage: str) -> None:
    with lock:
        status["errors"] += 1
        status["last_error"] = f"{stage}: {exc}"


def append_log(path: Path, record: dict[str, Any], stage: str) -> None:
    """Append one JSON Lines record and surface file errors in dashboard status."""
    try:
        with path.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(record) + "\n")
    except OSError as exc:
        record_error(exc, stage)


def score_queries(detector: Detector, alert_log: Path | None = None,
                  observer: BehaviorObserver | None = None,
                  observation_log: Path | None = None) -> None:
    """Score queued queries, correlate replies, and update dashboard evidence."""
    while True:
        query, queued_at, packet_bytes = pending.get()
        try:
            if query.is_response:
                correlation = dns_correlator.process(query)
                with lock:
                    status["responses"] += 1
                    status["pending_transactions"] = dns_correlator.pending_count
                    status["expired_transactions"] = dns_correlator.expired
                    status["evicted_transactions"] = dns_correlator.evicted
                    if correlation is None:
                        status["unmatched_responses"] += 1
                    else:
                        status["correlated_responses"] += 1
                        status["last_response_ms"] = correlation.latency_ms
                        related_rows = response_rows.pop(correlation.query_token, None)
                        response_details = {
                            "rcode": correlation.response_code,
                            "latency_ms": correlation.latency_ms,
                            "answer_count": correlation.answer_count,
                        }
                        if related_rows is not None:
                            for row in related_rows:
                                row["response"] = response_details
            if query.is_response:
                if correlation is not None and related_rows:
                    response_event = {
                        "record_type": "correlated_response",
                        "query_id": correlation.query_token,
                        "query_timestamp": correlation.query.timestamp,
                        "response_timestamp": query.timestamp,
                        "response": response_details,
                    }
                    if any(row.get("new_alert") for row in related_rows) and alert_log:
                        append_log(alert_log, response_event, "Alert log")
                    if any(row.get("observation") for row in related_rows) and observation_log:
                        append_log(observation_log, response_event, "Observation log")
                continue

            query_id = status["queries"] + 1
            dns_correlator.process(query, token=query_id)
            verdict = detector.process(query)
            observation = None
            if observer:
                try:
                    observation = observer.process(query)
                except Exception as exc:
                    record_error(exc, "Behavior observation")
            with lock:
                status["queries"] += 1
                status["last_query"] = query.timestamp
                status["processing_ms"] = round((monotonic() - queued_at) * 1000, 1)
                status["evicted_groups"] = detector.evicted_groups
                status["late_queries"] = detector.late_queries
                status["truncated_windows"] = detector.truncated_windows
                status["alerts"] += int(verdict.new_alert)
                row = {
                    "id": status["queries"], "domain": query.name, "timestamp": query.timestamp,
                    "client": query.client, "server": query.server, "qtype": query.qtype,
                    "packet_size": query.size, "severity": verdict.severity, "new_alert": verdict.new_alert,
                    "group_kind": verdict.group_kind, "group_value": verdict.group_value,
                    "signals": verdict.query_signals, "evidence": verdict.evidence, "model": verdict.model,
                    "response": None,
                    "packet_hex": packet_bytes.hex(" ") if packet_bytes and verdict.severity != "normal" else None,
                }
                feed.append(row)
                related_rows = [row]
                if query.transaction_id is not None:
                    response_rows[row["id"]] = related_rows
                    response_rows.move_to_end(row["id"])
                    while len(response_rows) > dns_correlator.max_pending:
                        response_rows.popitem(last=False)
                status["pending_transactions"] = dns_correlator.pending_count
                status["dns_retransmissions"] = dns_correlator.retransmissions
                status["expired_transactions"] = dns_correlator.expired
                status["evicted_transactions"] = dns_correlator.evicted
                if verdict.new_alert:
                    alerts.append(row)
                if observer:
                    status["observation_queries"] = observer.evaluated_queries
                    status["observation_group_evictions"] = observer.group_evictions
                    status["observation_name_evictions"] = observer.name_evictions
                if observation:
                    status["observations"] += 1
                    observed_row = {**row, "observation": observation, "packet_hex": None}
                    observations.append(observed_row)
                    related_rows.append(observed_row)
            if verdict.new_alert and alert_log:
                append_log(alert_log, {
                    "record_type": "alert", "query_id": row["id"],
                    **{key: value for key, value in row.items() if key != "packet_hex"},
                }, "Alert log")
            if observation and observation_log:
                append_log(observation_log, {
                    "record_type": "observation", "query_id": row["id"],
                    "timestamp": query.timestamp, "client": query.client,
                    "name": query.name, "response": None,
                    "name_detector_verdict": verdict.severity, **observation,
                }, "Observation log")
        except Exception as exc:
            record_error(exc, "Detection")
        finally:
            pending.task_done()


def run_capture(interface: str | None) -> None:
    """Capture live UDP DNS packets with Scapy on the selected interface."""
    def started():
        with lock:
            status["capture"] = "listening"

    try:
        from scapy.all import conf, sniff
        from scapy.interfaces import resolve_iface

        adapter = resolve_iface(interface or conf.iface)
        display_name = None
        for label in (adapter.name, adapter.description):
            label = (label or "").strip(" \u200e\u200f")
            if label and not label.lower().startswith(("\\device\\", "npf_", "{")):
                display_name = label
                break
        with lock:
            status["interface"] = display_name
            status["capture"] = "starting"
        sniff(iface=adapter, filter="udp port 53", prn=packet_callback, store=False,
              started_callback=started)
    except Exception as exc:
        record_error(exc, "Capture")
        with lock:
            status["capture"] = "failed"
    else:
        with lock:
            status["capture"] = "stopped"


def run_resolver_stream() -> None:
    """Read timestamped resolver query records from standard input."""
    with lock:
        status["capture"] = "listening"
    try:
        for query, error in resolver_rows(sys.stdin):
            if error:
                record_error(error, "Resolver stream")
            else:
                submit(query)
    except (OSError, ValueError) as exc:
        record_error(exc, "Resolver stream")
        with lock:
            status["capture"] = "failed"
    else:
        with lock:
            status["capture"] = "stopped"


def run_replay(path: Path) -> None:
    """Replay supported DNS events from a PCAP or resolver CSV file."""
    with lock:
        status["capture"] = "replaying"
    try:
        for query in read_events(path):
            pending.put((query, monotonic(), None))
        pending.join()
    except Exception as exc:
        record_error(exc, "Replay")
        with lock:
            status["capture"] = "failed"
    else:
        with lock:
            status["capture"] = "replay complete"


def run_windows_dns() -> None:
    """Watch completed query events in the Windows DNS Client log."""
    from windows_dns import watch

    def started():
        with lock:
            status["capture"] = "listening"

    try:
        watch(started, submit)
    except Exception as exc:
        record_error(exc, "Windows DNS Client log")
        with lock:
            status["capture"] = "failed"


@app.get("/")
def index() -> str:
    return render_template("index.html")


@app.post("/api/reset")
def reset_feed() -> Response:
    with lock:
        feed.clear()
        response_rows.clear()
    return jsonify({"status": "success"})


@app.get("/api/live_traffic")
def get_live_traffic() -> Response:
    with lock:
        return jsonify(list(feed))


@app.get("/api/status")
def get_status() -> Response:
    with lock:
        return jsonify({**status, "queue_depth": pending.qsize(), "now": time()})


@app.get("/api/alerts")
def get_alerts() -> Response:
    with lock:
        return jsonify(list(alerts))


@app.get("/api/observations")
def get_observations() -> Response:
    with lock:
        return jsonify(list(observations))


@app.after_request
def disable_cache(response: Response) -> Response:
    response.headers["Cache-Control"] = "no-store"
    return response


def main() -> None:
    """Configure capture/replay, the scoring worker, and the local dashboard."""
    parser = ArgumentParser(description="Monitor live DNS queries on UDP port 53.")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--interface", help="Scapy capture interface (default: system default)")
    source.add_argument("--resolver-stdin", action="store_true",
                        help="Read live CSV from stdin: timestamp (epoch seconds),client,server,qname[,qtype]")
    source.add_argument("--replay", type=Path, help="Score queries from a saved PCAP or resolver CSV")
    if sys.platform == "win32":
        source.add_argument("--windows-dns", action="store_true", help="Watch the Windows DNS Client event log")
    parser.add_argument("--models", type=Path, help="Directory with optional ML models")
    parser.add_argument("--alert-log", type=Path, help="Append new alert evidence to a JSON Lines file")
    parser.add_argument("--observe-behavior", action="store_true",
                        help="Observe domain activity without changing tunnel alerts")
    parser.add_argument("--observation-log", type=Path,
                        help="Enable behavior observation and append findings to a JSON Lines file")
    parser.add_argument("--port", type=int, default=5000)
    add_policy_arguments(parser)
    args = parser.parse_args()
    try:
        policy = policy_from_args(args)
    except ValueError as exc:
        parser.error(str(exc))
    detector = Detector(policy=policy)
    if args.models:
        try:
            from hybrid_model import HybridEnsemble

            model = HybridEnsemble(args.models)
            detector = Detector(model.predict, policy=policy)
            status["models"] = True
            status["model_provenance_version"] = model.training_manifest["version"]
            status["model_versions"] = model.training_manifest.get("model_versions")
            status["model_status"] = ("loaded" if model.training_manifest["version"] >= 2
                                       else "loaded_legacy_provenance")
            status["model_error"] = None
        except Exception as exc:
            status["model_status"] = "failed_rules_only"
            status["model_error"] = str(exc)
            record_error(exc, "Model loading. Using behavior rules")

    observer = BehaviorObserver(max_groups=policy.max_groups) if args.observe_behavior or args.observation_log else None
    status["observe_behavior"] = observer is not None
    Thread(target=score_queries, args=(detector, args.alert_log, observer, args.observation_log), daemon=True).start()
    if args.replay:
        status["source"] = f"Replay: {args.replay.name}"
        Thread(target=run_replay, args=(args.replay,), daemon=True).start()
    elif getattr(args, "windows_dns", False):
        status["source"] = "Windows DNS Client log"
        Thread(target=run_windows_dns, daemon=True).start()
    elif args.resolver_stdin:
        status["source"] = "Resolver log stream"
        Thread(target=run_resolver_stream, daemon=True).start()
    else:
        Thread(target=run_capture, args=(args.interface,), daemon=True).start()
    app.run(host="127.0.0.1", port=args.port, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
