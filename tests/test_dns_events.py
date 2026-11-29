import sys
from io import StringIO
from types import ModuleType

import pytest

from dns_sentinel.dns_events import (
    DNSCorrelator,
    Query,
    from_packet,
    normalize_name,
    read_events,
    read_queries,
    resolver_rows,
)


class FakeLayer:
    pass


class FakeQuestion:
    def __init__(self, qname, qtype):
        self.qname = qname
        self.qtype = qtype


class FakePacket:
    def __init__(self, timestamp, layers):
        self.time = timestamp
        self.layers = layers

    def getlayer(self, layer):
        return self.layers.get(layer)

    def __len__(self):
        return 70


@pytest.fixture
def scapy_layers(monkeypatch):
    scapy = ModuleType("scapy")
    layers = ModuleType("scapy.layers")
    dns = ModuleType("scapy.layers.dns")
    inet = ModuleType("scapy.layers.inet")
    inet6 = ModuleType("scapy.layers.inet6")
    dns.DNS = type("DNS", (FakeLayer,), {})
    dns.dnsqtypes = {1: "A", 28: "AAAA"}
    inet.IP = type("IP", (FakeLayer,), {})
    inet.UDP = type("UDP", (FakeLayer,), {})
    inet6.IPv6 = type("IPv6", (FakeLayer,), {})
    for name, module in (("scapy", scapy), ("scapy.layers", layers),
                         ("scapy.layers.dns", dns), ("scapy.layers.inet", inet),
                         ("scapy.layers.inet6", inet6)):
        monkeypatch.setitem(sys.modules, name, module)
    return dns, inet, inet6


def test_normalize_name_handles_bytes_case_and_root_dot():
    assert normalize_name(b"WWW.Example.COM.") == "www.example.com"


def test_normalize_name_rejects_bad_names_and_ip_literals():
    assert normalize_name("") is None
    assert normalize_name("bad..example.com") is None
    assert normalize_name("192.0.2.10") is None
    assert normalize_name("x" * 64 + ".example") is None


def test_from_packet_parses_ipv4_query(scapy_layers):
    dns, inet, _ = scapy_layers
    packet = FakePacket(123.5, {
        inet.UDP: type("UDP", (), {"sport": 53000, "dport": 53})(),
        inet.IP: type("IP", (), {"src": "192.0.2.10", "dst": "192.0.2.53"})(),
        dns.DNS: type("DNS", (), {"qr": 0, "id": 17, "qd": [FakeQuestion(b"www.example.com.", 28)]})(),
    })

    query = from_packet(packet)

    assert query == Query(123.5, "192.0.2.10", "192.0.2.53", "www.example.com", "AAAA", len(packet),
                          transaction_id=17, client_port=53000, server_port=53)


def test_from_packet_parses_ipv6_query(scapy_layers):
    dns, inet, inet6 = scapy_layers
    packet = FakePacket(1, {
        inet.UDP: type("UDP", (), {"sport": 53000, "dport": 53})(),
        inet6.IPv6: type("IPv6", (), {"src": "2001:db8::1", "dst": "2001:db8::53"})(),
        dns.DNS: type("DNS", (), {"qr": 0, "id": 1, "qd": [FakeQuestion(b"example.com.", 1)]})(),
    })

    query = from_packet(packet)

    assert query.client == "2001:db8::1"
    assert query.server == "2001:db8::53"


def test_from_packet_ignores_non_dns_and_invalid_dns_names(scapy_layers):
    dns, inet, _ = scapy_layers
    packet = FakePacket(1, {inet.UDP: type("UDP", (), {"dport": 53})()})
    assert from_packet(packet) is None
    packet = FakePacket(1, {
        inet.UDP: type("UDP", (), {"dport": 53})(),
        inet.IP: type("IP", (), {"src": "192.0.2.1", "dst": "192.0.2.53"})(),
        dns.DNS: type("DNS", (), {"qr": 0, "qd": [FakeQuestion(b"bad..name.", 1)]})(),
    })
    assert from_packet(packet) is None


def test_from_packet_normalizes_dns_response_direction_and_answer(scapy_layers):
    dns, inet, _ = scapy_layers
    packet = FakePacket(124.0, {
        inet.UDP: type("UDP", (), {"sport": 53, "dport": 53000})(),
        inet.IP: type("IP", (), {"src": "192.0.2.53", "dst": "192.0.2.10"})(),
        dns.DNS: type("DNS", (), {
            "qr": 1, "id": 17, "rcode": 0,
            "qd": [FakeQuestion(b"www.example.com.", 1)],
            "ancount": 1,
            "an": None,
        })(),
    })

    response = from_packet(packet)

    assert response.is_response
    assert response.client == "192.0.2.10"
    assert response.server == "192.0.2.53"
    assert response.transaction_id == 17
    assert response.response_code == 0
    assert response.answer_count == 1


def test_transaction_correlation_tracks_latency_and_keeps_query_only_sources_compatible():
    correlator = DNSCorrelator()
    query = Query(100, "192.0.2.10", "192.0.2.53", "www.example.com", "A", transaction_id=17,
                  client_port=53000, server_port=53)
    response = Query(100.025, query.client, query.server, query.name, query.qtype,
                     is_response=True, transaction_id=17, response_code=0, answer_count=1,
                     client_port=53000, server_port=53)

    assert correlator.process(query, token=42) is None
    result = correlator.process(response)

    assert result.query == query
    assert result.query_token == 42
    assert result.latency_ms == 25
    assert result.answer_count == 1
    assert result.response_code == 0
    correlator.process(query, token=43)
    correlator.process(Query(100.05, query.client, query.server, query.name, query.qtype,
                            transaction_id=17, client_port=53000, server_port=53))
    assert correlator.retransmissions == 1
    mismatched_port = Query(100.1, query.client, query.server, query.name, query.qtype,
                            is_response=True, transaction_id=17, client_port=53001, server_port=53)
    assert correlator.process(mismatched_port) is None
    assert correlator.unmatched_responses == 1
    assert DNSCorrelator().process(Query(1, query.client, query.server, query.name)) is None


def test_transaction_correlation_expires_and_bounds_pending_queries():
    correlator = DNSCorrelator(timeout=2, max_pending=1)
    first = Query(1, "192.0.2.10", "192.0.2.53", "first.example.com", transaction_id=1)
    second = Query(2, "192.0.2.10", "192.0.2.53", "second.example.com", transaction_id=2)
    correlator.process(first)
    correlator.process(second)

    assert correlator.pending_count == 1
    assert correlator.evicted == 1
    late_response = Query(4.1, first.client, first.server, first.name,
                          is_response=True, transaction_id=1)
    assert correlator.process(late_response) is None
    assert correlator.expired == 1


def test_query_and_correlator_reject_invalid_time_or_bounds():
    with pytest.raises(ValueError, match="finite"):
        Query(float("nan"), "192.0.2.10", "192.0.2.53", "example.com")
    with pytest.raises(ValueError, match="positive"):
        DNSCorrelator(timeout=float("inf"))


def test_pcap_event_reader_exposes_responses_while_query_reader_stays_compatible(
    scapy_layers, monkeypatch, tmp_path
):
    dns, inet, _ = scapy_layers
    request = FakePacket(1, {
        inet.UDP: type("UDP", (), {"sport": 53000, "dport": 53})(),
        inet.IP: type("IP", (), {"src": "192.0.2.10", "dst": "192.0.2.53"})(),
        dns.DNS: type("DNS", (), {"qr": 0, "id": 7, "qd": [FakeQuestion(b"example.com.", 1)]})(),
    })
    response = FakePacket(1.02, {
        inet.UDP: type("UDP", (), {"sport": 53, "dport": 53000})(),
        inet.IP: type("IP", (), {"src": "192.0.2.53", "dst": "192.0.2.10"})(),
        dns.DNS: type("DNS", (), {"qr": 1, "id": 7, "rcode": 0, "qd": [FakeQuestion(b"example.com.", 1)],
            "ancount": 0, "an": None})(),
    })
    scapy_all = ModuleType("scapy.all")

    class Reader:
        def __init__(self, path):
            self.packets = [request, response]

        def __enter__(self):
            return iter(self.packets)

        def __exit__(self, *args):
            return None

    scapy_all.PcapReader = Reader
    monkeypatch.setitem(sys.modules, "scapy.all", scapy_all)
    path = tmp_path / "capture.pcap"
    path.touch()

    events = list(read_events(path))
    queries = list(read_queries(path))

    assert len(events) == 2
    assert events[1].is_response
    assert len(queries) == 1
    assert not queries[0].is_response


def test_resolver_rows_yields_queries_and_line_errors():
    stream = StringIO(
        "timestamp,client,server,qname,qtype\n"
        "12.5,192.0.2.10,192.0.2.53,example.com,A\n"
        "bad,192.0.2.10,192.0.2.53,invalid.example,A\n"
    )

    rows = list(resolver_rows(stream))

    assert rows[0] == (Query(12.5, "192.0.2.10", "192.0.2.53", "example.com", "A", None), None)
    assert rows[1][0] is None
    assert rows[1][1].startswith("line 3:")
