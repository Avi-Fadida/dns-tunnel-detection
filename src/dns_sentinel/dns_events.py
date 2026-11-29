"""Normalize DNS query and response events from captures and resolver logs."""

import csv
import re
from collections import OrderedDict
from dataclasses import dataclass
from functools import lru_cache
from ipaddress import ip_address
from math import isfinite
from pathlib import Path
from typing import IO, Any, Iterator

_LABEL = re.compile(r"[a-z0-9_-]{1,63}")


def normalize_name(value: str | bytes) -> str | None:
    """Return a lowercase DNS name without its trailing root dot, or ``None`` if invalid."""
    if isinstance(value, bytes):
        try:
            value = value.decode("ascii")
        except UnicodeDecodeError:
            return None
    value = value.strip()
    if value.startswith(("b'", 'b"')) and value.endswith(value[1]):
        value = value[2:-1]
    name = value.removesuffix(".").lower()
    if not name or len(name) > 253 or any(not _LABEL.fullmatch(part) for part in name.split(".")):
        return None
    try:
        ip_address(name)
    except ValueError:
        return name
    return None


@lru_cache(maxsize=1)
def _suffix_extractor() -> Any:
    from tldextract import TLDExtract

    return TLDExtract(suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True)


@lru_cache(maxsize=16384)
def registered_domain(name: str) -> str | None:
    """Return a name's registered domain using the bundled public suffix snapshot."""
    result = _suffix_extractor()(name)
    return f"{result.domain}.{result.suffix}" if result.domain and result.suffix else None


@dataclass(frozen=True)
class Query:
    timestamp: float
    client: str
    server: str
    name: str
    qtype: str = ""
    size: int | None = None
    is_response: bool = False
    transaction_id: int | None = None
    response_code: int | None = None
    answer_count: int = 0
    client_port: int | None = None
    server_port: int | None = None

    def __post_init__(self) -> None:
        if not isfinite(self.timestamp):
            raise ValueError("DNS event timestamps must be finite")
        if self.transaction_id is not None and not 0 <= self.transaction_id <= 65535:
            raise ValueError("DNS transaction ID must fit in 16 bits")
        if self.answer_count < 0:
            raise ValueError("DNS answer count cannot be negative")
        for port in (self.client_port, self.server_port):
            if port is not None and not 0 <= port <= 65535:
                raise ValueError("DNS transport ports must fit in 16 bits")


@dataclass(frozen=True)
class DNSCorrelation:
    query: Query
    response: Query
    query_token: int | None
    latency_ms: float

    @property
    def answer_count(self) -> int:
        return self.response.answer_count

    @property
    def response_code(self) -> int | None:
        return self.response.response_code


class DNSCorrelator:
    """Correlate UDP DNS requests and responses using their transport tuple and DNS ID."""

    def __init__(self, timeout: float = 30.0, max_pending: int = 4096) -> None:
        if not isfinite(timeout) or timeout <= 0 or max_pending < 1:
            raise ValueError("Correlation timeout and pending limit must be positive")
        self.timeout = timeout
        self.max_pending = max_pending
        self.pending = OrderedDict()
        self.last_time = float("-inf")
        self.expired = 0
        self.evicted = 0
        self.unmatched_responses = 0
        self.retransmissions = 0

    @staticmethod
    def _key(event: Query) -> tuple[int | None, str, int | None, str, int | None, str, str]:
        return (event.transaction_id, event.client, event.client_port, event.server,
                event.server_port, event.name, event.qtype)

    @property
    def pending_count(self) -> int:
        return len(self.pending)

    def process(self, event: Query, token: int | None = None) -> DNSCorrelation | None:
        now = self.last_time = max(event.timestamp, self.last_time)
        while self.pending:
            _, (_, timestamp, _) = next(iter(self.pending.items()))
            if now - timestamp <= self.timeout:
                break
            self.pending.popitem(last=False)
            self.expired += 1

        if event.transaction_id is None:
            return None
        key = self._key(event)
        if not event.is_response:
            if key in self.pending:
                self.retransmissions += 1
                return None
            if len(self.pending) >= self.max_pending:
                self.pending.popitem(last=False)
                self.evicted += 1
            self.pending[key] = (event, now, token)
            return None

        matched = self.pending.pop(key, None)
        if matched is None:
            self.unmatched_responses += 1
            return None
        query, _, query_token = matched
        return DNSCorrelation(query, event, query_token,
                              round(max(0.0, event.timestamp - query.timestamp) * 1000, 3))


@dataclass(frozen=True)
class Session:
    client: str | None = None
    server: str | None = None
    domain: str | None = None
    start: float | None = None
    end: float | None = None

    def __post_init__(self) -> None:
        for field_name in ("client", "server"):
            value = getattr(self, field_name)
            if value is not None:
                object.__setattr__(self, field_name, str(ip_address(value)))
        if self.domain and normalize_name(self.domain) != self.domain:
            raise ValueError("Session domain must be lowercase without a trailing dot")
        for value in (self.start, self.end):
            if value is not None and (not isfinite(value) or value < 0):
                raise ValueError("Session boundaries must be nonnegative seconds")
        if self.start is not None and self.end is not None and self.start > self.end:
            raise ValueError("Session start follows its end")

    def matches(self, query: Query, elapsed: float) -> bool:
        return (
            (self.client is None or self.client == query.client)
            and (self.server is None or self.server == query.server)
            and (self.domain is None or query.name == self.domain or query.name.endswith("." + self.domain))
            and (self.start is None or elapsed >= self.start)
            and (self.end is None or elapsed <= self.end)
        )


def from_packet(packet: Any) -> Query | None:
    """Parse one Scapy packet into a normalized DNS query or response event."""
    from scapy.layers.dns import DNS, dnsqtypes
    from scapy.layers.inet import IP, UDP
    from scapy.layers.inet6 import IPv6

    udp = packet.getlayer(UDP)
    dns = packet.getlayer(DNS)
    network = packet.getlayer(IP)
    if network is None:
        network = packet.getlayer(IPv6)
    if udp is None or network is None or dns is None or not dns.qd:
        return None
    is_response = bool(dns.qr)
    if (is_response and udp.sport != 53) or (not is_response and udp.dport != 53):
        return None
    question = dns.qd[0]
    name = normalize_name(question.qname)
    if name is None:
        return None
    qtype = dnsqtypes.get(question.qtype, str(question.qtype))
    if is_response:
        client, server = network.dst, network.src
        answer_count = int(dns.ancount or 0)
        return Query(float(packet.time), client, server, name, qtype, len(packet), True,
                     int(dns.id), int(dns.rcode), answer_count, int(udp.dport), int(udp.sport))
    return Query(float(packet.time), network.src, network.dst, name, qtype, len(packet),
                 False, int(dns.id), None, 0, int(udp.sport), int(udp.dport))


def resolver_rows(stream: IO[str]) -> Iterator[tuple[Query | None, str | None]]:
    """Yield normalized query records or line-specific parse errors from CSV."""
    reader = csv.DictReader(stream)
    if not {"timestamp", "client", "server", "qname"} <= set(reader.fieldnames or ()):
        raise ValueError("expected timestamp,client,server,qname columns")
    for row in reader:
        try:
            name = normalize_name(row["qname"] or "")
            timestamp = float(row["timestamp"])
            if not name or not isfinite(timestamp):
                raise ValueError("invalid query name or timestamp")
            yield Query(timestamp, str(ip_address(row["client"])), str(ip_address(row["server"])),
                        name, row.get("qtype") or ""), None
        except (ValueError, TypeError) as exc:
            yield None, f"line {reader.line_num}: {exc}"


def read_events(path: str | Path) -> Iterator[Query]:
    """Read supported DNS messages; packet captures may include requests and responses."""
    path = Path(path)
    if path.suffix.lower() != ".csv":
        from scapy.all import PcapReader

        with PcapReader(str(path)) as packets:
            for packet in packets:
                event = from_packet(packet)
                if event is not None:
                    yield event
        return

    # CSV columns: timestamp (epoch seconds), client IP, server IP, qname, optional qtype.
    with path.open(encoding="utf-8-sig", newline="") as stream:
        for query, error in resolver_rows(stream):
            if error:
                raise ValueError(f"{path}: {error}")
            yield query


def read_queries(path: str | Path) -> Iterator[Query]:
    """Read query-only events for existing scoring and training callers."""
    for event in read_events(path):
        if not event.is_response:
            yield event
