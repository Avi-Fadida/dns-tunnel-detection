import os

import pytest

from dns_sentinel.dns_events import from_packet


@pytest.mark.skipif(os.name == "nt", reason="Windows Scapy initializes Npcap interfaces on import")
def test_scapy_packet_layers_parse_real_query_and_response():
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    from scapy.layers.inet import IP, UDP

    query_packet = IP(src="192.0.2.10", dst="192.0.2.53") / UDP(sport=53000, dport=53) / DNS(
        id=17, qr=0, qd=DNSQR(qname="www.example.com", qtype="A")
    )
    query_packet.time = 10.0
    query = from_packet(query_packet)
    assert query is not None and not query.is_response
    assert (query.client, query.server, query.transaction_id, query.client_port) == (
        "192.0.2.10", "192.0.2.53", 17, 53000
    )

    response_packet = IP(src="192.0.2.53", dst="192.0.2.10") / UDP(sport=53, dport=53000) / DNS(
            id=17, qr=1, ancount=1, qd=DNSQR(qname="www.example.com", qtype="A"),
        an=DNSRR(rrname="www.example.com", type="A", rdata="192.0.2.80"),
    )
    response_packet.time = 10.025
    response = from_packet(response_packet)
    assert response is not None and response.is_response
    assert (response.client, response.server, response.transaction_id, response.server_port) == (
        "192.0.2.10", "192.0.2.53", 17, 53
    )
    assert response.answer_count == 1
