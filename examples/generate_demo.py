"""Build the offline PCAP and synthetic training inputs for the dashboard demo."""

import csv
import json
import random
import string
from argparse import ArgumentParser
from pathlib import Path

EXAMPLES = Path(__file__).resolve().parent
FIELDS = ("timestamp", "client", "server", "qname", "qtype")


def write_pcap(path: Path) -> None:
    from scapy.all import DNS, DNSQR, DNSRR, IP, UDP, wrpcap

    packets = []
    for trace in ("normal.csv", "tunnel-like.csv"):
        with (EXAMPLES / trace).open(encoding="utf-8", newline="") as stream:
            for row in csv.DictReader(stream):
                query_id = len(packets) // 2 + 1
                port = 49152 + query_id
                name = row["qname"]
                question = DNSQR(qname=name, qtype=row["qtype"])
                tunnel_example = trace == "tunnel-like.csv"
                query = IP(src=row["client"], dst=row["server"]) / UDP(sport=port, dport=53) / DNS(
                    id=query_id, rd=1, qd=question,
                )
                answer = None
                if not tunnel_example and row["qtype"] == "A":
                    answer = DNSRR(rrname=name, type="A", ttl=60, rdata="198.51.100.20")
                reply = IP(src=row["server"], dst=row["client"]) / UDP(sport=53, dport=port) / DNS(
                    id=query_id, qr=1, rd=1, ra=1, qd=question, rcode=3 if tunnel_example else 0, an=answer,
                )
                query.time = float(row["timestamp"])
                reply.time = query.time + 0.018
                packets.extend((query, reply))
    wrpcap(str(path), packets)


def write_training_inputs(output: Path) -> None:
    rng = random.Random(42)
    alphabet = string.ascii_lowercase + string.digits
    words = ("help", "status", "portal", "news", "docs", "assets", "files", "mail")
    benign = [f"{service}.{region}.training.test" for service in words
              for region in ("north", "south", "east", "west")]
    tunnel = ["".join(rng.choices(alphabet, k=rng.randint(23, 35))) + ".demo-tunnel.test" for _ in range(64)]

    for filename, names in (("train-benign.csv", benign), ("train-tunnel.csv", tunnel)):
        with (output / filename).open("w", encoding="utf-8", newline="") as stream:
            writer = csv.writer(stream)
            writer.writerow(FIELDS)
            for offset, name in enumerate(names):
                writer.writerow((1780000200 + offset, "198.51.100.10", "198.51.100.53", name, "A"))

    manifest = {
        "role": "train",
        "captures": [
            {"path": "train-benign.csv", "sessions": []},
            {"path": "train-tunnel.csv", "sessions": [{"domain": "demo-tunnel.test"}]},
        ],
    }
    (output / "train.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=Path("data/synthetic"))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    write_pcap(args.output / "synthetic-dns.pcap")
    write_training_inputs(args.output)
    print(f"Wrote synthetic-dns.pcap and training inputs to {args.output}")


if __name__ == "__main__":
    main()
