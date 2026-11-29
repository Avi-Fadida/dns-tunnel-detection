"""Read completed DNS Client queries from the Windows event log."""

import subprocess
from datetime import datetime
from time import sleep
from typing import Callable, Iterator
from xml.etree import ElementTree as ET

from dns_sentinel.dns_events import Query, normalize_name

CHANNEL = "Microsoft-Windows-DNS-Client/Operational"
EVENT_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
QTYPE_NAMES = {"1": "A", "5": "CNAME", "12": "PTR", "15": "MX", "16": "TXT",
               "28": "AAAA", "33": "SRV", "64": "SVCB", "65": "HTTPS"}


def read_event_log(*args: str) -> ET.Element:
    """Run ``wevtutil`` and parse its XML response."""
    result = subprocess.run(
        ["wevtutil.exe", *args], capture_output=True, timeout=15,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode:
        reason = result.stderr.decode(errors="replace").strip()
        raise RuntimeError(reason or f"wevtutil returned {result.returncode}")
    return ET.fromstring(result.stdout) if result.stdout.strip() else ET.Element("Events")


def event_queries(root: ET.Element) -> Iterator[tuple[int, Query | None]]:
    """Convert DNS Client event records to query events when their names are valid."""
    for event in root.iter(EVENT_NS + "Event"):
        system = event.find(EVENT_NS + "System")
        record_id = int(system.findtext(EVENT_NS + "EventRecordID"))
        data = {item.get("Name"): item.text or ""
                for item in event.findall(f"{EVENT_NS}EventData/{EVENT_NS}Data")}
        name = normalize_name(data.get("QueryName", ""))
        if name is None:
            yield record_id, None
            continue
        time_node = system.find(EVENT_NS + "TimeCreated")
        timestamp = datetime.fromisoformat(time_node.attrib["SystemTime"].replace("Z", "+00:00")).timestamp()
        client = system.findtext(EVENT_NS + "Computer") or "This PC"
        qtype = data.get("QueryType", "")
        yield record_id, Query(timestamp, client, "Unavailable in Windows DNS log", name,
                               QTYPE_NAMES.get(qtype, qtype))


def watch(on_ready: Callable[[], None], on_query: Callable[[Query], None]) -> None:
    """Poll enabled DNS Client events and pass newly completed queries to a callback."""
    config = read_event_log("gl", CHANNEL, "/f:xml")
    if config.get("enabled", "").lower() != "true":
        raise RuntimeError("The Windows DNS Client log is disabled. Enable it in Event Viewer first.")

    # Anchor at the newest record so browsing history isn't added to the live feed.
    last = read_event_log("qe", CHANNEL, "/rd:true", "/c:1", "/f:xml", "/e:Events")
    record = next(last.iter(EVENT_NS + "EventRecordID"), None)
    cursor = int(record.text) if record is not None else 0
    on_ready()
    while True:
        predicate = f"*[System[EventID=3008 and EventRecordID>{cursor}]]"
        batch = read_event_log("qe", CHANNEL, f"/q:{predicate}", "/rd:false", "/c:256",
                               "/f:xml", "/e:Events")
        for cursor, query in event_queries(batch):
            if query is not None:
                on_query(query)
        sleep(1)
