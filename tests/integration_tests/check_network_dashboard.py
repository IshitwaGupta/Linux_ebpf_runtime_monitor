"""Check network filtering, PID reuse and event rollover with inherited descriptors."""

import json
import os
from pathlib import Path
import runpy
import sys
import tempfile

dashboard = runpy.run_path(sys.argv[1])


def event(event_id, pid, start, address, port, family, run="a"):
    process = {"tgid": pid, "comm": "fixture"}
    if start is not None:
        process["start_ns"] = start
    return {"run_id": run, "event_id": event_id, "event_type": "NETWORK_CONNECT",
            "timestamp_monotonic_ns": event_id, "process": process, "phase": "attempt", "outcome": "unknown",
            "payload": {"destination_address": address, "destination_port": port, "family": family}}


def write(path, rows):
    path.write_text("".join(json.dumps(row) + "\n" for row in rows))


with tempfile.TemporaryDirectory() as directory:
    events, alerts = (Path(directory) / name for name in ("events.jsonl", "alerts.jsonl"))
    rows = [
        event(1, 42, 2**60 + 1, "192.0.2.1", 443, "IPv4"),
        event(2, 42, 2**60 + 1, "192.0.2.2", 443, "IPv4"),
        event(3, 42, 2**60 + 2, "2001:db8::2", 0, "IPv6"),
        event(4, 43, None, "192.0.2.3", 80, "IPv4"),
        event(5, 43, None, "192.0.2.3", 80, "IPv4"),
        event(6, 42, 2**60 + 1, "192.0.2.1", 443, "IPv4", "b"),
        {"event_type": "FILE_OPEN", "event_id": 7},
    ]
    write(events, rows)
    alerts.touch()
    fd = os.open(events, os.O_RDONLY)
    try:
        view = dashboard["Data"](dashboard["Tail"](events, 100, fd), dashboard["Tail"](alerts, 100))
        view.refresh()
        result = view.network({"pid": "42", "destination": "192.0.2.0/24", "port": "443",
                               "family": "IPv4", "limit": "1"})
        assert result["total"] == 3 and len(result["rows"]) == 1
        assert [row["attempts"] for row in result["processes"]] == [2, 1]
        assert result["processes"][0]["start_ns"] == str(2**60 + 1)
        assert [row["r"]["event_id"] for row in view.network({"port": "0", "destination": "2001:0db8::2"})["rows"]] == [3]
        assert len(view.network({"pid": "43"})["processes"]) == 2
        for args in ({"pid": "0"}, {"port": "65536"}, {"family": "UDP"},
                     {"destination": "not-a-literal"}, {"limit": "-1"}):
            try:
                view.network(args)
            except ValueError:
                pass
            else:
                raise AssertionError(f"Invalid filter accepted: {args}")

        # Regrow the active file past the previous read offset on the same inode.
        previous_size = events.stat().st_size
        fresh = [event(i, 44, 1, "198.18.0.1", 23, "IPv4") for i in range(100, 112)]
        write(events, fresh)
        assert events.stat().st_size > previous_size
        assert os.fstat(fd).st_ino == events.stat().st_ino
        view.refresh()
        assert [row["r"]["event_id"] for row in view.network({})["rows"]] == list(range(111, 99, -1))
    finally:
        os.close(fd)
