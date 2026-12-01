"""Verify demo alerts and their event linkage from persisted JSONL."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile


def rows(path):
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream]


def verify(directory, offline=False):
    events = {(event["run_id"], event["event_id"]): event for event in rows(directory / "events.jsonl")}
    alerts = rows(directory / "alerts.jsonl")
    expected = {
        "DEMO_EXEC": ("PROCESS_EXEC", "outcome", "success"),
        "DEMO_FILE": ("FILE_OPEN", "attempt", "unknown"),
        "DEMO_CONNECT": ("NETWORK_CONNECT", "attempt", "unknown"),
    }
    found = set()
    for alert in alerts:
        rule = alert["rules"][0]["id"]
        evidence, = alert["evidence"]
        event = events[(alert["run_id"], evidence["event_id"])]
        assert (event["event_type"], event["phase"], event["outcome"]) == expected[rule], (rule, evidence)
        assert (evidence["phase"], evidence["outcome"]) == expected[rule][1:], evidence
        found.add(rule)
    assert found == set(expected), f"Missing demo alerts: {set(expected) - found}"
    if offline:
        assert len(events) == 4 and len(alerts) == 3, (len(events), len(alerts))
    print(f"Verified {len(alerts)} demo alerts with persisted evidence across exec, file and connect.")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run with Python assertions enabled")
    if len(sys.argv) == 3 and sys.argv[1] == "--fixture":
        with tempfile.TemporaryDirectory(prefix="monitor-demo-test-") as directory:
            subprocess.run([sys.argv[2], directory], check=True)
            verify(Path(directory), offline=True)
    elif len(sys.argv) == 2:
        verify(Path(sys.argv[1]))
    else:
        raise SystemExit("Usage: check_prototype_demo.py LOG_DIR | --fixture EXECUTABLE")
