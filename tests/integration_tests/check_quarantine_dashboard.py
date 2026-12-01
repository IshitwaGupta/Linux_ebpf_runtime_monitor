"""Exercise containment journal replay without privileges or process signals."""

import json
from pathlib import Path
import runpy
import sys
import tempfile

dashboard = runpy.run_path(sys.argv[1])
Data, Tail = dashboard["Data"], dashboard["Tail"]
BOOT = "00000000-0000-4000-8000-000000000001"
TICKS = 2**60 + 1
FIRST, ALIAS, REUSED, REJECTED = (f"0123456789abcdef:{n}" for n in range(1, 5))
NOW = 1_700_000_000_123_000_000


def audit(alert_id, action, stage, request, prior=0, ticks=TICKS, error=0):
    row = {"schema_version": 1, "alert_id": alert_id, "request_id": f"{request:016x}",
           "action": action, "stage": stage, "prior_custody": prior,
           "actor_uid": 1000, "actor_euid": 0, "actor_login_uid": 1001, "errno": error,
           "wall_time_unix_ns": NOW + request * 1_000_000_000}
    if ticks is not None:
        row.update(tgid=42, boot_id=BOOT, start_ticks=ticks)
    return row


def write(path, rows, mode="w"):
    with path.open(mode) as stream:
        for row in rows:
            stream.write(json.dumps(row) + "\n")


with tempfile.TemporaryDirectory() as tmp:
    events, alerts, journal = (Path(tmp) / name for name in ("events", "alerts", "quarantine.jsonl"))
    events.touch()
    write(alerts, [
        {"alert_id": FIRST, "process": {"tgid": 42, "comm": "fixture"}, "score": 83,
         "severity": "HIGH", "explanation": "Test rule matched", "rules": [{"id": "TEST"}],
         "containment_identity": {"boot_id": BOOT, "start_ticks": TICKS}},
        {"alert_id": REJECTED, "process": {"tgid": 43, "comm": "unavailable"}, "score": 20},
    ])
    view = Data(Tail(events, 20), Tail(alerts, 20), quarantine=Tail(journal, 20))
    view.refresh()
    assert view.containment({})["error"]
    write(journal, [
        audit(FIRST, "quarantine", "intent", 1),
        audit(FIRST, "quarantine", "signal_sent", 1),
        audit(FIRST, "release", "intent", 2, prior=2),
        audit(FIRST, "release", "failed", 2, prior=2, error=3),
        audit(ALIAS, "quarantine", "rejected", 3, prior=2, error=114),
        audit(ALIAS, "release", "intent", 4, prior=2),
        audit(ALIAS, "release", "signal_sent", 4, prior=2),
        audit(FIRST, "quarantine", "intent", 5, prior=4),
        audit(FIRST, "quarantine", "signal_sent", 5, prior=4),
        audit(FIRST, "terminate", "intent", 6, prior=2),
        audit(FIRST, "terminate", "signal_sent", 6, prior=2),
        audit(FIRST, "terminate", "rejected", 7, prior=6, error=1),
        audit(REUSED, "quarantine", "intent", 8, ticks=TICKS + 1),
        audit(REUSED, "quarantine", "rejected", 10, ticks=TICKS + 1, prior=1, error=114),
        audit(REJECTED, "quarantine", "rejected", 9, ticks=None, error=2),
        {"schema_version": 8},
    ])
    result = view.containment({})
    assert result["invalid"] == 1 and result["total"] == 4
    rows = {row["alert_id"]: row for row in result["rows"]}
    first = rows[FIRST]
    assert first["recorded_state"] == rows[ALIAS]["recorded_state"] == "terminate_requested"
    assert first["comm"] == "fixture" and first["pid"] == 42 and first["start_ticks"] == str(TICKS)
    assert first["reason"] == "Test rule matched" and first["score"] == 83 and first["severity"] == "HIGH"
    assert first["quarantine"]["wall_time_unix_ns"] == NOW + 5_000_000_000
    assert first["release"]["stage"] == "failed" and first["release"]["errno"] == 3
    assert rows[ALIAS]["release"]["stage"] == "signal_sent"
    assert first["terminate"]["stage"] == "rejected"
    assert rows[REUSED]["recorded_state"] == "stop_pending" and not rows[REUSED]["alert_available"]
    assert rows[REUSED]["quarantine"]["stage"] == "intent"
    assert rows[REJECTED]["recorded_state"] is None and rows[REJECTED]["quarantine"] is None
    assert rows[REJECTED]["pid"] == 43

    detail = view.containment({"alert": FIRST})["rows"][0]
    assert detail["history_count"] == len(detail["history"]) == 9
    assert detail["history"][1]["stage"] == "signal_sent"
    assert detail["history"][1]["actor_login_uid"] == 1001
    assert detail["alert"]["rules"] == [{"id": "TEST"}]
    assert view.containment({"alert": "missing"})["rows"] == []
    write(alerts, [])
    view.refresh()
    detail = view.containment({"alert": FIRST})["rows"][0]
    assert detail["alert"] is None and detail["pid"] == 42 and detail["recorded_state"] == "terminate_requested"
    write(journal, [audit(REUSED, "quarantine", "failed", 8, ticks=TICKS + 1, error=3)], "a")
    row = view.containment({"alert": REUSED})["rows"][0]
    assert row["recorded_state"] == "unmanaged" and row["quarantine"] is None
    view.quarantine = Tail(journal, 2)
    assert view.containment({})["truncated"]
