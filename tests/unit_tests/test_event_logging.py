"""Check persisted alert evidence against deterministic decoder/processor fixtures."""

import json
import subprocess
import sys
import tempfile
from pathlib import Path


def read_jsonl(path):
    data = path.read_bytes()
    assert data.endswith(b"\n"), path
    return [json.loads(line) for line in data.split(b"\n")[:-1]]


def verify(directory):
    events = read_jsonl(directory / "events.jsonl")
    alerts = read_jsonl(directory / "alerts.jsonl")
    run_ids = ("0000000000001234", "ffffffffffffffff")
    assert len(events) == 18 and len(alerts) == 2
    index = {(event["run_id"], event["event_id"]): event for event in events}
    assert len(index) == len(events)
    for run_id in run_ids:
        rows = [index[(run_id, event_id)] for event_id in range(1, 10)]
        attempt, execution, fork, file, ipv4, ipv6, partial, credentials, exit_event = rows
        assert [row["event_type"] for row in rows] == [
            "PROCESS_EXEC_ATTEMPT", "PROCESS_EXEC", "PROCESS_FORK", "FILE_OPEN",
            "NETWORK_CONNECT", "NETWORK_CONNECT", "NETWORK_CONNECT", "CREDENTIAL_CHANGE", "PROCESS_EXIT",
        ]
        assert all(row["schema_version"] == 1 and row["wire_schema_version"] == 2 for row in rows)
        assert [row["timestamp_monotonic_ns"] for row in rows] == [10, 11, 20, 21, 22, 23, 24, 25, 26]
        assert (attempt["phase"], attempt["outcome"], attempt["payload"]["path_hex"]) == ("attempt", "unknown", "ff")
        assert (execution["phase"], execution["outcome"], execution["payload"]["path"]) == ("outcome", "success", 'x"y')
        assert fork["phase"] == exit_event["phase"] == "observation"
        assert fork["payload"]["child"]["parent"] == {"tgid": 31, "start_ns": 5}
        assert fork["payload"]["child"]["executable"] == 'x"y'
        assert file["process"] == {
            "tgid": 45, "tid": 45, "uid": 1000, "gid": 1000, "start_ns": 18,
            "comm": "fixture\n", "parent_tgid": 31, "parent": {"tgid": 31, "start_ns": 5},
            "executable": 'x"y', "executable_truncated": False,
        }
        assert file["payload"] == {
            "operation": "openat2", "dirfd": -100, "open_flags": (1 << 64) - 1,
            "mode": 0, "resolve": 8, "path": "a\nb", "path_truncated": False,
        }
        assert ipv4["payload"]["destination_address"] == "127.0.0.1"
        assert ipv6["payload"]["destination_address"] == "::1"
        assert ipv4["payload"]["destination_port"] == ipv6["payload"]["destination_port"] == 4444
        assert partial["read_failed"] and partial["wire_flags"] == 2
        assert set(partial["payload"]) == {
            "operation", "family", "address_family", "connection_phase", "connection_outcome",
            "protocol", "fd", "addr_len",
        }
        assert partial["payload"]["protocol"] == "unknown"
        assert partial["payload"]["connection_phase"] == "attempt"
        assert partial["payload"]["connection_outcome"] == "unknown"
        assert set(partial["process"]) == {"tgid", "tid", "uid", "gid"}
        assert credentials["payload"] == {
            "operation": "setresuid", "requested": [
                {"value": (1 << 32) - 1, "unchanged": True}, {"value": 1000, "unchanged": False},
                {"value": (1 << 32) - 1, "unchanged": True},
            ], "old_euid": 1000, "old_egid": 0,
        }
        assert exit_event["payload"] == {"scope": "group-leader", "wait_status": 256}

    assert [alert["run_id"] for alert in alerts] == list(run_ids)
    for alert in alerts:
        assert alert["alert_id"] == alert["run_id"] + ":1"
        assert [ref["event_id"] for ref in alert["evidence"]] == [1, 2, 4, 5, 8]
        for ref in alert["evidence"]:
            event = index[(alert["run_id"], ref["event_id"])]
            assert (event["phase"], event["outcome"]) == (ref["phase"], ref["outcome"])


def main():
    if not __debug__ or len(sys.argv) < 2:
        raise SystemExit("Run with assertions enabled and pass the fixture executable, optionally prefixed by Valgrind.")
    command = [*sys.argv[1:-1], str(Path(sys.argv[-1]).resolve())]
    with tempfile.TemporaryDirectory(prefix="monitor-event-logging-") as directory:
        subprocess.run([*command, directory], check=True)
        verify(Path(directory))


if __name__ == "__main__":
    main()
