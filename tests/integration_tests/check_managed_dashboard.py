"""Exercise the production supervisor with an unprivileged monitor fixture."""

import base64
import contextlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time


DASHBOARD = Path(sys.argv[1]).resolve()
LAUNCH = (
    "import os, runpy, sys; from pathlib import Path; "
    "runpy.run_path(sys.argv[1])['run'](os.geteuid(), int(sys.argv[2]), "
    "Path(sys.argv[3]), sys.argv[4:])"
)
MOCK_MONITOR = """
from pathlib import Path
import json
import os
import signal
import sys
import time

root = Path(sys.argv[1])
def stop(*_):
    (root / "monitor.stopped").touch()
    sys.exit(0)

signal.signal(signal.SIGTERM, stop)
for log in ("events.jsonl", "alerts.jsonl"):
    path = root / log
    path.touch(mode=0o600)
with os.fdopen(int(os.environ["MONITOR_DASHBOARD_POLICY_FD"]), "w") as policy:
    json.dump({"schema_version": 1, "run_id": "test-run", "rules": [
        {"id": "fixture-only", "enabled": True, "description": "fixture policy"}
    ]}, policy)
print("Collecting scope=all hooks=13", file=sys.stderr, flush=True)
while True:
    time.sleep(0.1)
"""


def get(port, token=None, path="/api/summary", method="GET"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        headers = {}
        if token is not None:
            encoded = base64.b64encode(f"monitor:{token}".encode()).decode()
            headers["Authorization"] = "Basic " + encoded
        connection.request(method, path, headers=headers)
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def append(path, row):
    with path.open("a") as file:
        file.write(json.dumps(row) + "\n")


def command(dashboard, port, directory, mock):
    return [sys.executable, "-I", "-c", LAUNCH, str(dashboard / "supervise.py"),
            str(port), str(directory), sys.executable, "-I", str(mock), str(directory)]


def check(work, port):
    dashboard = work / "dashboard"
    shutil.copytree(DASHBOARD, dashboard)
    directory = work / "custom log dir"
    directory.mkdir(mode=0o700)
    mock = work / "monitor.py"
    mock.write_text(MOCK_MONITOR)
    token_file = directory / "dashboard-token"

    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notification:
        address = "\0monitor-dashboard-" + str(os.getpid())
        notification.bind(address)
        notification.settimeout(12)
        env = dict(os.environ, NOTIFY_SOCKET="@" + address[1:])
        args = command(dashboard, port, directory, mock)
        with subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) as launch:
            try:
                assert notification.recv(100) == b"READY=1"
                token = token_file.read_text().strip()
                assert token and stat.S_IMODE(token_file.stat().st_mode) == 0o600
                assert get(port)[0] == 401
                assert get(port, "incorrect")[0] == 401
                status, body = get(port, token)
                assert status == 200 and json.loads(body)["total_events"] == 0
                for endpoint in ("/api/rules", "/api/health"):
                    assert get(port, path=endpoint)[0] == 401
                    assert get(port, token, endpoint, method="POST")[0] == 405
                status, body = get(port, token, "/api/rules")
                assert status == 200 and json.loads(body)["policy"]["rules"][0]["id"] == "fixture-only"
                status, body = get(port, token, "/api/health")
                health = json.loads(body)
                assert status == 200 and health["status"] == "attached" and health["hooks"] == 13
                assert health["run_id"] == "test-run" and health["metrics"]["rss_bytes"] > 0
                assert health["metrics"]["cpu_percent"] is None
                time.sleep(1.05)
                status, body = get(port, token, "/api/health")
                assert status == 200 and json.loads(body)["metrics"]["cpu_percent"] >= 0

                append(directory / "events.jsonl", {
                    "run_id": "test-run", "event_id": 1, "event_type": "PROCESS_EXEC",
                    "timestamp_monotonic_ns": 1, "process": {"tgid": 4242},
                })
                append(directory / "alerts.jsonl", {"run_id": "test-run", "severity": "CRITICAL"})
                status, body = get(port, token)
                assert status == 200
                summary = json.loads(body)
                assert summary["total_events"] == 1 and summary["total_alerts"] == 1
                assert summary["severity"] == {"CRITICAL": 1}
                append(directory / "events.jsonl", {
                    "run_id": "test-run", "event_id": 2, "event_type": "NETWORK_CONNECT",
                    "timestamp_monotonic_ns": 2, "process": {"tgid": 4242, "start_ns": 1},
                    "payload": {"family": "IPv4", "destination_address": "192.0.2.1", "destination_port": 443},
                })
                path = "/api/network?pid=4242&destination=192.0.2.0%2F24&port=443"
                assert get(port, path=path)[0] == 401
                status, body = get(port, token, path)
                assert status == 200 and json.loads(body)["rows"][0]["r"]["event_id"] == 2
                status, body = get(port, token, "/api/events?run=test-run&ids=1%2C2")
                assert status == 200 and [item["r"]["event_id"] for item in json.loads(body)] == [2, 1]
                assert get(port, token, "/api/events?ids=1")[0] == 400
                append(directory / "sandbox.jsonl", {"session_id": "fixture", "status": "running"})
                status, body = get(port, token, "/api/sandbox")
                assert status == 200 and json.loads(body)["rows"][0]["status"] == "running"
                append(directory / "sandbox.jsonl", {"session_id": "fixture", "status": "complete",
                                                      "output": "PASS fixture"})
                assert get(port, path="/api/sandbox")[0] == 401
                status, body = get(port, token, "/api/sandbox")
                assert status == 200 and json.loads(body)["rows"] == [
                    {"session_id": "fixture", "status": "complete", "output": "PASS fixture"}
                ]
                status, body = get(port, token, "/api/sandbox?session=fixture")
                assert status == 200 and [row["status"] for row in json.loads(body)["history"]] == ["running", "complete"]

                path = "/api/quarantine"
                journal = directory / "quarantine.jsonl"
                assert stat.S_IMODE(journal.stat().st_mode) == 0o600
                assert get(port, path=path)[0] == 401
                status, body = get(port, token, path)
                assert status == 200 and json.loads(body)["rows"] == []
                assert get(port, token, path, method="POST")[0] == 405
                identity = {"boot_id": "00000000-0000-4000-8000-000000000001", "start_ticks": 123}
                alert_id = "0123456789abcdef:1"
                append(directory / "alerts.jsonl", {"alert_id": alert_id, "process": {"tgid": 4242, "comm": "fixture"},
                                                    "containment_identity": identity, "severity": "HIGH", "score": 70})
                audit = {"schema_version": 1, "alert_id": alert_id, "action": "quarantine",
                         "request_id": "0000000000000001", "tgid": 4242, **identity}
                append(journal, {**audit, "stage": "intent"})
                status, body = get(port, token, path)
                assert status == 200 and json.loads(body)["rows"][0]["recorded_state"] == "stop_pending"
                append(journal, {**audit, "stage": "signal_sent"})
                status, body = get(port, token, path + "?alert=" + alert_id)
                row = json.loads(body)["rows"][0]
                assert status == 200 and row["recorded_state"] == "stop_requested"
                assert row["comm"] == "fixture" and row["score"] == 70
                assert [entry["stage"] for entry in row["history"]] == ["signal_sent", "intent"]
                status, body = get(port, token, "/api/summary?journals=1")
                assert status == 200 and json.loads(body)["journals"] == {
                    "quarantine": {"action": "quarantine", "stage": "signal_sent"},
                    "sandbox": {"profile": None, "status": "complete"},
                }

                duplicate = subprocess.run(args, capture_output=True, text=True, timeout=3)
                assert duplicate.returncode != 0 and "already running" in duplicate.stderr
                assert get(port, token)[0] == 200
                token_file.unlink()
            finally:
                if launch.poll() is None:
                    launch.terminate()
                _, errors = launch.communicate(timeout=12)
        assert launch.returncode == 0, errors
        assert notification.recv(100) == b"STOPPING=1"
    assert (directory / "monitor.stopped").exists() and not token_file.exists()
    with contextlib.suppress(ConnectionRefusedError):
        get(port)
        raise AssertionError("Dashboard still serves after shutdown")

    # A port collision must stop the daemon spawned for that startup.
    (directory / "monitor.stopped").unlink()
    with socket.socket() as occupied:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen()
        failed = subprocess.run(command(dashboard, occupied.getsockname()[1], directory, mock),
                                capture_output=True, text=True, timeout=12)
    assert failed.returncode != 0 and "dashboard did not start" in failed.stderr
    assert (directory / "monitor.stopped").exists() and not token_file.exists()


if os.geteuid() == 0:
    raise SystemExit(77)
try:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
except PermissionError:
    print("Skipping managed dashboard fixture because loopback sockets are unavailable")
    raise SystemExit(77)
with tempfile.TemporaryDirectory(prefix="monitor-dashboard-") as temporary:
    check(Path(temporary), port)
print("Managed dashboard authentication, live JSONL updates, duplicate guard and shutdown passed")
