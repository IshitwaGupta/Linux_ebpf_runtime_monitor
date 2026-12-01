"""Use ordinary-user fixtures, the real pidfd backend and the HTTP review boundary."""

import base64
from contextlib import ExitStack, suppress
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace


backend, dashboard = sys.argv[1:]
server = runpy.run_path(str(Path(dashboard) / "server.py"))
module = runpy.run_path(str(Path(dashboard) / "demo_control.py"))
boot = "12345678-1234-1234-1234-123456789abc"
if not 1000 <= os.geteuid() < 65534:
    raise SystemExit(77)

HOST = "127.0.0.1:8765"


def communicate(handler, *, action="release", key="0000000000000001:1", token="secret",
                origin=True, confirmed=True, get=None):
    headers = {"Content-Type": "application/json", "Host": HOST, "Connection": "close"}
    if token:
        headers["Authorization"] = "Basic " + base64.b64encode(f"monitor:{token}".encode()).decode()
    if origin:
        headers["Origin"] = "http://" + HOST if origin is True else origin
    if confirmed:
        headers["X-Monitor-Review"] = "confirm"
    body = json.dumps({"action": action, "alert_id": key})
    headers["Content-Length"] = str(len(body))
    prefix = f"GET {get} HTTP/1.1\r\n" if get else "POST /api/review HTTP/1.1\r\n"
    raw = prefix + "".join(f"{name}: {value}\r\n" for name, value in headers.items()) + "\r\n" + body
    output = bytearray()

    class Connection:
        def makefile(self, *_args):
            return io.BytesIO(raw.encode())

        def sendall(self, value):
            output.extend(value)

        def settimeout(self, _seconds):
            pass

    handler(Connection(), ("127.0.0.1", 1), None)
    head, details = bytes(output).split(b"\r\n\r\n", 1)
    return int(head.split()[1]), details


def write_alert(path, pid, sequence, *, run="0000000000000001", score=100, ticks=None):
    key = f"{run}:{sequence}"
    tgid = module["task_stat"](pid)[1] if ticks is None else ticks
    row = {"schema_version": 1, "alert_id": key, "run_id": run, "severity": "CRITICAL",
           "score": score, "correlation_pattern": "CORR_001",
           "rules": [{"id": rule} for rule in ("DEMO_EXEC", "DEMO_FILE", "DEMO_NET")],
           "process": {"tgid": pid, "start_ns": 1},
           "containment_identity": {"start_ticks": tgid, "boot_id": boot}}
    with path.open("a") as stream:
        stream.write(json.dumps(row) + "\n")
    return key


def wait_for(check, message):
    until = time.monotonic() + 6
    while time.monotonic() < until:
        if check():
            return
        time.sleep(0.025)
    raise AssertionError(message)


with ExitStack() as stack:
    work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="monitor-review-")))
    stage = work / "staged"
    shutil.copy(backend, stage)
    alert_path = work / "alerts.jsonl"
    alert_path.touch(mode=0o600)
    alerts = os.open(alert_path, os.O_RDONLY)
    stack.callback(os.close, alerts)
    broker, renderer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    stack.enter_context(broker)
    stack.enter_context(renderer)
    control = module["DemoControl"](os.geteuid(), backend, work, stage,
                                   {"run_id": "0000000000000001", "detector": {"threshold_critical": 80}},
                                   alerts, broker)
    data = server["Data"](server["Tail"](work / "events.jsonl", 32), server["Tail"](alert_path, 32))
    data.review = server["ReviewChannel"](os.dup(renderer.fileno()))
    stack.callback(data.review.socket.close)
    handler = server["make_handler"](data, {HOST}, "secret")
    stop = threading.Event()
    errors = []

    def tick():
        try:
            while not stop.wait(0.02):
                control.tick()
        except BaseException as error:
            errors.append(error)
        finally:
            control.close()

    reader = threading.Thread(target=tick)
    reader.start()
    children = []
    try:
        def launch(args):
            child = subprocess.Popen(args)
            children.append(child)
            # Wait for exec to finish before pinning and recording the identity.
            wait_for(lambda: os.path.samefile(f"/proc/{child.pid}/exe", args[0]), "exec")
            return child

        denied = launch(["/bin/sleep", "12"])
        write_alert(alert_path, denied.pid, 1)
        child = launch([str(stage), "combined"])
        write_alert(alert_path, child.pid, 2, run="0000000000000002")
        write_alert(alert_path, child.pid, 3, score=79)
        write_alert(alert_path, child.pid, 4, ticks=0)
        key = write_alert(alert_path, child.pid, 5)
        wait_for(lambda: module["task_stat"](child.pid)[0] == "T", "automatic stop")
        assert module["task_stat"](denied.pid)[0] != "T"
        pending = data.review.request({"action": "pending"})["pending"]
        assert [row["alert"]["alert_id"] for row in pending] == [key]
        assert pending[0]["state"] == "leader_stopped" and pending[0]["review_seconds"] > 0
        query = f"/api/review?run=0000000000000001&pid={child.pid}&start=1"
        assert communicate(handler, get=query, token=None)[0] == 401
        status, body = communicate(handler, get=query)
        assert status == 200 and json.loads(body)["pending"][0]["alert"]["alert_id"] == key
        status, body = communicate(handler, get=query.replace("start=1", "start=2"))
        assert status == 200 and json.loads(body)["pending"] == []
        # The live hold still resolves even when its alert has left the tail.
        snapshot = {"run_id": "0000000000000001", "processes": [
            {"tgid": child.pid, "start_ns": 1, "score": 100, "score_factors": []}
        ]}
        data.session = SimpleNamespace(risk=lambda: snapshot)
        original_tail = data.al
        data.al = server["Tail"](work / "empty-alerts.jsonl", 32)
        status, body = communicate(handler, get="/api/threats")
        assert status == 200 and json.loads(body)["rows"][0]["containment"] == "leader_stopped"
        data.al = original_tail
        assert communicate(handler, key=key, token=None)[0] == 401
        assert communicate(handler, key=key, origin="http://example.invalid")[0] == 403
        assert communicate(handler, key=key, confirmed=False)[0] == 403
        assert communicate(handler, action="quarantine", key=key)[0] == 400
        assert communicate(handler, key="0000000000000001:1")[0] == 409
        assert communicate(handler, key=key, action="keep")[0] == 200
        assert module["task_stat"](child.pid)[0] == "T"
        assert communicate(handler, key=key)[0] == 200
        assert module["task_stat"](child.pid)[0] != "T"
        assert data.review.request({"action": "pending"}) == {"pending": []}
        status, body = communicate(handler, get=f"/api/review?alert={key}")
        assert status == 200 and json.loads(body)["pending"] == []
        write_alert(alert_path, child.pid, 6)
        victim = launch([str(stage), "combined"])
        key = write_alert(alert_path, victim.pid, 7)
        wait_for(lambda: module["task_stat"](victim.pid)[0] == "T", "second automatic stop")
        assert module["task_stat"](child.pid)[0] != "T"
        assert communicate(handler, action="terminate", key=key)[0] == 200
        assert victim.wait(timeout=4) == -signal.SIGKILL

        stranded = launch([str(stage), "combined"])
        write_alert(alert_path, stranded.pid, 8)
        wait_for(lambda: module["task_stat"](stranded.pid)[0] == "T", "third automatic stop")
        stop.set()
        reader.join(timeout=6)
        assert not errors and not reader.is_alive()
        assert module["task_stat"](stranded.pid)[0] != "T"
        journal = [json.loads(line) for line in (work / "quarantine.jsonl").read_text().splitlines()]
        verified = [(r["action"], r["observation"], r["operator_uid"]) for r in journal if r["stage"] == "verified"]
        uid = os.geteuid()
        assert verified == [("quarantine", "leader_stopped", 0), ("keep", "leader_stopped", uid),
                            ("release", "resumed", uid), ("quarantine", "leader_stopped", 0),
                            ("terminate", "exited", uid), ("quarantine", "leader_stopped", 0),
                            ("release", "resumed", 0)], verified
    finally:
        stop.set()
        reader.join(timeout=6)
        for child in children:
            if child.poll() is None:
                with suppress(ProcessLookupError):
                    child.kill()
            child.wait(timeout=3)
print("Verified designation, automatic stop, authenticated review, original process actions and shutdown cleanup")
