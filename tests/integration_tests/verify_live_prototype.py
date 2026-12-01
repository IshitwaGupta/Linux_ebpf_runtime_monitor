#!/usr/bin/env python3
"""Run the native detector and explicit stop/continue on one disposable child."""

import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import runpy
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time


ROOT = Path(__file__).resolve().parents[2]
PAYLOAD = "harmless prototype fixture"
WORKLOAD = """
set -e
IFS= read -r -t 15 gate
IFS= read -r contents < "$1"
[[ $contents == "$3" ]]
exec 3<>"/dev/tcp/127.0.0.1/$2"
printf '%s\\n' "$contents" >&3
exec 3>&-
IFS= read -r -t 20 finish
[[ $finish == finish ]]
"""


def sudo(*args):
    return subprocess.run(["sudo", "-n", *map(str, args)], check=True,
                          capture_output=True, text=True, timeout=4).stdout


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def until(check, message, seconds=4):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.05)
    raise RuntimeError(message)


def rules(path, target, data, port):
    fields = [
        ("DEMO_LIVE_EXEC", "Private fixture execution", "PROCESS_EXEC", "HIGH",
         "path_prefix", str(target)),
        ("DEMO_LIVE_FILE", "Private fixture file-open attempt", "FILE_OPEN", "LOW",
         "path_prefix", str(data)),
        ("DEMO_LIVE_NET", "Loopback fixture connect attempt", "NETWORK_CONNECT", "MEDIUM",
         "destination_port", port),
    ]
    # JSON is a subset of the existing YAML rule grammar.
    records = []
    for name, description, event_type, severity, condition, value in fields:
        conditions = {condition: value}
        if event_type == "NETWORK_CONNECT":
            conditions["destination_address"] = "127.0.0.1"
        records.append(dict(id=name, name=description, description=description, event_type=event_type,
                            severity=severity, enabled=True, conditions=conditions))
    path.write_text(json.dumps({"rules": records}))


def process_stat(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    return fields[0], int(fields[19])


def launch_target(program, data, port, work):
    with (work / "target.stderr").open("w") as stderr:
        return subprocess.Popen(
            [program, "--noprofile", "--norc", "-c", WORKLOAD, "monitor-demo", data, str(port), PAYLOAD],
            stdin=subprocess.PIPE, stderr=stderr, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )


def fixture_rows(text, pid):
    return [
        row for line in text.split("\n")[:-1] if line.strip()
        if (row := json.loads(line)).get("process") and row["process"]["tgid"] == pid
    ]


def correlated(rows):
    return next((row for row in rows if row.get("correlation") == "process_sequence"), None)


def export(work, events, alerts):
    for name, rows in (("events.jsonl", events), ("alerts.jsonl", alerts)):
        (work / name).write_text("".join(json.dumps(row) + "\n" for row in rows))


def check_alert(alert, events, pid, ticks, target, data, port):
    require(alert["severity"] == "CRITICAL" and alert["score"] == 85, "Expected CRITICAL score 85")
    require(alert["process"]["tgid"] == pid and alert["process"]["start_ns"] > 0,
            "Missing target PID or process generation")
    proof = alert.get("containment_identity", {})
    require(proof.get("start_ticks") == ticks and proof.get("boot_id") ==
            Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "Alert lacks a matching native containment identity")
    factors = alert["score_factors"]
    require([f["points"] for f in factors] == [50, 10, 25] and all(f["reason"] for f in factors),
            "Unexpected score breakdown")
    by_id = {(event["run_id"], event["event_id"]): event for event in events}
    records = [by_id[(alert["run_id"], row["event_id"])] for row in alert["evidence"]]
    require([r["event_type"] for r in records] == ["PROCESS_EXEC", "FILE_OPEN", "NETWORK_CONNECT"],
            "Correlated evidence needs exec, file and network records")
    require(all(r["process"]["start_ns"] == alert["process"]["start_ns"] for r in records),
            "Evidence spans multiple process generations")
    require(records[0]["payload"]["path"] == str(target) and records[1]["payload"]["path"] == str(data),
            "Evidence paths must match the disposable workload")
    network = records[2]["payload"]
    require(network["destination_port"] == port and network["destination_address"] == "127.0.0.1",
            "Unexpected network evidence")
    require([(r["phase"], r["outcome"]) for r in records] ==
            [("outcome", "success"), ("attempt", "unknown"), ("attempt", "unknown")],
            "Unexpected event observation semantics")


def check_dashboard(work, alert):
    dashboard = runpy.run_path(str(ROOT / "dashboard/server.py"))
    view = dashboard["Data"](dashboard["Tail"](work / "events.jsonl", 1000),
                             dashboard["Tail"](work / "alerts.jsonl", 1000))
    hosts = set()
    with dashboard["ThreadingHTTPServer"](("127.0.0.1", 0), dashboard["make_handler"](view, hosts)) as server:
        port = server.server_address[1]
        hosts.add(f"127.0.0.1:{port}")
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        worker.start()
        try:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            try:
                connection.request("GET", "/api/alerts?sev=CRITICAL")
                response = connection.getresponse()
                require(response.status == 200, "Dashboard alerts HTTP request failed")
                require(any(item["r"] == alert for item in json.load(response)),
                        "Dashboard omitted the persisted correlated alert")
            finally:
                connection.close()
        finally:
            server.shutdown()
            worker.join()


def check_actions(control, alert, workload, target, pidfd, work, logdir):
    pid = workload.pid
    ticks = alert["containment_identity"]["start_ticks"]
    require(workload.poll() is None and process_stat(pid)[1] == ticks and
            Path(f"/proc/{pid}/exe").samefile(target), "Disposable workload identity changed")
    try:
        try:
            control("quarantine")
        except subprocess.CalledProcessError as error:
            require(error.returncode == 2, "Unapproved quarantine returned an unexpected status")
        else:
            raise RuntimeError("Quarantine unexpectedly accepted a request without approval")
        require(process_stat(pid)[0] != "T", "Unapproved quarantine stopped the workload")
        control("quarantine", "--approve")
        stopped = until(lambda: process_stat(pid) == ("T", ticks), "Disposable workload did not stop")
        require(stopped and "observation=leader_stopped" in control("status"),
                "Containment status did not confirm the stop")
        control("release", "--approve")
        until(lambda: process_stat(pid)[0] != "T", "Disposable workload did not resume")
        require("observation=leader_not_stopped" in control("status"), "Release status did not confirm resume")
    finally:
        if workload.poll() is None and process_stat(pid)[0] == "T":
            with contextlib.suppress(subprocess.CalledProcessError, subprocess.TimeoutExpired):
                control("release", "--approve")
        if workload.poll() is None and process_stat(pid)[0] == "T":
            # Recover only the owned child pinned before the request.
            with contextlib.suppress(ProcessLookupError):
                signal.pidfd_send_signal(pidfd, signal.SIGCONT)

    audit = fixture_rows_for_action(sudo("cat", logdir / "quarantine.jsonl"), alert["alert_id"])
    require([(r["action"], r["stage"]) for r in audit] == [
        ("quarantine", "intent"), ("quarantine", "signal_sent"),
        ("release", "intent"), ("release", "signal_sent"),
    ], "Expected journaled administrator quarantine and release")
    require(all(r["tgid"] == pid and r["start_ticks"] == ticks and r["errno"] == 0 and
                r["boot_id"] == alert["containment_identity"]["boot_id"] for r in audit),
            "Containment journal identity or outcome mismatch")
    require(audit[0]["request_id"] == audit[1]["request_id"] and
            audit[2]["request_id"] == audit[3]["request_id"], "Mismatched journal request IDs")
    (work / "quarantine.jsonl").write_text("".join(json.dumps(row) + "\n" for row in audit))


def fixture_rows_for_action(text, alert_id):
    return [row for line in text.splitlines() if (row := json.loads(line))["alert_id"] == alert_id]


def run(daemon, work):
    sudo("true")
    logdir = work / "private"
    sudo("install", "-d", "-m", "0700", logdir)
    target, data, rule_file = (work / name for name in ("fixture-exec", "fixture.txt", "fixture-rules.yaml"))
    shutil.copyfile("/bin/bash", target)
    target.chmod(0o700)
    data.write_text(PAYLOAD + "\n")
    monitor_status = work / "monitor.status"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(4)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        port = listener.getsockname()[1]
        rules(rule_file, target, data, port)
        command = ["sudo", "-n", "timeout", "--preserve-status", "-k", "2s", "12s",
                   "env", f"MONITOR_DAEMON={daemon}", ROOT / "bin/monitor", "start",
                   "--scope", "all", "--log-dir", logdir, "--rules-dir", rule_file]
        with monitor_status.open("w") as stderr:
            monitor = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=stderr)
        try:
            def attached():
                if monitor.poll() is not None:
                    raise RuntimeError(f"Monitor exited before attachment. See {monitor_status}")
                return next((line for line in monitor_status.read_text().splitlines()
                             if line.startswith("Collecting scope=all hooks=")), None)

            print(until(attached, f"No live attachment reported. See {monitor_status}"), flush=True)
            workload = launch_target(target, data, port, work)
            try:
                pid = workload.pid
                with contextlib.closing(os.fdopen(os.pidfd_open(pid), "rb")) as handle:
                    ticks = process_stat(pid)[1]
                    time.sleep(0.10)  # Allow at least one procfs start-time tick before scoring.
                    workload.stdin.write(b"start\n")
                    workload.stdin.flush()
                    with listener.accept()[0] as connection:
                        connection.settimeout(2)
                        with connection.makefile("rb") as stream:
                            require(stream.readline() == PAYLOAD.encode() + b"\n",
                                    "Loopback fixture payload mismatch")

                    alert = until(lambda: correlated(fixture_rows(sudo("cat", logdir / "alerts.jsonl"), pid)),
                                  f"Missing correlated alert for fixture PID {pid}")
                    events = fixture_rows(sudo("cat", logdir / "events.jsonl"), pid)
                    alerts = fixture_rows(sudo("cat", logdir / "alerts.jsonl"), pid)
                    export(work, events, alerts)
                    check_alert(alert, events, pid, ticks, target, data, port)
                    check_dashboard(work, alert)
                    print(f"PID {pid} produced exec, file and connect evidence with CRITICAL score "
                          f"{alert['score']} and a dashboard alert {alert['alert_id']}", flush=True)

                    def control(action, *flags):
                        args = (("containment", "status") if action == "status" else (action,))
                        return sudo("env", f"MONITOR_DAEMON={daemon}", ROOT / "bin/monitor", *args,
                                    "--log-dir", logdir, "--alert", alert["alert_id"], *flags)

                    check_actions(control, alert, workload, target, handle.fileno(), work, logdir)
                    workload.stdin.write(b"finish\n")
                    workload.stdin.flush()
                    require(workload.wait(timeout=3) == 0, "Released workload did not exit normally")
                    print("Administrator quarantine and release verified for the disposable workload", flush=True)
            finally:
                with contextlib.suppress(BrokenPipeError):
                    workload.stdin.close()
                workload.wait(timeout=24)
        finally:
            monitor_return = monitor.wait(timeout=16)
        require(monitor_return == 0, f"Monitor returned {monitor_return}. See {monitor_status}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("daemon", type=lambda path: Path(path).resolve())
    parser.add_argument("--approve-containment", action="store_true", required=True)
    args = parser.parse_args()
    if os.geteuid() < 1000 or os.geteuid() == 65534 or not os.access(args.daemon, os.X_OK):
        parser.error("Run as a regular user with an executable built runtime-monitor")
    os.umask(0o077)
    work = Path(tempfile.mkdtemp(dir=ROOT / "build", prefix="prototype-e2e."))
    print(f"Private run and fixture-only dashboard snapshots in {work}", flush=True)
    try:
        run(args.daemon, work)
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.stderr or str(error)) from error
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        raise SystemExit(str(error)) from error
    print(f"Dashboard: dashboard/run.sh --events {work / 'events.jsonl'} --alerts {work / 'alerts.jsonl'}")


if __name__ == "__main__":
    main()
