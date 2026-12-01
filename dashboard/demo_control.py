"""Scope automatic containment and dashboard decisions to the academic workload."""

from contextlib import suppress
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import time


ALERT_ID = re.compile(r"[0-9a-f]{16}:[1-9][0-9]{0,19}\Z")
ACTIONS = ("release", "keep", "terminate")
REVIEW_SECONDS = 150


def install(stack, work, daemon):
    work.mkdir(mode=0o755)  # Exclusive, under a root-owned directory.
    stack.callback(shutil.rmtree, work)
    work.chmod(0o755)
    binary = Path(daemon).with_name("monitor-academic-workload")
    staged, activity = work / "staged", work / "activity"
    shutil.copyfile(binary, staged)
    staged.chmod(0o555)
    # Distinct inodes let the broker limit containment to the staged launch.
    shutil.copyfile(staged, activity)
    activity.chmod(0o555)
    sensitive = work / "sensitive"
    sensitive.write_text("Harmless academic demonstration fixture\n")
    sensitive.chmod(0o444)
    images = [str(staged), str(activity)]
    records = [
        ("DEMO_EXEC", "Designated staged execution", "PROCESS_EXEC", "HIGH", 25,
         {"path_exact": str(staged)}, ["exec-from-temp"]),
        ("DEMO_FILE", "Designated test file", "FILE_OPEN", "MEDIUM", 25,
         {"path_exact": str(sensitive), "image_exact": images}, ["sensitive-data"]),
        ("DEMO_NET", "Designated localhost connection", "NETWORK_CONNECT", "MEDIUM", 30,
         {"destination_address": "127.0.0.1", "image_exact": images}, ["local-connection"]),
    ]
    policy = work / "rules"
    shutil.copytree(Path(__file__).resolve().parent.parent / "rules", policy)
    (policy / "academic.yaml").write_text(json.dumps({"rules": [
        dict(id=ident, name=name, description=name, event_type=event, severity=severity,
             enabled=True, weight=weight, conditions=conditions, tags=tags)
        for ident, name, event, severity, weight, conditions, tags in records
    ]}))
    return policy, staged


def task_stat(pid):
    state, *fields = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()
    return state, int(fields[18])


class DemoControl:
    def __init__(self, uid, daemon, log_dir, staged, policy, alerts, channel):
        self.uid, self.daemon, self.log_dir = uid, daemon, log_dir
        self.staged, self.channel, self.alerts = staged, channel, alerts
        self.image = staged.stat()
        self.run_id = policy["run_id"]
        self.critical = policy["detector"]["threshold_critical"]
        self.offset = os.fstat(alerts).st_size
        self.partial = b""
        self.cases = {}
        self.seen = set()

    def action(self, action, key, operator):
        env = {"PATH": os.defpath, "MONITOR_CONTAINMENT_OPERATOR_UID": str(operator)}
        result = subprocess.run([self.daemon, "containment", action, "--log-dir", self.log_dir,
                                 "--alert", key, "--approve", "--verify"],
                                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=4)
        return result.returncode

    def designate(self, alert):
        process, proof = alert.get("process"), alert.get("containment_identity")
        if not process or not proof or not isinstance(process.get("tgid"), int):
            return None
        pid, ticks = process["tgid"], proof.get("start_ticks")
        if pid <= 1 or type(ticks) is not int or (pid, ticks) in self.seen:
            return None
        fd = os.pidfd_open(pid)
        try:
            proc = Path("/proc") / str(pid)
            info = (proc / "exe").stat()
            credentials = next(line.split()[1:] for line in (proc / "status").read_text().splitlines()
                               if line.startswith("Uid:"))
            command = (proc / "cmdline").read_bytes()
            state, start = task_stat(pid)
            if ((info.st_dev, info.st_ino) == (self.image.st_dev, self.image.st_ino)
                    and credentials == [str(self.uid)] * 4
                    and command == os.fsencode(self.staged) + b"\0combined\0"
                    and start == ticks and state not in ("T", "t", "Z", "X")):
                signal.pidfd_send_signal(fd, 0)
                keep, fd = fd, None
                return pid, ticks, keep
        finally:
            if fd is not None:
                os.close(fd)
        return None

    def observe(self, alert):
        key = alert.get("alert_id")
        if (alert.get("run_id") != self.run_id or alert.get("severity") != "CRITICAL"
                or type(alert.get("score")) is not int or alert["score"] < self.critical
                or alert.get("correlation_pattern") != "CORR_001"
                or not isinstance(key, str) or not ALERT_ID.fullmatch(key)
                or {rule["id"] for rule in alert.get("rules", [])} != {"DEMO_EXEC", "DEMO_FILE", "DEMO_NET"}
                or len(self.cases) >= 8 or len(self.seen) >= 1024):
            return
        target = self.designate(alert)
        if target is None:
            return
        pid, ticks, fd = target
        self.seen.add((pid, ticks))
        # Retain the pinned handle before asking the backend to send SIGSTOP.
        self.cases[key] = (pid, ticks, fd, time.monotonic() + REVIEW_SECONDS, alert)
        # Exit 3 means a signal was accepted but verification or auditing
        # failed. Preserve that identity for recovery until the deadline.
        if self.action("quarantine", key, 0) in (0, 3):
            self.cases[key] = (pid, ticks, fd, time.monotonic() + REVIEW_SECONDS, alert)
        else:
            self.drop(key)

    @staticmethod
    def stopped(pid, ticks, fd):
        try:
            signal.pidfd_send_signal(fd, 0)
            return task_stat(pid) == ("T", ticks)
        except (OSError, ValueError, IndexError):
            return False

    def drop(self, key):
        os.close(self.cases.pop(key)[2])

    def pending(self):
        rows = []
        now = time.monotonic()
        for pid, ticks, fd, until, alert in self.cases.values():
            if now < until and self.stopped(pid, ticks, fd):
                rows.append({"alert": alert, "state": "leader_stopped", "review_seconds": max(1, int(until - now))})
        return rows

    def request(self, req):
        if req == {"action": "pending"}:
            return {"pending": self.pending()}
        action, key = req.get("action"), req.get("alert_id")
        if action not in ACTIONS or not isinstance(key, str) or not ALERT_ID.fullmatch(key):
            return {"error": "Invalid review action"}
        target = self.cases.get(key)
        if not target or time.monotonic() >= target[3] or not self.stopped(*target[:3]):
            return {"error": "This case is no longer held or was not designated"}
        if self.action(action, key, self.uid) != 0:
            return {"error": "Containment backend did not verify the requested outcome"}
        if action != "keep":
            self.drop(key)
        return {"outcome": {"release": "resumed", "keep": "leader_stopped", "terminate": "exited"}[action]}

    def release(self, key):
        pid, ticks, fd, _, _ = self.cases[key]
        try:
            if self.stopped(pid, ticks, fd) and self.action("release", key, 0) != 0:
                # A recovery path for a failed journal or an interrupted command.
                signal.pidfd_send_signal(fd, signal.SIGCONT)
                print(f"Recovery release used the pinned pidfd for {key}", flush=True)
        except (OSError, subprocess.TimeoutExpired):
            with suppress(OSError):
                if self.stopped(pid, ticks, fd):
                    signal.pidfd_send_signal(fd, signal.SIGCONT)
        finally:
            self.drop(key)

    def close(self):
        for key in list(self.cases):
            self.release(key)

    def tick(self):
        block = os.pread(self.alerts, 65536, self.offset)
        self.offset += len(block)
        lines = (self.partial + block).split(b"\n")
        self.partial = lines.pop()[-65536:]
        for line in lines:
            try:
                self.observe(json.loads(line))
            except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, StopIteration,
                    subprocess.TimeoutExpired) as error:
                print(f"Demonstration candidate skipped: {type(error).__name__}", flush=True)
        for key, (_, _, fd, until, _) in list(self.cases.items()):
            if select.select([fd], [], [], 0)[0]:
                self.drop(key)
            elif time.monotonic() >= until:
                self.release(key)
        if select.select([self.channel], [], [], 0)[0]:
            fd = self.channel.fileno()
            payload = os.read(fd, 1024)
            if not payload:
                raise RuntimeError("dashboard review channel closed")
            try:
                request = json.loads(payload)
                answer = self.request(request) if isinstance(request, dict) else {"error": "Invalid request"}
            except (OSError, ValueError, subprocess.TimeoutExpired):
                answer = {"error": "Review could not be verified"}
            os.write(fd, json.dumps(answer).encode())
