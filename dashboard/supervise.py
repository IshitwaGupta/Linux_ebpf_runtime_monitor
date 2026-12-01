#!/usr/bin/env python3
"""Own one live monitor and its unprivileged loopback dashboard."""

import base64
from contextlib import ExitStack, suppress
import fcntl
import http.client
import os
from pathlib import Path
import pwd
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import threading
import time


DASHBOARD = Path(__file__).resolve().parent
TOKEN_FILE = "dashboard-token"


def notify(message):
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        if address.startswith("@"):
            address = "\0" + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(message.encode(), address)


def wait_ready(stop, process, check, message):
    deadline = time.monotonic() + 5
    while not stop.is_set() and time.monotonic() < deadline:
        code = process.poll()
        if code is not None:
            raise RuntimeError(f"{message} (exit status {code})")
        if check():
            return
        stop.wait(0.05)
    if stop.is_set():
        raise InterruptedError
    raise RuntimeError(f"{message} (timed out)")


def read_monitor(stream, attached, attachment):
    with stream:
        for line in stream:
            sys.stderr.write(line)
            match = re.fullmatch(r"Collecting scope=(process|all) hooks=([0-9]+)\n?", line)
            if match:
                attachment.update(scope=match[1], hooks=int(match[2]))
                attached.set()


def dashboard_ready(port, token):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=0.25)
    try:
        connection.request("GET", "/")
        response = connection.getresponse()
        if response.status != 401:
            return False
        response.read()
        authorization = base64.b64encode(f"monitor:{token}".encode()).decode()
        connection.request("GET", "/", headers={"Authorization": f"Basic {authorization}"})
        response = connection.getresponse()
        if response.status != 200:
            return False
        response.read()
        return True
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def stop_children(*children):
    live = [child for child in children if child is not None]
    for child in live:
        if child.poll() is None:
            with suppress(ProcessLookupError):
                child.terminate()
    for child in live:
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            with suppress(ProcessLookupError):
                child.kill()
            child.wait()


def open_private(path, stack):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077:
        raise RuntimeError(f"Log directory must be owned by the monitor user and private: {path}")
    return fd


def open_log(directory, name, stack, create=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(name, flags | (os.O_CREAT if create else 0), 0o600, dir_fd=directory)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise RuntimeError(f"Unexpected log file: {name}")
    return fd


def publish_token(directory, token):
    temporary = f".dashboard-token-{secrets.token_hex(8)}"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory)
    try:
        with os.fdopen(fd, "w") as stream:
            stream.write(token + "\n")
        os.replace(temporary, TOKEN_FILE, src_dir_fd=directory, dst_dir_fd=directory)
    finally:
        with suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=directory)


def run(uid, port, log_dir, monitor_args):
    account = pwd.getpwuid(uid)
    stop = threading.Event()
    attached = threading.Event()
    attachment = {}
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stop.set())
    monitor = dashboard = None
    output = None
    token_published = False
    with ExitStack() as stack:
        lock = os.open(DASHBOARD.parent, os.O_RDONLY | os.O_DIRECTORY)
        stack.callback(os.close, lock)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("a monitor is already running for this checkout") from None
        directory = open_private(log_dir, stack)
        try:
            policy = None
            monitor_env = os.environ.copy()
            monitor_env.pop("MONITOR_DASHBOARD_POLICY_FD", None)
            try:
                policy = os.memfd_create("monitor-policy", os.MFD_CLOEXEC)
                stack.callback(os.close, policy)
                monitor_env["MONITOR_DASHBOARD_POLICY_FD"] = str(policy)
            except OSError:
                pass
            monitor = subprocess.Popen(monitor_args, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                       text=True, errors="replace", start_new_session=True,
                                       pass_fds=() if policy is None else (policy,), env=monitor_env)
            output = threading.Thread(target=read_monitor, args=(monitor.stderr, attached, attachment))
            output.start()
            wait_ready(stop, monitor, attached.is_set, "live monitor did not attach")
            events = open_log(directory, "events.jsonl", stack)
            alerts = open_log(directory, "alerts.jsonl", stack)
            sandbox = open_log(directory, "sandbox.jsonl", stack, create=True)
            quarantine = open_log(directory, "quarantine.jsonl", stack, create=True)
            descriptors = [events, alerts, sandbox, quarantine]
            session_args = ["--monitor-pid", str(monitor.pid),
                            "--scope", attachment["scope"], "--hooks", str(attachment["hooks"])]
            if policy is not None:
                try:
                    policy_read = os.open(f"/proc/self/fd/{policy}", os.O_RDONLY)
                except OSError:
                    pass
                else:
                    stack.callback(os.close, policy_read)
                    descriptors.append(policy_read)
                    session_args += ["--policy-fd", str(policy_read)]
            try:
                metrics = os.open(f"/proc/{monitor.pid}/stat", os.O_RDONLY)
            except OSError:
                pass
            else:
                stack.callback(os.close, metrics)
                descriptors.append(metrics)
                session_args += ["--metrics-fd", str(metrics)]
            token = secrets.token_urlsafe(24)
            identity = {} if (uid, account.pw_gid) == (os.geteuid(), os.getegid()) else {
                "user": uid, "group": account.pw_gid, "extra_groups": [],
            }
            dashboard = subprocess.Popen(
                [DASHBOARD / "run.sh", "--port", str(port),
                 "--events", log_dir / "events.jsonl", "--alerts", log_dir / "alerts.jsonl",
                 "--sandbox", log_dir / "sandbox.jsonl", "--sandbox-fd", str(sandbox),
                 "--quarantine", log_dir / "quarantine.jsonl", "--quarantine-fd", str(quarantine),
                 "--events-fd", str(events), "--alerts-fd", str(alerts), *session_args],
                start_new_session=True,
                pass_fds=descriptors,
                env={"PATH": os.defpath, "PYTHONUNBUFFERED": "1", "MONITOR_DASHBOARD_TOKEN": token},
                **identity,
            )
            wait_ready(stop, dashboard, lambda: dashboard_ready(port, token), "dashboard did not start")
            if monitor.poll() is not None:
                raise RuntimeError("live monitor exited during dashboard startup")
            publish_token(directory, token)
            token_published = True
            notify("READY=1")
            print(f"Live dashboard at http://127.0.0.1:{port} (username: monitor)", flush=True)
            print(f"Dashboard password file: {log_dir / TOKEN_FILE}", flush=True)
            while not stop.wait(0.1):
                for name, child in (("monitor", monitor), ("dashboard", dashboard)):
                    if child.poll() is not None:
                        raise RuntimeError(f"{name} exited unexpectedly (status {child.returncode})")
        except InterruptedError:
            pass
        finally:
            with suppress(OSError):
                notify("STOPPING=1")
            stop_children(monitor, dashboard)
            if output is not None:
                output.join()
            if token_published:
                with suppress(FileNotFoundError):
                    os.unlink(TOKEN_FILE, dir_fd=directory)
        if monitor is not None and monitor.returncode != 0:
            raise RuntimeError(f"live monitor shutdown returned {monitor.returncode}")


if __name__ == "__main__":
    try:
        uid, port = int(sys.argv[1]), int(sys.argv[2])
        if os.geteuid() != 0 or not 0 < uid < 2**32 - 1 or uid == 65534:
            raise RuntimeError("dashboard supervisor requires sudo and an ordinary dashboard user")
        run(uid, port, Path(sys.argv[3]), sys.argv[4:])
    except (OSError, RuntimeError, KeyError, ValueError, IndexError) as error:
        raise SystemExit(f"monitor: {error}") from error
