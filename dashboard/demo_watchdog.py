"""Own one ordinary-user academic workload and bound its lifetime across a stop."""

from contextlib import suppress
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time


def protected_cgroup(text):
    # Match the containment backend's system-process exclusions.
    return "/system.slice" in text or "/init.scope" in text


def enter_launch_context(path, in_user_scope):
    text = Path("/proc/self/cgroup").read_text()
    if not protected_cgroup(text):
        return True
    if in_user_scope:
        print("The user scope is still protected. Run the demo from an ordinary login session.", file=sys.stderr)
        return False
    print("The launch terminal belongs to a protected system cgroup. Starting the workload in an unprivileged user scope.",
          file=sys.stderr)
    args = ["systemd-run", "--user", "--scope", "--quiet", "--collect", "--no-ask-password",
            "--expand-environment=no", "--", sys.executable, "-I", str(Path(__file__).resolve()),
            path, "--user-scope"]
    os.execvp(args[0], args)
    return False


def workload_command(path):
    return ["/usr/bin/setpriv", "--inh-caps=-all", "--ambient-caps=-all",
            "--no-new-privs", "--", path, "combined"]


def child_stopped(pid):
    try:
        info = (Path("/proc") / str(pid) / "stat").read_text()
        return info.rsplit(")", 1)[1].split()[0] == "T"
    except (OSError, IndexError):
        return False


def supervise(child, deadline, interrupted):
    try:
        fd = os.pidfd_open(child.pid)
    except ProcessLookupError:
        return child.wait()
    try:
        done = select.poll()
        done.register(fd, select.POLLIN)
        preserve_hold = False
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if interrupted() and not preserve_hold:
                if not child_stopped(child.pid):
                    break
                # A terminal signal must not dismiss a live administrator hold.
                # After release, let the original workload finish normally.
                preserve_hold = True
            if done.poll(min(250, max(1, int(remaining * 1000)))):
                return child.wait()
        # SIGTERM alone remains pending while the workload is stopped.
        with suppress(ProcessLookupError):
            signal.pidfd_send_signal(fd, signal.SIGTERM)
            signal.pidfd_send_signal(fd, signal.SIGCONT)
        if not done.poll(2000):
            with suppress(ProcessLookupError):
                signal.pidfd_send_signal(fd, signal.SIGKILL)
        return child.wait(timeout=2)
    finally:
        os.close(fd)


def run(path, in_user_scope=False):
    if os.geteuid() == 0 or path != f"/run/runtime-monitor-academic-{os.geteuid()}/staged":
        return 2
    if not enter_launch_context(path, in_user_scope):
        return 2
    interrupted = False

    def interrupt(_number, _frame):
        nonlocal interrupted
        interrupted = True

    # Install before spawning so an interruption during launch still cleans up.
    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, interrupt)
    child = subprocess.Popen(workload_command(path), env={}, start_new_session=True)
    return supervise(child, time.monotonic() + 175, lambda: interrupted)


if __name__ == "__main__":
    args = sys.argv[1:]
    if len(args) != 1 and (len(args) != 2 or args[1] != "--user-scope"):
        sys.exit(2)
    try:
        status = run(args[0], len(args) == 2)
    except (OSError, subprocess.TimeoutExpired) as error:
        sys.exit(f"Academic workload: {error}")
    sys.exit(128 - status if status < 0 else status)
