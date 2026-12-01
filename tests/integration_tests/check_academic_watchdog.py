"""Exercise the protected launch context and cleanup of an actual stopped child."""

import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
import threading
import time
from unittest.mock import patch


watchdog = runpy.run_path(sys.argv[1])
launch = watchdog["enter_launch_context"]
staged = f"/run/runtime-monitor-academic-{os.geteuid()}/staged"

with patch.object(Path, "read_text", return_value="0::/system.slice/terminal.service\n"):
    with patch.object(os, "execvp") as scoped:
        launch(staged, False)
        command, args = scoped.call_args.args
        assert command == "systemd-run" and args[:3] == ["systemd-run", "--user", "--scope"]
        assert args[-2:] == [staged, "--user-scope"]
        scoped.reset_mock()
        assert not launch(staged, True)
        scoped.assert_not_called()
with patch.object(Path, "read_text", return_value="0::/user.slice/user-1000.slice/run-demo.scope\n"):
    with patch.object(os, "execvp") as scoped:
        assert launch(staged, False)
        scoped.assert_not_called()

child = subprocess.Popen(["/bin/sleep", "5"], start_new_session=True)
try:
    fd = os.pidfd_open(child.pid)
    try:
        signal.pidfd_send_signal(fd, signal.SIGSTOP)
        stopped = os.waitid(os.P_PID, child.pid, os.WSTOPPED)
        assert stopped.si_code == os.CLD_STOPPED and stopped.si_status == signal.SIGSTOP
        assert watchdog["supervise"](child, time.monotonic(), lambda: False) == -signal.SIGTERM
    finally:
        if child.returncode is None:
            signal.pidfd_send_signal(fd, signal.SIGKILL)
            child.wait(timeout=3)
        os.close(fd)
finally:
    child.wait(timeout=5)
with tempfile.TemporaryDirectory(prefix="watchdog-credentials-") as directory:
    probe = Path(directory) / "inspect"
    probe.write_text("#!/bin/sh\nexec /bin/cat /proc/self/status\n")
    probe.chmod(0o700)
    output = subprocess.check_output(watchdog["workload_command"](str(probe)), text=True)
    status = dict(line.split(":", 1) for line in output.splitlines() if ":" in line)
    assert all(int(status[key], 16) == 0 for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"))
    assert status["NoNewPrivs"].strip() == "1"

child = subprocess.Popen(["/bin/sleep", "0.25"], start_new_session=True)
fd = os.pidfd_open(child.pid)
try:
    signal.pidfd_send_signal(fd, signal.SIGSTOP)
    assert os.waitid(os.P_PID, child.pid, os.WSTOPPED).si_code == os.CLD_STOPPED
    result = []
    def wait_while_interrupted():
        result.append(watchdog["supervise"](child, time.monotonic() + 3, lambda: True))
    watcher = threading.Thread(target=wait_while_interrupted)
    watcher.start()
    time.sleep(0.35)
    assert watcher.is_alive() and watchdog["child_stopped"](child.pid)
    signal.pidfd_send_signal(fd, signal.SIGCONT)
    watcher.join(timeout=4)
    assert result == [0]
finally:
    if child.poll() is None:
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        child.wait(timeout=3)
    os.close(fd)
print("Protected launch fallback, capability drop, hold retention and stopped-workload cleanup passed")
