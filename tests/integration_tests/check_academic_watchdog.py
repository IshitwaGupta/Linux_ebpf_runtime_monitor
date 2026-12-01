"""Exercise the protected launch context and cleanup of an actual stopped child."""

import os
from pathlib import Path
import runpy
import signal
import subprocess
import sys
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
print("Protected launch fallback and stopped-workload cleanup passed")
