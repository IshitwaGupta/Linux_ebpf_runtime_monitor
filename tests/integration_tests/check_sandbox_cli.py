"""Verify launch guards without invoking privileged isolation setup."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile

launcher, demo = sys.argv[1:]


def invoke(*arguments):
    return subprocess.run(arguments, capture_output=True, text=True, timeout=3)


with tempfile.TemporaryDirectory(prefix="monitor-sandbox-test-") as temporary:
    directory = Path(temporary)
    log = directory / "sandbox.jsonl"
    args = (launcher, "--demo", "checks", "--log-dir", str(directory))
    assert invoke(*args).returncode == 2
    assert invoke(launcher, "--demo", "/tmp/unreviewed", "--log-dir", str(directory), "--approve").returncode == 2
    if os.geteuid() != 0:
        result = invoke(*args, "--approve")
        assert result.returncode == 1 and "requires an administrator" in result.stderr
        assert invoke(launcher, "--status").returncode == 1
    assert not log.exists()
    result = invoke(demo, "checks")
    assert result.returncode == 2 and "approved sandbox" in result.stderr
    assert "PASS" not in result.stdout
