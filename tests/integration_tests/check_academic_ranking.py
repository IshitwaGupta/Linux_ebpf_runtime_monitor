"""Advance the actual C detector and read each snapshot through the dashboard."""

from contextlib import ExitStack
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

fixture, daemon, dashboard = sys.argv[1:]
server = runpy.run_path(str(Path(dashboard) / "server.py"))
control = runpy.run_path(str(Path(dashboard) / "demo_control.py"))

with ExitStack() as stack:
    log = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="monitor-ranking-")))
    work = log / "work"
    rules, _ = control["install"](stack, work, daemon)
    # Feed deployment-style paths in the synthetic records, even on a
    # test runner whose temporary directories fall under the production rule.
    capture_root = "/run/runtime-monitor-ranking-fixture"
    academic = rules / "academic.yaml"
    academic.write_text(academic.read_text().replace(str(work), capture_root))
    policy = os.memfd_create("test-policy")
    risk = os.memfd_create("test-risk")
    for fd in (policy, risk):
        stack.callback(os.close, fd)

    fixture_args = [fixture, str(log), "--ranking", str(rules), capture_root]
    env = dict(os.environ, MONITOR_DASHBOARD_POLICY_FD=str(policy), MONITOR_LIVE_RISK_FD=str(risk))
    child = subprocess.Popen(fixture_args, text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             pass_fds=(policy, risk), env=env)
    try:
        data = server["Data"](server["Tail"](log / "events.jsonl", 32),
                              server["Tail"](log / "alerts.jsonl", 32))
        for index, expected in enumerate((
            [(44002, 50, "HIGH"), (44001, 25, "MEDIUM")],
            [(44001, 50, "HIGH"), (44002, 50, "HIGH")],
            [(44001, 100, "CRITICAL"), (44002, 50, "HIGH")],
            [],
        )):
            while (line := child.stdout.readline()) != "SNAPSHOT\n":
                assert line, "fixture exited before its next snapshot"
            if data.session is None:
                data.session = server["Session"](child.pid, "all", 13, policy, None, risk)
            data.refresh()
            result = data.threats({})
            assert result["live"] and not result["review_enabled"]
            actual = [(row["tgid"], row["score"], row["severity"]) for row in result["rows"]]
            assert actual == expected, (actual, expected)
            if index == 2:
                row = result["rows"][0]
                assert row["patterns"] == ["CORR_001"]
                assert row["evidence_ids"] == [2, 3, 4]
                assert sum(factor["points"] for factor in row["score_factors"]) == 100
                assert list(result["events"]) == [1, 2, 3, 4]
                assert all(result["events"][i]["t"] for i in row["evidence_ids"])
            child.stdin.write("\n")
            child.stdin.flush()
        assert child.wait(timeout=3) == 0
    finally:
        if child.poll() is None:
            child.kill()
        child.communicate(timeout=3)
print("Fresh detector snapshots moved the workload from MEDIUM to HIGH to CRITICAL and expired")
