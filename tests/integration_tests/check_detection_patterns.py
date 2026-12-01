"""Exercise Japtej's scenarios through the existing collector, logs and dashboard reader."""

import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

dashboard = runpy.run_path(sys.argv[2])
with tempfile.TemporaryDirectory(prefix="monitor-detection-patterns-") as temporary:
    directory = Path(temporary)
    fd = os.memfd_create("pattern-policy-test")
    try:
        subprocess.run([sys.argv[1], str(directory), "--patterns"], check=True, pass_fds=(fd,),
                       env=dict(os.environ, MONITOR_DASHBOARD_POLICY_FD=str(fd)))
        policy = json.loads(os.pread(fd, 1 << 20, 0))
    finally:
        os.close(fd)

    patterns = {pattern["id"]: pattern for pattern in policy["correlation_patterns"]}
    assert set(patterns) == {"CORR_001", "CORR_002", "CORR_003", "CORR_004"}
    assert all(p["window_ns"] == 30_000_000_000 for p in patterns.values())
    assert [s["tags"] for s in patterns["CORR_001"]["steps"]] == [
        [{"value": "exec-from-temp"}], [{"value": "sensitive-data"}],
        [{"value": "unusual-endpoint"}, {"value": "local-connection"}]
    ]
    assert all(step["has_enabled_rule"] for p in patterns.values() for step in p["steps"])

    data = dashboard["Data"](dashboard["Tail"](directory / "events.jsonl", 32),
                             dashboard["Tail"](directory / "alerts.jsonl", 32))
    data.refresh()
    assert data.summary()["total_events"] == 12
    alerts = [entry["r"] for entry in data.alerts({"limit": 32})]
    correlated = [alert for alert in alerts if alert.get("correlation")]
    assert len(correlated) == 4
    by_pattern = {alert["correlation_pattern"]: alert for alert in correlated}
    assert set(by_pattern) == set(patterns)
    assert len(alerts) == 12, alerts

    expected = {
        "CORR_001": (44002, "ancestry_sequence", 100, [3, 4, 7]),
        "CORR_002": (44002, "ancestry_sequence", 100, [3, 6]),
        "CORR_003": (44003, "process_sequence", 100, [10, 11]),
        "CORR_004": (44003, "process_sequence", 100, [10, 12]),
    }
    for name, (pid, kind, score, ids) in expected.items():
        alert = by_pattern[name]
        assert alert["run_id"] == policy["run_id"]
        assert alert["process"]["tgid"] == pid and alert["correlation"] == kind
        assert alert["score"] == score and alert["severity"] == "CRITICAL"
        assert alert["trigger_event_id"] == ids[-1]
        assert alert.get("ancestor", {}).get("tgid") == (44001 if pid == 44002 else None)
        assert [e["event_id"] for e in alert["evidence"]] == ids
        assert sum(f["points"] for f in alert["score_factors"]) == score
        assert any(f["reason"] == patterns[name]["name"] for f in alert["score_factors"])
        for evidence in alert["evidence"]:
            event, = data.events({"run": alert["run_id"], "id": str(evidence["event_id"])})
            if event["r"]["event_type"] == "PROCESS_EXEC":
                assert (evidence["phase"], evidence["outcome"]) == ("outcome", "success")
            else:
                assert (evidence["phase"], evidence["outcome"]) == ("attempt", "unknown")

    assert not any(alert["trigger_event_id"] in {1, 2, 5, 8, 9} for alert in alerts)
    assert [a["trigger_event_id"] for a in correlated if a["correlation_pattern"] == "CORR_004"] == [12]
print("Ordered patterns, evidence joins, bounded scoring and duplicate suppression passed")
