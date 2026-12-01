import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory(prefix="monitor-live-detection-") as temporary:
    directory = Path(temporary)
    fd = os.memfd_create("policy-test")
    try:
        subprocess.run([str(Path(sys.argv[1]).resolve()), str(directory)], check=True, pass_fds=(fd,),
                       env=dict(os.environ, MONITOR_DASHBOARD_POLICY_FD=str(fd)))
        policy = json.loads(os.pread(fd, 1 << 20, 0))
    finally:
        os.close(fd)
    events = [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()]
    alerts = [json.loads(line) for line in (directory / "alerts.jsonl").read_text().splitlines()]
    assert len(events) == 8
    assert len(alerts) == 3, alerts
    assert policy["schema_version"] == 1 and policy["run_id"] == events[0]["run_id"]
    assert policy["detector"]["threshold_critical"] == 80
    loaded = {rule["id"]: rule for rule in policy["rules"]}
    assert not loaded["NETWORK_002"]["enabled"] and loaded["NETWORK_002"]["description"]
    assert loaded["NETWORK_003"]["conditions"]["destination_port"] == [{"value": 23}, {"value": 2323}]
    assert loaded["NETWORK_004"]["conditions"]["connection_attempts"] == 8
    rules = {alert["rules"][0]["id"]: alert for alert in alerts}
    assert set(rules) == {"NETWORK_001", "NETWORK_003", "NETWORK_004"}
    index = {(event["run_id"], event["event_id"]): event for event in events}
    for alert in alerts:
        assert alert["severity"] in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        assert alert["evidence"]
        for evidence in alert["evidence"]:
            event = index[(alert["run_id"], evidence["event_id"])]
            assert event["event_type"] == "NETWORK_CONNECT"
            assert event["payload"]["connection_phase"] == "attempt"
            assert event["payload"]["connection_outcome"] == "unknown"
    assert rules["NETWORK_003"]["evidence"][0]["event_id"] == 1
    assert rules["NETWORK_004"]["evidence"][0]["event_id"] == 8
    print("YAML-to-network-alert persistence and evidence linkage passed")
