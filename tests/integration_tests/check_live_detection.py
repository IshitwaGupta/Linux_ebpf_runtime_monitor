import json
import subprocess
import sys
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory(prefix="monitor-live-detection-") as temporary:
    directory = Path(temporary)
    subprocess.run([str(Path(sys.argv[1]).resolve()), str(directory)], check=True)
    events = [json.loads(line) for line in (directory / "events.jsonl").read_text().splitlines()]
    alerts = [json.loads(line) for line in (directory / "alerts.jsonl").read_text().splitlines()]
    assert len(events) == 8
    assert len(alerts) == 4, alerts
    rules = {alert["rules"][0]["id"]: alert for alert in alerts}
    assert set(rules) == {"NETWORK_001", "NETWORK_002", "NETWORK_003", "NETWORK_004"}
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
