"""Join synthetic detector output through the dashboard's existing reader."""

import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile

dashboard = runpy.run_path(sys.argv[2])
with tempfile.TemporaryDirectory(prefix="monitor-correlation-") as temporary:
    directory = Path(temporary)
    subprocess.run([sys.argv[1], str(directory), "--correlated"], check=True)
    events_path = directory / "events.jsonl"
    alerts_path = directory / "alerts.jsonl"
    data = dashboard["Data"](dashboard["Tail"](events_path, 16), dashboard["Tail"](alerts_path, 16))
    data.refresh()
    assert data.summary()["total_events"] == 3
    correlated = [entry["r"] for entry in data.alerts({"sev": "CRITICAL"})]
    alert, = correlated
    assert alert["correlation"] == "process_sequence"
    assert "correlation_pattern" not in alert
    assert alert["score"] == 85 and alert["trigger_event_id"] == 3
    assert alert["process"]["tgid"] > 1 and alert["process"]["start_ns"] == 1
    proof = alert["containment_identity"]
    assert proof["boot_id"] == "12345678-1234-1234-1234-123456789abc"
    assert proof["start_ticks"] > 0
    assert not (directory / "quarantine.jsonl").exists()
    factors = alert["score_factors"]
    assert [factor["points"] for factor in factors] == [50, 10, 25]
    assert all(factor["reason"] for factor in factors)
    assert "file attempt" in alert["explanation"]
    assert [rule["id"] for rule in alert["rules"]] == ["PROCESS_001", "FILE_002", "NETWORK_001"]
    assert [(e["event_id"], e["phase"], e["outcome"]) for e in alert["evidence"]] == [
        (1, "outcome", "success"), (2, "attempt", "unknown"), (3, "attempt", "unknown")
    ]
    for evidence in alert["evidence"]:
        rows = data.events({"run": alert["run_id"], "id": str(evidence["event_id"])})
        assert len(rows) == 1 and rows[0]["r"]["process"]["tgid"] == alert["process"]["tgid"]
    assert alert in [json.loads(line) for line in alerts_path.read_text().splitlines()]
print("Correlated JSONL, dashboard evidence joins and containment identity passed")
