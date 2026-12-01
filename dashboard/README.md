# Dashboard
Read-only viewer for `logs/events.jsonl` and `logs/alerts.jsonl`. Python standard library only, binds to 127.0.0.1, no root needed.

For live monitoring, use the CLI's [combined startup and shutdown workflow](../docs/cli.md#live-monitor-and-dashboard). It starts the daemon and passes read-only log descriptors to this dashboard.

    dashboard/run.sh                       # http://127.0.0.1:8765
    dashboard/run.sh --port 9000 --events /tmp/monitor-demo.X/logs/events.jsonl --alerts /tmp/monitor-demo.X/logs/alerts.jsonl

Env vars: DASH_EVENTS, DASH_ALERTS, DASH_PORT. The log files must be readable by your user.
