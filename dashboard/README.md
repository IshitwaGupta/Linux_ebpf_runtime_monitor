# Administrator dashboard

The dashboard opens to the Command center with telemetry counts, event activity, alert severity, recent findings, and protection status. Alerts include readable investigations with rules, process identity, risk contributions, and linked evidence. The Quarantine and Sandbox pages show journal timelines and CLI workflows. The CLI provides live identity-checked containment status and runs approved controls. [Containment commands](../docs/containment.md)

For a live session, use the [combined startup and shutdown workflow](../docs/DEMO_GUIDE.md). The supervisor starts the dashboard as an ordinary user and passes read-only descriptors for the private event, alert, containment, and sandbox logs. Sign in with the session password from the private log directory. Threat Monitor polls the current detector ranking every second by default. The opt-in academic session also shows verified pending holds and sends administrator decisions over an inherited socket to the scoped supervisor.

The dashboard uses Python’s standard library and binds to loopback. In managed mode, **Security rules** shows the parsed startup policy exported by the running C11 daemon, including disabled rules and effective thresholds. **System health** samples daemon CPU, RSS, and uptime from its pinned procfs record. CPU is the process’s consumption over the previous sampling interval on a one-core scale. The benchmark is historical and labeled separately. A log-only session cannot confirm monitor attachment, current resource usage, or which policy created the supplied files.

For ordinary-user copies or fixture snapshots, run the standalone viewer:

```bash
dashboard/run.sh --port 9000 \
  --events /path/to/events.jsonl --alerts /path/to/alerts.jsonl \
  --quarantine /path/to/quarantine.jsonl --sandbox /path/to/sandbox.jsonl
```

The caller must have read access to the supplied files. Journal paths default to files beside the event log. The standalone viewer defaults to local access without a session password. Use it for fixture snapshots and the managed session for private live data. Event, alert and port defaults can be set with `DASH_EVENTS`, `DASH_ALERTS`, and `DASH_PORT`.
