# Administrator dashboard

The dashboard shows Overview, Events, Alerts, Processes, File activity, Network, Quarantine, and Sandbox. It uses Python’s standard library and binds to loopback. The Quarantine tab shows the last recorded custody and action history. The CLI provides live identity-checked status and runs approved controls. [Containment commands](../docs/containment.md)

For a live session, use the [combined startup and shutdown workflow](../docs/DEMO_GUIDE.md). The supervisor starts the dashboard as an ordinary user and passes read-only descriptors for the private event, alert, containment, and sandbox logs. Sign in with the session password from the private log directory.

For ordinary-user copies or fixture snapshots, run the standalone viewer:

```bash
dashboard/run.sh --port 9000 \
  --events /path/to/events.jsonl --alerts /path/to/alerts.jsonl \
  --quarantine /path/to/quarantine.jsonl --sandbox /path/to/sandbox.jsonl
```

The caller must have read access to the supplied files. Journal paths default to files beside the event log. The standalone viewer defaults to local access without a session password. Use it for fixture snapshots and the managed session for private live data. Event, alert and port defaults can be set with `DASH_EVENTS`, `DASH_ALERTS`, and `DASH_PORT`.
