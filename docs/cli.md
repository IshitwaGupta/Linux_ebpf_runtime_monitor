# Bash administrator CLI

Run `bin/monitor help` from a native Ubuntu checkout. The CLI uses the existing daemon and requires no network access. Build the default executable with `make daemon`, or set `MONITOR_DAEMON` to an alternate executable.

| Command | Behavior |
| --- | --- |
| `monitor help` | Shows commands and supported daemon options. |
| `monitor start [OPTIONS]` | Runs the daemon in the foreground with its exit status and output. Use Ctrl+C to stop it. |
| `monitor start --background [OPTIONS]` | Starts a transient systemd service dedicated to this checkout. Use the service journal for daemon output. |
| `monitor status` | Lists both configured log paths and reports the managed background service's state and PID. |
| `monitor stop` | Requests a graceful stop of the verified background service through systemd. |
| `monitor events [--file PATH] [--follow]` | Reads the event JSONL file. Follow mode displays the last 10 lines and follows the filename across rotation. |
| `monitor alerts [--file PATH] [--follow]` | Reads the alert JSONL file with the same options. |
| `monitor network [--pid TGID] [--json] [--file PATH]` | Reads persisted IPv4/IPv6 connect attempts, optionally filtered by PID. JSON output is one activity object per line. |
| `monitor network restrict add --destination IP [--port PORT --protocol tcp|udp] [--apply]` | Prints a no-change plan by default. Applying requires a root-run CLI and writes only to the dedicated nftables table. |
| `monitor network restrict list` / `clear [--apply]` | Lists or removes the monitor-owned table; removing it reverses all restrictions managed there. |
| `monitor containment status --alert ID [--log-dir DIR]` | Reports an alert's containment state and current process observation. |
| `monitor quarantine` / `release` / `terminate --alert ID [--log-dir DIR] --approve` | Performs one explicitly approved, identity-checked pidfd action. See [containment](containment.md). |

`start` accepts the daemon's `--scope process|all`, `--object PATH`, `--pid TGID`, `--verbose`, `--process-context`, `--log-dir PATH`, `--demo-root PATH`, `--rules-dir PATH`, `--config PATH` and `--check-object` options. `--pid` filters the daemon's display. The daemon defaults to `--scope process`. `--check-object` is an offline foreground check. [Detector YAML policy](detection.md)

```bash
bin/monitor start --check-object --scope all
bin/monitor status
MONITOR_EVENTS_LOG=/path/to/events.jsonl bin/monitor events --follow
bin/monitor alerts --file /path/to/alerts.jsonl
```

## Privileges and process identity

The CLI runs with the caller's existing privileges. Live startup needs the privileges required by the daemon to load and attach BPF. Background control uses the user systemd manager for a regular user and the system manager for an effective root caller. It requires `systemctl`, `systemd-run` with `--expand-environment` support, and an accessible manager. Use the same effective user and checkout when starting, checking, and stopping. Foreground use requires Bash and works without the service manager.

The service name comes from a SHA-256 digest of the checkout path. Before treating a service as managed, the CLI checks its unit name, marker, transient status, and service type. It sends stop requests to the manager, which controls processes in the service's cgroup. The displayed PID is informational. `status` and `stop` return 3 when no managed background service is running. Foreground processes use terminal controls.

## JSONL, network activity, and restrictions

Log readers default to `logs/events.jsonl` and `logs/alerts.jsonl` under the checkout. Set `MONITOR_EVENTS_LOG` and `MONITOR_ALERTS_LOG` to override those files, or pass `--file` for one invocation. Daemon JSONL output is enabled with `start --log-dir PATH`. The daemon loads all YAML files from `rules/` by default; `--rules-dir PATH` selects another directory. `--demo-root PATH` retains the opt-in regression profile.

The existing `sys_enter_connect` hook records a connection **attempt**. It does not observe the syscall return, so outcome remains `unknown`; success must not be inferred. `monitor network` reads `NETWORK_CONNECT` records from event JSONL and exposes run/event IDs, monotonic timestamp, PID, process name, destination, family, port, phase, and outcome. `jq` is required.

Restrictions are disabled unless an administrator explicitly runs `network restrict add ... --apply`. The CLI never calls `sudo`; it requires the caller already be root. It creates or extends only `inet runtime_monitor_restrict`, an accepting output chain with an explicit destination drop rule. `network restrict clear --apply` deletes only this dedicated table and reverts all restrictions recorded there. No restriction is inferred from an alert or installed automatically. This uses `nft` and is scoped to the selected destination/port, not an individual process.

## Offline verification

```bash
bash -n bin/monitor
bash -n tests/integration_tests/test_monitor_cli.sh
bash tests/integration_tests/test_monitor_cli.sh
```

The fixture uses a mock daemon and service manager with temporary log files. It checks argument forwarding and exit codes, event/alert readers, network JSON and PID filtering, restriction dry-run behavior, start/status/stop behavior, and rejection of foreign service identities. It uses no BPF privileges.
