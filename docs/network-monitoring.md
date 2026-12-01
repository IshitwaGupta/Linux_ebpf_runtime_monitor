# Network telemetry and rules

## What the existing collector observes

The existing `sys_enter_connect` eBPF hook records IPv4 and IPv6 destination addresses and host-order destination ports. It runs at syscall entry, so it records an **attempt**. The current ABI has no connect return event; records must retain an `unknown` outcome and must not be presented as established connections. Source addresses and the socket protocol are also unavailable at this hook.

The daemon uses the existing decoder, process tracker, processor and collector. Network events are written through the existing event JSONL logger. The public [`network_activity.h`](../include/monitor/network_activity.h) API provides bounded recent activity records keyed by run ID and event ID. `mon_collector.network_activity` exposes the store during the daemon loop for admin and containment consumers. Its default daemon capacity is 4096 most recent decoded endpoint observations. Fields include PID, process generation when known, comm, executable when known, destination IP/port, address family, monotonic timestamp and attempt/outcome.

The dashboard Network view shows PID, process, executable, destination address and port, address family, and observation outcome. Filter by PID, IPv4 or IPv6, port, or destination IP/CIDR. The ranking separates process generations by run, TGID and start time. Missing generations are shown as individual observations. Row details retain the underlying event.

`bin/monitor network` offers composable `--pid`, `--destination IP`, `--port` and `--family` filters with text or `--json` output. It requires jq. Set `MONITOR_EVENTS_LOG` or use `--file` to read a different log, including the previous bounded event segment.

```bash
sudo bin/monitor network --file "$PWD/logs/live/events.jsonl" --pid 1234 --port 443 --family IPv4
```

## Rule format

The daemon loads every `.yaml` and `.yml` file in `rules/` at startup. Use `--rules-dir PATH` for an alternate directory. The C loader uses libyaml, rejects unknown and duplicate keys, validates event/severity/condition values, and rejects duplicate rule IDs across files. Supported conditions are `path_prefix`, `path_exact`, `comm`, `destination_port`, `destination_address` (literal IP or CIDR), credential `operation`, `parent_comm`, `parent_path_prefix`, `target_uid`, and `connection_attempts`. Conditions combine with AND. Path-prefix matching requires a path boundary, so `/etc/shadow-backup` does not match `/etc/shadow`.

The network rules include:

- `NETWORK_001`: configured unusual ports 4444 and 5555.
- `NETWORK_002`: optional loopback signal, disabled by default.
- `NETWORK_003`: restricted service ports 23 and 2323.
- `NETWORK_004`: LOW signal after eight non-loopback attempts in 30 seconds per known process generation.
- `NETWORK_005`: disabled example destination CIDRs. Replace them with reviewed local indicators before enabling.

Rate state is bounded to 4096 process/rule keys, with up to 64 recent attempt timestamps per key. A key's PID generation comes from the shared event ABI where valid. `connection_attempts.count` is limited to 64 and `within_seconds` to one day. The optional `connection_attempts.exclude_loopback` switch excludes IPv4, IPv6, and IPv4-mapped IPv6 loopback from rate scoring. All observed endpoints remain in telemetry. Local dashboard traffic and ordinary local services are common sources of loopback attempts. Browsers and service retries can also exceed the non-loopback rate threshold, so it carries LOW severity by default. Port rules represent local policy indicators. A matched port or address alone does not prove compromise. The fixture checks loopback suppression and destination example defaults. Live precision and recall remain unmeasured.

Example configurable rule:

```yaml
rules:
  - id: LOCAL_NET_POLICY_001
    name: Denied destination
    description: A process attempted a connection to a locally restricted address
    event_type: NETWORK_CONNECT
    severity: HIGH
    enabled: true
    conditions:
      destination_address:
        - 203.0.113.7
        - 2001:db8:42::/48
```

## Restriction controls

The dashboard is read-only. Administrators can plan a literal destination IP or CIDR restriction in the CLI, optionally scoped by TCP or UDP port. The `--apply` flag and root privileges authorize changes to the dedicated `inet runtime_monitor_restrict` output table. Controls apply to matching local output across processes. The per-process view is for observation and does not scope packet filtering by PID. The CLI checks the table marker, chain shape and ownership comments before changing existing rules. [nftables table and rule syntax](https://www.netfilter.org/projects/nftables/manpage.html)

```bash
bin/monitor network restrict add --destination 203.0.113.7 --port 443 --protocol tcp
sudo bin/monitor network restrict add --destination 203.0.113.7 --port 443 --protocol tcp --apply
sudo bin/monitor network restrict list
```

Copy the intended rule handle from the listing.

```bash
read -r -p 'Managed rule handle: ' handle
bin/monitor network restrict remove --handle "$handle"
sudo bin/monitor network restrict remove --handle "$handle" --apply
```

`network restrict clear --apply` removes the dedicated table and all its managed restrictions. Review the scope before authorizing any change. This workflow does not apply network controls based on alert scores.

## Native Ubuntu verification

Offline tests do not attach BPF. For live capture, use the native laptop's kernel/BTF and approved privileges. Start the daemon in one terminal:

```bash
cmake -S . -B build/native -DCMAKE_BUILD_TYPE=Release
cmake --build build/native -j2
ctest --test-dir build/native --output-on-failure
run_dir=$(mktemp -d /tmp/monitor-network.XXXXXX)
sudo install -d -m 0700 "$run_dir/logs"
sudo env MONITOR_DAEMON="$PWD/build/native/runtime-monitor" bin/monitor start --scope all --log-dir "$run_dir/logs" --rules-dir rules
```

In another terminal, generate eight benign local connection attempts and inspect output:

```bash
bash tests/attack_simulations/simulate_network_activity.sh
sudo env MONITOR_EVENTS_LOG="$run_dir/logs/events.jsonl" bin/monitor network --json
sudo env MONITOR_ALERTS_LOG="$run_dir/logs/alerts.jsonl" bin/monitor alerts
```

Copy the printed `run_dir` path into the second terminal before running the inspection commands. The workload makes eight refused local connect attempts. The default loopback and rate policies should retain the telemetry without producing a loopback or rate alert. Stop the foreground daemon with Ctrl+C. Events remain attempts with outcome `unknown` because the existing hook observes syscall entry. Network rule alerts reference a persisted `NETWORK_CONNECT` event. The build/test commands also verify parser, evaluator, persistence, PID filtering, and restriction dry-run behavior without root.
