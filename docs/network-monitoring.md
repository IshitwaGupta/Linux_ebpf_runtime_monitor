# Network telemetry and rules

## What the existing collector observes

The existing `sys_enter_connect` eBPF hook records IPv4 and IPv6 destination addresses and host-order destination ports. It runs at syscall entry, so it records an **attempt**. The current ABI has no connect return event; records must retain an `unknown` outcome and must not be presented as established connections. Source addresses and the socket protocol are also unavailable at this hook.

The daemon uses the existing decoder, process tracker, processor and collector. Network events are written through the existing event JSONL logger. The public [`network_activity.h`](../include/monitor/network_activity.h) API provides bounded recent activity records keyed by run ID and event ID. `mon_collector.network_activity` exposes the store during the daemon loop for admin and containment consumers. Its default daemon capacity is 4096 most recent decoded endpoint observations. Fields include PID, process generation when known, comm, executable when known, destination IP/port, address family, monotonic timestamp and attempt/outcome.

The JSONL event record is the persistent history. `bin/monitor network` reads it, supports `--pid`, and emits either a table or newline-delimited JSON. Set `MONITOR_EVENTS_LOG` or pass `--file` to select a different event log; `jq` is required.

## Rule format

The daemon loads every `.yaml` and `.yml` file in `rules/` at startup. Use `--rules-dir PATH` for an alternate directory. The C loader uses libyaml, rejects unknown and duplicate keys, validates event/severity/condition values, and rejects duplicate rule IDs across files. Supported conditions are `path_prefix`, `comm`, `destination_port`, `destination_address` (literal IP or CIDR), credential `operation`, `parent_comm`, `parent_path_prefix`, `target_uid`, and `connection_attempts`. Conditions combine with AND. Path-prefix matching requires a path boundary, so `/etc/shadow-backup` does not match `/etc/shadow`.

The network rules include:

- `NETWORK_001`: configured unusual ports 4444 and 5555.
- `NETWORK_002`: loopback destination.
- `NETWORK_003`: restricted service ports 23 and 2323.
- `NETWORK_004`: eight connect attempts in 30 seconds per PID and known process generation.
- `NETWORK_005`: example destination indicator CIDRs from documentation-only TEST-NET ranges. Replace these with reviewed local indicators.

Rate state is bounded to 4096 process/rule keys, with up to 64 recent attempt timestamps per key. A key's PID generation comes from the shared event ABI where valid. `connection_attempts.count` is limited to 64 and `within_seconds` to one day. The existing alert manager applies its bounded duplicate suppression before any alert is persisted or printed.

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

Collection and detection remain observational. Restriction commands are separate and do nothing unless the administrator explicitly passes `--apply` while running the CLI as root. The CLI never invokes `sudo`. A restriction is an explicit nftables drop rule in the dedicated `inet runtime_monitor_restrict` output table. It is not inferred from a detector alert and does not alter other nftables tables or their policies. `network restrict clear --apply` deletes the dedicated table and reverses all restrictions in it. These rules are host-wide for the specified destination/port and are not per-process containment.

Dry-run first:

```bash
bin/monitor network restrict add --destination 203.0.113.7 --port 443 --protocol tcp
```

Only after administrator review, apply and later reverse:

```bash
sudo bin/monitor network restrict add --destination 203.0.113.7 --port 443 --protocol tcp --apply
sudo bin/monitor network restrict list
sudo bin/monitor network restrict clear --apply
```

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

Copy the printed `run_dir` path into the second terminal before running the inspection commands. The workload makes eight refused local connect attempts, so `NETWORK_002` and `NETWORK_004` should alert. Stop the foreground daemon with Ctrl+C. Events remain attempts with outcome `unknown` because the existing hook observes syscall entry. Each emitted alert should reference a persisted `NETWORK_CONNECT` event. The build/test commands also verify parser, evaluator, persistence, PID filtering, and restriction dry-run behavior without root.
