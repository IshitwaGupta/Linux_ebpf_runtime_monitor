# Integration tests

The standalone filesystem and network scripts generate manual telemetry. Use the bounded live smoke test described in the [setup instructions](../../docs/setup.md#live-collection) to check decoded records and shutdown after obtaining approval for BPF load and attachment.

The smoke test verifies process activity first, then filesystem, loopback, and the credential request if the kernel supports its hook. It uses an unprivileged fixture process and keeps its output in a private ignored build directory.

## Complete prototype demonstration

Run from the repository root as an ordinary user in a native Ubuntu terminal. Authenticate sudo in that terminal before starting the live checks.

```bash
cmake -S . -B build/live-prototype -DCMAKE_BUILD_TYPE=Release
cmake --build build/live-prototype -j4
ctest --test-dir build/live-prototype --output-on-failure
sudo -v
python3 -B tests/integration_tests/verify_live_prototype.py \
  build/live-prototype/runtime-monitor --approve-containment
```

The harness attaches the all-events monitor for a bounded capture. It starts one disposable copy of Bash as the ordinary user, opens a harmless fixture file and connects to a listener on IPv4 loopback. The isolated YAML profile expects a CRITICAL score of 85 from exec, file and network evidence. File and network events record attempts with unknown outcomes. The harness checks alert delivery through the dashboard's loopback HTTP API, rejects an unapproved quarantine request, then verifies an approved stop and release through both procfs and the action journal.

The harness prints a `dashboard/run.sh` command for the fixture-only JSONL snapshots. Run that command as the ordinary user and open `http://127.0.0.1:8765`. Select **Alerts**, open the correlated alert and follow its evidence IDs. The private daemon logs stay in the run's root-owned `private/` directory. The run directory also retains the daemon's `monitor.status` for attachment and shutdown diagnostics.

## Process tracker smoke test

From the repository root, build the daemon as a regular user and authenticate sudo in the same terminal that will run the harness.

```bash
make -j4 daemon BUILD_DIR=build/milestone3 &&
  sudo -v &&
  bash tests/integration_tests/test_live_monitor.sh build/milestone3/runtime-monitor
```

Each scope sends the monitor SIGTERM after eight seconds, with a three-second kill fallback. The unprivileged workload has its own 15-second alarm. The harness checks zero monitor and workload exit statuses and the shutdown marker emitted after detachment, ring drain and resource cleanup.

The harness enables `--process-context` for diagnostics alongside the existing telemetry. It matches each displayed event to a retained history ID and TGID/start-time pair. Process scope checks that a forked child has a distinct identity and the expected stable parent key. It also checks that successful exec sets the image and that the later leader-exit record retains that image. The all-events scope requires an `openat` attempt for the exact relative path `fixture.txt`, plus the original IPv4 and optional credential assertions. The unprivileged fixture opens the file relative to a directory FD and checks its contents separately. Successful output includes tracker assertion messages for each scope.

## Milestone 2 baseline

The Milestone 2 telemetry smoke passed on x86-64 Ubuntu Linux 7.0.0-44-generic on 30 November 2026.

| Scope | Hooks attached | Decoded | Emitted for fixture | Filtered |
| --- | ---: | ---: | ---: | ---: |
| Process | 4 | 248 | 5 | 243 |
| All events | 13 | 1226 | 7 | 1219 |

Both monitors and workloads exited zero. There were zero ring drops, malformed records and output errors in both captures. Process assertions verified the missing-executable attempt, fork, successful image replacement and leader exit. The all-events assertions verified the fixture open, IPv4 loopback destination and unchanged-ID credential request. Open, connect and credential records report an unknown syscall outcome.

The process attempt uses the generic typed syscall-entry hook filtered to native execve. The [event schema](../../docs/event_schema.md) explains how this differs from the named per-syscall tracepoint in the proposal. Attachment counts indicate hook availability on the tested kernel. Targeted live samples cover openat, IPv4 connect and setresuid. See the [roadmap results](../../docs/implementation_plan.md#milestone-2-results) for remaining coverage.

## Milestone 3 verified run

The manually authenticated test passed on x86-64 Ubuntu Linux `7.0.0-44-generic` on 30 November 2026.

| Scope | Hooks attached | Decoded | Emitted for fixture | Filtered |
| --- | ---: | ---: | ---: | ---: |
| Process | 4 | 247 | 5 | 242 |
| All events | 13 | 3295 | 8 | 3287 |

Both monitors and workloads exited zero. The evidence checker matched each displayed event to a retained context, verified the fork parent key and confirmed that the exec image persisted to leader exit. The all-events capture included the exact relative `fixture.txt` open attempt from `raw_tp/sys_enter`, an IPv4 loopback connect attempt and an unchanged-ID credential request. Those syscall records carry `outcome=unknown`.

Both scopes reported zero ring drops, malformed records and output errors. All-events scope reported 13 file read failures system-wide. See the [wire schema](../../docs/event_schema.md#event-payloads) for the replacement hook's coverage limits.
