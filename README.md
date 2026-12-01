# eBPF Runtime Security Monitor

A native Linux academic prototype for observing process, file, network, and credential activity. Restricted-C eBPF programs publish bounded records through one BPF ring buffer. A strict C11 daemon uses libbpf CO-RE, validates and enriches records, and tracks process generations and parent relationships with uthash. YAML rules score related activity and produce explainable LOW through CRITICAL alerts. The Bash CLI, persistent JSONL logs, and an authenticated loopback dashboard expose the results.

On the verified Ubuntu host, all 13 hooks attached and produced seven event types. A controlled exec → file open → loopback connect sequence produced a CRITICAL alert with score 85. Native verification also covered administrator-approved quarantine and release, destination restriction and restoration, all three bundled sandbox profiles, the dashboard views at that baseline, event log rollover, and graceful startup and shutdown. Default and Release builds each passed 31 automated tests. [Test results](docs/TEST_RESULTS.md)

## Build and run

For an academic demonstration on native Ubuntu, run `bin/monitor-demo prepare` and then `bin/monitor-demo start` from the checkout. Start requests sudo for the live monitor and prints the loopback URL and password-file instructions. The dashboard’s **Demo guide** walks through the benign workloads. Use `bin/monitor-demo status` and `bin/monitor-demo stop` for that session.

Use native Linux with readable kernel BTF and a Clang BPF backend. See the [dependencies and verified environment](docs/setup.md). From the repository root:

```bash
cmake -S . -B build
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
```

With administrator authorization, start the monitor and dashboard using a private log directory:

```bash
LOG_DIR="$PWD/logs/demo"
sudo install -d -m 0700 "$LOG_DIR"
sudo bin/monitor start --background --scope all --dashboard --log-dir "$LOG_DIR"
sudo bin/monitor status --log-dir "$LOG_DIR"
sudo cat "$LOG_DIR/dashboard-token"
```

Open `http://127.0.0.1:8765` and sign in as `monitor` with the session password. To stop both programs, run `sudo bin/monitor stop --log-dir "$LOG_DIR"`. The logs stay on disk.

## Documentation

- [Demo guide](docs/DEMO_GUIDE.md) for controlled telemetry, correlation, quarantine and release, network restrictions, sandbox profiles, and shutdown.
- [Test results and preliminary benchmark](docs/TEST_RESULTS.md) for evidence, measurement conditions, and outstanding evaluation.
- [Requirements compliance and known limitations](docs/requirements.md) for traceability to the proposal and team blueprint.
- [CLI](docs/cli.md), [wire schema](docs/event_schema.md), [detection](docs/detection.md), and [logging](docs/logging.md) for interfaces and operational details.

Normal monitoring is observational. Process containment, destination restrictions, and bundled sandbox execution require separate, explicit administrator action. The dashboard shows recorded state and sends no control requests.

Keep build outputs under `build/` and telemetry and session credentials under `logs/` or in a private directory outside the checkout. Both conventional directories are ignored by Git.
