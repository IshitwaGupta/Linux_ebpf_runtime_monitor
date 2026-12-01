# Native Ubuntu demonstration

Run from the repository root on native Ubuntu with kernel BTF. Build and run tests as an ordinary user. The commands marked `sudo` require administrator authorization. Use only the disposable workloads below and keep the session password and raw logs private.

## Quick launcher

```bash
bin/monitor-demo prepare
bin/monitor-demo start
```

The launcher uses `$PWD/logs/academic-demo`. Sign in with the printed instructions and open **Demo guide** in the sidebar. Use `bin/monitor-demo status` and `bin/monitor-demo stop` for that log directory. The bounded correlation fixture can be run separately with `bin/monitor-demo correlate --approve-containment` after stopping the managed session. The manual walkthrough below uses a fresh log directory and includes the network restriction and restoration steps.

## 1. Build, start, and inspect

```bash
cmake -S . -B build
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
bin/monitor start --check-object --scope all
mkdir -p logs
LOG_DIR=$(mktemp -d "$PWD/logs/demo.XXXXXX")
sudo install -d -o root -g root -m 0700 "$LOG_DIR"
sudo bin/monitor start --background --scope all --dashboard --log-dir "$LOG_DIR"
sudo bin/monitor status --log-dir "$LOG_DIR"
sudo cat "$LOG_DIR/dashboard-token"
```

Open `http://127.0.0.1:8765` as user `monitor` with the printed session password. The startup or status output includes the transient unit name. Paste it into the following command to confirm `Collecting scope=all hooks=13` on the verified kernel.

Use **Security rules** to inspect the daemon’s loaded YAML policy and **System health** for current RSS, sampled CPU, uptime, and hooks. The benchmark section is historical. The recorded-snapshot viewer shows historical logs without claiming a live session or an active policy.

```bash
read -r -p 'Managed systemd unit: ' UNIT
sudo journalctl --unit "$UNIT" --no-pager -n 40
```

Make a benign process chain and file read as your ordinary user.

```bash
FIXTURE=$(mktemp -d)
printf '%s\n' 'runtime monitor demo' > "$FIXTURE/index.html"
/bin/sh -c '/bin/cat "$1"; /bin/true' sh "$FIXTURE/index.html"
```

Use **Overview** for activity counts, **Events** for exec and exit, **Processes** for parent PID and generation, and **File activity** for the fixture path. Ordinary shell and temporary-file rules may match. A rule hit is a scored observation. Use **Alerts** to inspect reasons, score factors, and evidence linked by run and event ID.

## 2. Show network observation and an approved restriction

Use a free, dedicated loopback port. The following example uses TCP port 18080. In another ordinary-user terminal run the listener, using the fixture directory printed by `printf '%s\n' "$FIXTURE"` in the first terminal.

```bash
read -r -p 'Fixture directory: ' FIXTURE
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$FIXTURE"
```

Back in the first terminal, verify an initial connection. In **Network**, filter by destination `127.0.0.1`, port `18080`, and IPv4. The row records a connect attempt with unknown outcome. The client independently confirms success.

```bash
curl --noproxy '*' --fail --max-time 3 http://127.0.0.1:18080/
sudo bin/monitor network --file "$LOG_DIR/events.jsonl" --destination 127.0.0.1 --port 18080
bin/monitor network restrict add --destination 127.0.0.1 --port 18080 --protocol tcp
```

Review the plan and approve only this test endpoint. The rule applies to matching local output across processes. Leave the listener running during the blocked and restored checks.

```bash
sudo bin/monitor network restrict add --destination 127.0.0.1 --port 18080 --protocol tcp --apply
sudo bin/monitor network restrict list
if curl --noproxy '*' --fail --connect-timeout 2 --max-time 3 http://127.0.0.1:18080/; then
  echo 'Unexpected connectivity while the restriction was installed'
else
  echo 'Fixture connection blocked'
fi
read -r -p 'Handle of the demo restriction: ' HANDLE
sudo bin/monitor network restrict remove --handle "$HANDLE" --apply
curl --noproxy '*' --fail --max-time 3 http://127.0.0.1:18080/
```

Stop the fixture listener with Ctrl+C after connectivity returns. The **Network** tab shows attempts for the same destination before and during the restriction.

## 3. Run and inspect the approved sandbox fixtures

Run each profile explicitly. Open **Sandbox** and select the resulting rows to view isolation settings, results, and captured output.

```bash
sudo bin/monitor sandbox run --demo checks --log-dir "$LOG_DIR" --approve
sudo bin/monitor sandbox run --demo cpu --log-dir "$LOG_DIR" --approve
wall_status=0
sudo bin/monitor sandbox run --demo wall --log-dir "$LOG_DIR" --approve || wall_status=$?
test "$wall_status" -eq 124
sudo bin/monitor sandbox status --log-dir "$LOG_DIR"
```

The checks profile exercises the private read-only root, writable scratch, disabled loopback, PID isolation, removed privileges, and resource limits. The CPU profile checks CPU limit enforcement. The wall profile checks that the runner enforces the deadline. See the [sandbox profile](../sandbox/README.md) for details.

## 4. Demonstrate correlation and quarantine in a bounded capture

Stop the managed monitor first so the standalone fixture can acquire the checkout lock. The harness starts a short real eBPF capture with a dedicated YAML policy and one harmless disposable process. It checks for a CRITICAL score of 85, linked exec/open/connect evidence and dashboard alert delivery. The explicit flag approves quarantine and release of that harness-owned process. The workload exits normally after release.

```bash
sudo bin/monitor stop --log-dir "$LOG_DIR"
sudo -v
python3 -B tests/integration_tests/verify_live_prototype.py \
  build/runtime-monitor --approve-containment
```

The harness prints the run directory and a command to view the fixture-only event and alert snapshots. To see the **Quarantine** tab in a managed session, start the monitor again with the same `private/` log directory from that run and use the new password. Close the standalone viewer first if it is using port 8765.

```bash
read -r -p 'Harness run directory (absolute path): ' RUN_DIR
sudo bin/monitor start --background --scope all --dashboard --log-dir "$RUN_DIR/private"
sudo cat "$RUN_DIR/private/dashboard-token"
read -r -p 'Harness alert ID: ' ALERT_ID
sudo bin/monitor containment status --log-dir "$RUN_DIR/private" --alert "$ALERT_ID"
sudo bin/monitor stop --log-dir "$RUN_DIR/private"
```

Open **Quarantine** before stopping. Its journal shows stop and continue signals accepted for the fixture, with the original alert and administrator history. The CLI status checks the current process identity and may report `exited` or `stale` after the disposable workload finishes. The dashboard shows the last recorded custody. Its command panel lists the exact approved action syntax. [Containment procedure](containment.md)

## 5. Review retention and shutdown evidence

After the managed session has stopped, check the original live directory for the active event file and, if it rolled over, `events.jsonl.1`. The automatic rollover threshold is 16 MiB. The archive only appears after rollover. Check the journal for shutdown counts, including kernel reservations dropped, invalid records, and output errors.

```bash
sudo ls -lh "$LOG_DIR"/events.jsonl*
sudo journalctl --unit "$UNIT" --no-pager -n 60
```

The `logging` CTest exercises rollover without generating system-wide traffic. Alerts retain a separate manual retention policy. [Logging policy](logging.md)
