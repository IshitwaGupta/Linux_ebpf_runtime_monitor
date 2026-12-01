# Native Ubuntu demonstration

Run from the repository root on native Ubuntu with kernel BTF. Build and run tests as an ordinary user. The commands marked `sudo` require administrator authorization. Use only the disposable workloads below and keep the session password and raw logs private.

## Professor demonstration

In terminal 1, build and start one managed all-event session from the repository root. The launcher uses sudo to start the eBPF daemon and enable automatic containment for the bundled academic workload. The dashboard runs under your ordinary account.

```bash
bin/monitor-demo prepare
bin/monitor-demo start
sudo cat "$PWD/logs/academic-demo/dashboard-token"
```

Open `http://127.0.0.1:8765/#threats`. Sign in as `monitor` with the session password. Keep the browser on **Threat Monitor**, with the refresh interval set to **Every 1s**.

In terminal 2, from the same checkout and as the same ordinary user, run:

```bash
bin/monitor-demo test combined
```

The command prints the disposable workload's PID. With the default policy, the staged execution scores **25 (MEDIUM)**. The test-file attempt about four seconds later brings the process to **50 (HIGH)**. About four seconds after that, a real localhost connection completes `CORR_001` and reaches **100 (CRITICAL)**. The monitor records the critical alert, and the supervisor uses the containment backend to stop the same process. The dashboard lists the verified stop under **Pending administrator reviews**.

Open the process in **Threat Monitor**, its pending finding, or its **Quarantine** case to see the investigation. The panel updates the live hold status every second and shows the time remaining. Choose an action and confirm it:

- **Release** resumes the original process. The terminal prints its PID again when it receives `SIGCONT`, and the workload exits four seconds later.
- **Keep Quarantined** records the decision and verifies the process is still stopped. You can return to the case before its review window ends.
- **Terminate** ends the original process. The backend verifies exit through its pidfd, and the workload command exits with status 137.

Run the same test command again after releasing or terminating a case to show the other disposition. Keep the dashboard and monitor open throughout. **Quarantine** shows the recorded decisions and their verified outcomes. The supervisor attempts release at the roughly 150-second hold deadline and at supervised shutdown. The terminal watchdog has its own 175-second limit for the original process. Closing that terminal during a verified stop leaves the hold available for review until release, termination, or the deadline.

The academic policy adds three rules to a runtime copy of the shipped rules while the mode is enabled. Production starts without `--academic-demo` use their normal policy. A stop suspends the process. The separate sandbox runner provides namespace isolation for its bundled workloads. [Containment safeguards](containment.md#academic-demonstration-mode)

### Check a rejected hold

Run the workload from an ordinary login terminal. To inspect the terminal's launch context, run `cat /proc/$$/cgroup`. If it belongs to a protected system cgroup, the combined launcher attempts to enter an ordinary-user systemd scope before starting the workload.

While the case is pending, use the PID printed in terminal 2 to confirm the leader is stopped. The process state starts with `T` during a job-control stop.

```bash
read -r -p 'Workload PID: ' PID
ps -o pid=,stat=,comm= -p "$PID"
```

The combined launcher uses `setpriv` from util-linux to clear inherited and ambient capabilities before exec and to set `no_new_privs`. A capability-bearing task remains ineligible for automatic containment.

For a rejected action, open its **Quarantine** journal entry and read **Failed check**. The new `failure_check` field distinguishes eligibility, procfs access and signal authorization. Older entries containing only `rejected` and `EPERM` establish a preflight failure but cannot identify the exact check.

### Individual harmless workloads

Run these from terminal 2 using the same session. The individual workloads do not qualify for the academic automatic action. Ordinary production rules can still report routine shell or temporary-file activity.

```bash
bin/monitor-demo test benign
bin/monitor-demo test execution
bin/monitor-demo test file
bin/monitor-demo test network
```

**Events**, **File activity**, and **Network** show live observations. **Security rules** shows the effective policies. **System health** shows uptime, attachment count and resource measurements.

## Optional network restriction walkthrough

Set the log directory and create a disposable directory for the HTTP fixture.

```bash
LOG_DIR="$PWD/logs/academic-demo"
FIXTURE=$(mktemp -d)
printf '%s\n' 'runtime monitor demo' > "$FIXTURE/index.html"
```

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

Stop the fixture listener with Ctrl+C after connectivity returns, then remove its fixture directory. The **Network** tab shows attempts for the same destination before and during the restriction.

## Optional sandbox walkthrough

Set `LOG_DIR="$PWD/logs/academic-demo"` if you skipped the network walkthrough.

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

## Finish and inspect

```bash
bin/monitor-demo status
bin/monitor-demo stop
```

The stop command targets the managed unit for the academic log directory. The JSONL files stay on disk. Check the unit journal for shutdown counts and the log directory for event rotation when needed. [Logging policy](logging.md)

The older, standalone 85-point native harness remains available for regression verification in a separate test run. [Integration test runbook](../tests/integration_tests/README.md#complete-prototype-demonstration)
