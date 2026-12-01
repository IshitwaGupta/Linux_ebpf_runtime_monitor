# Administrator-approved process containment

Containment is a local administrator action against one alert ID. The collector only records candidate identities. The Bash CLI invokes the existing C11 daemon binary in command mode, using the same private log directory as the alert producer. The command requires effective UID 0 in the initial PID, user and time namespaces and uses Linux pidfds without a numeric PID signal fallback.

| CLI | Behavior |
| --- | --- |
| `bin/monitor containment status --alert ID --log-dir DIR` | Shows the recorded action state and the current observation of the verified process leader. |
| `bin/monitor quarantine --alert ID --log-dir DIR --approve` | Sends `SIGSTOP` to the eligible process's thread group. |
| `bin/monitor release --alert ID --log-dir DIR --approve` | Sends `SIGCONT` to an observed stopped process held under this alert ID. |
| `bin/monitor terminate --alert ID --log-dir DIR --approve` | Sends `SIGKILL` to an observed stopped process with a recorded quarantine signal under this alert ID. |

The default log directory is `logs/` under the checkout. The normal `bin/monitor status` still reports the managed systemd service. Keep the control directory owner-only and use the same journal for all actions on its alerts. A manually requested hold survives daemon exit. Release and termination use the journal identity, so they still work if the alert file has been rotated.

The read-only **Quarantine** dashboard tab shows the most recent cases from the containment journal, enriched with the matching security alert when it remains in the loaded alert log. Open **View history** for administrator UIDs, timestamps, and individual action outcomes. The last recorded state reflects journal entries, including accepted signals and pending intents. Run `sudo bin/monitor containment status --alert "$ALERT_ID" --log-dir "$LOG_DIR"` for a current process observation. Run an action from the table above with `sudo` and `--approve` only when you intend to approve it. Use the original quarantine alert ID for release or termination.

For a daemon built outside `build/`, pass its path with `sudo env MONITOR_DAEMON=/absolute/path/to/runtime-monitor bin/monitor …`.

## Academic demonstration mode

`bin/monitor-demo start` explicitly starts the managed service with `--academic-demo`. Its root supervisor recognizes only a current-run `CORR_001` alert at or above the effective CRITICAL threshold with all three designated rules. It checks the staged executable's device and inode, exact combined-mode arguments, the operator's four UIDs, and the alert's procfs start tick. The existing C11 containment backend then checks the alert's boot and process identity, validates eligibility and signals through a pidfd. The dashboard shows a pending review only while the original leader is observed stopped.

The web server runs as the ordinary operator. The authenticated loopback review endpoint requires a confirmed same-origin POST. Its inherited Unix socket accepts three decisions for currently held demo alert IDs. General-purpose command execution, manual quarantine and PID selection remain CLI-only. **Keep Quarantined** records a verified stop without sending another signal. **Release** checks that the original leader has left its job-control stop. **Terminate** checks for process exit on the pinned pidfd. The journal records a distinct `unconfirmed` outcome if a requested transition cannot be observed. The supervisor attempts to release outstanding demo holds at the review deadline or orderly session shutdown. The terminal watchdog bounds the same disposable workload if the service stops unexpectedly.

The watchdog checks its launch cgroup before executing the combined workload. A terminal inside `system.slice` or `init.scope` would pass its cgroup membership to the child even if the child creates a new POSIX session. In that context the launcher asks the ordinary user's systemd manager to start a user scope and rechecks the cgroup there. If a suitable user scope is unavailable, launch the command from an ordinary login terminal. The root system service stays responsible for monitoring and the broker, and its dashboard remains unprivileged.

The launcher clears inheritable and ambient capabilities and sets `no_new_privs` before executing the staged file. The backend requires empty inheritable, permitted, effective, and ambient capability sets. A verified stop stays reviewable if the launch terminal closes. The watchdog defers that cleanup until the hold clears or its outer deadline arrives.

The static fixture has no arbitrary executable or file argument. It reads a harmless file installed by the supervisor and connects to a listener it owns on IPv4 loopback. Other processes may appear in the risk ranking. They are ineligible for this automatic action. Process suspension and the sandbox's namespace isolation remain separate workflows. [Professor demonstration](DEMO_GUIDE.md)

### Identity and eligibility

New alerts may include a top-level `containment_identity` object with `boot_id` and `start_ticks`. Use `process.tgid` with both values. `process.start_ns` still records the BPF monotonic process start. `start_ticks` is field 22 of procfs `stat`, in `_SC_CLK_TCK` units on the boot clock. Capture requires a valid BPF generation and a whole procfs start tick before the event. The daemon samples both clocks before collection to bound the event's boot time conservatively across suspend. Recent process starts can lack proof, especially after suspend during a daemon run. Alerts without proof, including historical alerts, are unavailable for quarantine. [Linux procfs start-time conversion](https://raw.githubusercontent.com/torvalds/linux/master/fs/proc/array.c) · [Linux PID allocation and process start ordering](https://raw.githubusercontent.com/torvalds/linux/master/kernel/fork.c)

Each action opens a pidfd, checks boot and start time, and revalidates eligibility immediately before signaling through the same pidfd. PID 1, the command and its ancestors, processes running the same monitor executable, traced leaders, nested PID or user namespaces, kernel threads and tasks in `system.slice` or `init.scope` are ineligible. The leader must have matching real, effective, saved and filesystem UIDs, all at least 1000 and different from 65534, and empty inheritable, permitted, effective and ambient capability sets. Incomplete checks fail closed. The policy uses the last procfs snapshot before signaling.

The signal return records kernel acceptance. Status reports the leader's observed state, and a group stop can take time. Release and termination require an observed job-control stop. Descendant processes and independent network flows remain outside the action's scope. External signals can change the process state. Use the original quarantine alert ID for disposition.

### `quarantine.jsonl` schema version 1

Each line is a JSON object. Records are appended under an exclusive lock and synced. A mutating request persists its intent before signaling and appends an outcome afterward. Checks refused after opening the journal produce a rejection record. CLI syntax and administrator admission errors occur before journal access.

| Field | Type and meaning |
| --- | --- |
| `schema_version` | Integer, currently `1`. |
| `request_id` | 16-character lowercase hexadecimal string shared by a request's intent and outcome. |
| `alert_id` | String, the existing alert ID. |
| `action` | String, `quarantine`, `release`, `terminate` or `keep`. |
| `stage` | String, `intent`, `signal_sent`, `failed`, `rejected`, `verified` or `unconfirmed`. |
| `wall_time_unix_ns` | Integer UTC Unix timestamp in nanoseconds. |
| `actor_uid`, `actor_euid` | Integer real and effective Unix user IDs. |
| `actor_login_uid` | Optional integer kernel audit login UID when available. |
| `tgid`, `start_ticks`, `boot_id` | Verified candidate identity as two integers and a UUID string. Omitted if the request did not resolve an identity. A rejected record may carry a stale candidate. |
| `operator_uid` | Optional academic review operator UID. Zero identifies an automatic or cleanup action by the supervisor. |
| `observation` | Optional verified academic outcome. Values are `leader_stopped`, `resumed` and `exited`. |
| `signal` | Integer Linux signal number requested by the action. |
| `errno` | Integer, zero for intent and signal acceptance, positive for failure or rejection. |
| `failure_check` | Optional identifier of the failed check, for example `protected_cgroup`, `target_capabilities`, `user_namespace_access` or `pidfd_send_signal`. A failed signal call follows a recorded intent. A rejection happens during preflight. |
| `prior_custody` | Integer state before the request. Values 0–6 are `unmanaged`, `stop_pending`, `stop_requested`, `release_pending`, `released`, `terminate_pending` and `terminate_requested`. A failed request preserves this state. |

An intent without an outcome indicates uncertainty after an interruption or write failure. An approved release can recover a `stop_pending` hold if that identity is observed in a job-control stop. Pending release and termination require administrator review outside the CLI. Preserve the journal and keep disk space available while any hold or pending request exists.

### Verification commands

Run the build and tests as an ordinary user. The containment fixture exercises real pidfd signals on a disposable child and uses a test-only wrapper for administrator and host-namespace admission.

```bash
cmake -S . -B build/containment-native
cmake --build build/containment-native -j4
ctest --test-dir build/containment-native --output-on-failure
cmake -S . -B build/containment-release -DCMAKE_BUILD_TYPE=Release
cmake --build build/containment-release -j4
ctest --test-dir build/containment-release --output-on-failure
ctest --test-dir build/containment-release -R '^containment$' --repeat until-fail:20 --output-on-failure
valgrind --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=all \
  --error-exitcode=99 build/containment-native/test_containment --preflight-only
```

The repeat check times the disposable-child fixture, including its 100 ms startup delay. Memcheck 3.26 lacks support for `pidfd_send_signal`, so the Memcheck run covers identity, policy preflight and journal handling. The ordinary CTest run covers actual pidfd signal delivery.

For live BPF verification, run on the native host with administrator authorization. In terminal 1, note the printed directory and leave the daemon in the foreground.

```bash
logs=$(sudo mktemp -d /tmp/monitor-containment-logs.XXXXXX)
printf '%s\n' "$logs"
sudo "$PWD/build/containment-native/runtime-monitor" --scope all --log-dir "$logs"
```

In terminal 2, run the workload as an ordinary user and use the printed directory. The benign temporary-file open exercises YAML rule `FILE_002`. The same process then runs `sleep`, giving the administrator time to verify both dispositions.

```bash
set -e
read -r -p 'Log directory printed by terminal 1: ' logs
fixture=$(mktemp /tmp/monitor-containment-fixture.XXXXXX)
bash -c 'sleep 1; : < "$1"; exec /bin/sleep 120' _ "$fixture" &
target=$!
sleep 2
alert=$(sudo python3 - "$logs/alerts.jsonl" "$target" <<'PY'
import json
import sys
with open(sys.argv[1]) as log:
    for row in map(json.loads, log):
        if ((row.get("process") or {}).get("tgid") == int(sys.argv[2])
                and any(rule["id"] == "FILE_002" for rule in row["rules"])
                and "containment_identity" in row):
            print(row["alert_id"])
            break
    else:
        sys.exit("No eligible FILE_002 alert found")
PY
)
ctl() {
    sudo env MONITOR_DAEMON="$PWD/build/containment-native/runtime-monitor" "$PWD/bin/monitor" "$@"
}
observe() {
    local state
    for _ in {1..20}; do
        state=$(ctl containment status --log-dir "$logs" --alert "$alert")
        if [[ $state == *"observation=$1" ]]; then printf '%s\n' "$state"; return 0; fi
        sleep 0.1
    done
    printf '%s\n' "$state" >&2
    return 1
}
ctl quarantine --log-dir "$logs" --alert "$alert" --approve
observe leader_stopped
ctl release --log-dir "$logs" --alert "$alert" --approve
observe leader_not_stopped
ctl quarantine --log-dir "$logs" --alert "$alert" --approve
observe leader_stopped
ctl terminate --log-dir "$logs" --alert "$alert" --approve
exit_status=0
wait "$target" || exit_status=$?
test "$exit_status" -eq 137
observe exited
sudo cat "$logs/quarantine.jsonl"
rm -- "$fixture"
```

Stop the foreground daemon with Ctrl+C. Keep the private logs with the run evidence.
