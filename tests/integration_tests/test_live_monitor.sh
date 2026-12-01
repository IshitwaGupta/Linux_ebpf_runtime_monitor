#!/bin/bash
set -euo pipefail
umask 077

assert_event() {
    local label="$1" pattern="$2" evidence="$3"
    if ! grep -E -- "$pattern" "$evidence"; then
        printf 'Assertion failed: %s (evidence: %s)\n' "$label" "$evidence" >&2
        return 1
    fi
}

check_process_evidence() {
    local evidence_dir="$1" workload_pid
    local events="$evidence_dir/process.events" status="$evidence_dir/process.status"
    if ! workload_pid="$(cat "$evidence_dir/process.pid")" || [[ ! $workload_pid =~ ^[1-9][0-9]*$ ]]; then
        printf 'Missing or invalid process TGID in %s/process.pid\n' "$evidence_dir" >&2
        return 1
    fi
    if ! assert_event "missing-executable execve attempt for TGID $workload_pid" \
        "^PROCESS_EXEC_ATTEMPT pid=$workload_pid .*outcome=unknown .*missing-executable\"$" "$events"; then
        grep '^Kernel PROCESS_EXEC_ATTEMPT ' "$status" >&2 || true
        return 1
    fi
    if grep -q '^PROCESS_EXEC .*missing-executable"$' "$events"; then
        printf 'Assertion failed: missing executable reported as a successful exec (%s)\n' "$events" >&2
        return 1
    fi
    assert_event "fork for TGID $workload_pid" "^PROCESS_FORK pid=$workload_pid .*child_pid=" "$events" || return 1
    assert_event "execve attempt for /usr/bin/true" \
        "^PROCESS_EXEC_ATTEMPT pid=$workload_pid .*outcome=unknown .*path=\"/usr/bin/true\"$" "$events" || return 1
    assert_event "successful image replacement for /usr/bin/true" \
        "^PROCESS_EXEC pid=$workload_pid .*image=replaced .*path=\"/usr/bin/true\"$" "$events" || return 1
    assert_event "group leader exit with wait status zero" \
        "^PROCESS_EXIT pid=$workload_pid .*scope=group-leader wait_status=0$" "$events" || return 1
    if ! awk -v pid="$workload_pid" '
        {
            start = ""
            for (i = 3; i <= NF; ++i) {
                if ($i ~ /^start_ns=[0-9]+$/) {
                    start = $i
                    break
                }
            }
            if ($2 != ("pid=" pid) || start == "" || (NR > 1 && start != generation))
                exit 1
            generation = start
        }
        END { if (NR == 0) exit 1 }
    ' "$events"; then
        printf 'Assertion failed: expected a single TGID and start time across process events (%s)\n' "$events" >&2
        return 1
    fi
}

if [[ ${1:-} == --check-process-evidence ]]; then
    if [[ $# != 2 ]]; then
        echo "Usage: $0 --check-process-evidence DIRECTORY" >&2
        exit 2
    fi
    check_process_evidence "$2"
    exit 0
fi

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
daemon="${1:-$root/build/runtime-monitor}"
case "$daemon" in
    /*) ;;
    *) daemon="$PWD/$daemon" ;;
esac
if [[ ! -x "$daemon" || $EUID == 0 ]]; then
    echo "Run as a regular user and supply a built runtime-monitor executable." >&2
    exit 2
fi
work="$(mktemp -d -- "$root/build/live-monitor.XXXXXX")"
printf 'Private live-test evidence in %s\n' "$work"

start_workload() {
    exec python3 - "$1" "$work" <<'PY'
import os
from pathlib import Path
import signal
import socket
import sys
import time

scope, directory = sys.argv[1:]
root = Path(directory)
gate = root / f"{scope}.ready"
abort = root / f"{scope}.abort"
signal.alarm(15)
deadline = time.monotonic() + 12
while not gate.exists():
    if abort.exists() or time.monotonic() >= deadline:
        raise SystemExit("Live workload did not receive readiness")
    time.sleep(0.05)

if scope == "process":
    missing = root / "missing-executable"
    try:
        os.execve(missing, [str(missing)], os.environ)
    except FileNotFoundError:
        pass
    child = os.fork()
    if child == 0:
        os._exit(0)
    _, child_status = os.waitpid(child, 0)
    if child_status != 0:
        raise SystemExit("Fork fixture child failed")
    os.execve("/usr/bin/true", ["true"], os.environ)

directory_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
try:
    with os.fdopen(os.open("fixture.txt", os.O_RDONLY, dir_fd=directory_fd), "rb") as fixture:
        if fixture.read() != b"harmless live telemetry fixture\n":
            raise SystemExit("Unexpected contents in the fixture")
finally:
    os.close(directory_fd)
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.settimeout(1)
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    address = server.getsockname()
    (root / "loopback.port").write_text(str(address[1]))
    with socket.create_connection(address, timeout=1):
        with server.accept()[0]:
            pass

if hasattr(os, "setresuid"):
    before = os.getresuid()
    os.setresuid(-1, -1, -1)
    if os.getresuid() != before:
        raise SystemExit("Unexpected credential change")
PY
}

run_monitor() {
    local scope="$1" workload_pid monitor_pid ready=0 monitor_status=0 workload_status=0
    local status="$work/$scope.status" events="$work/$scope.events"

    start_workload "$scope" &
    workload_pid=$!
    # Run the workload interpreter directly so the output filter sees its TGID.
    printf '%s\n' "$workload_pid" > "$work/$scope.pid"
    sudo -n timeout --signal=TERM --kill-after=3s --preserve-status 8s \
        "$daemon" --scope "$scope" --pid "$workload_pid" --verbose --process-context >"$events" 2>"$status" &
    monitor_pid=$!
    for ((attempt = 0; attempt < 60; ++attempt)); do
        if grep -q "^Collecting scope=$scope " "$status"; then
            ready=1
            : > "$work/$scope.ready"
            break
        fi
        if ! kill -0 "$monitor_pid" 2>/dev/null; then
            break
        fi
        sleep 0.1
    done
    if (( ! ready )); then
        : > "$work/$scope.abort"
    fi
    wait "$workload_pid" || workload_status=$?
    wait "$monitor_pid" || monitor_status=$?
    printf 'ready=%s monitor=%s workload=%s\n' "$ready" "$monitor_status" "$workload_status" > "$work/$scope.result"
    if (( ! ready || workload_status || monitor_status )); then
        printf '%s live check failed (ready=%s, monitor=%s, workload=%s)\n' \
            "$scope" "$ready" "$monitor_status" "$workload_status" >&2
        tail -n 80 "$status" >&2
        return 1
    fi

    assert_event "$scope attached at least one hook" '^Attached ' "$status"
    assert_event "$scope collector reported zero malformed records and output errors" \
        '^Collector .*malformed=0 output_errors=0$' "$status"
    assert_event "$scope cleanup completed after SIGTERM" '^Shutdown complete$' "$status"
}

# Starting Python with exec replaces the background shell, keeping $! as TGID.
# Keep the live workloads unprivileged and run the process-only scope first.
printf '%s\n' 'harmless live telemetry fixture' > "$work/fixture.txt"
run_monitor process
check_process_evidence "$work"
python3 "$root/tests/integration_tests/check_tracker_evidence.py" "$work" process
echo "Process live assertions passed. Starting all-events scope."

run_monitor all
all_events="$work/all.events"
port="$(cat "$work/loopback.port")"
assert_event "temporary fixture openat" '^FILE_OPEN .*operation=openat outcome=unknown .*path="fixture\.txt"$' "$all_events"
assert_event "IPv4 loopback connection" \
    "^NETWORK_CONNECT .*outcome=unknown .*destination=127\.0\.0\.1:$port$" "$all_events"
if grep -q '^Attached tracepoint/syscalls/sys_enter_setresuid$' "$work/all.status"; then
    assert_event "unchanged setresuid request" \
        '^CREDENTIAL_CHANGE .*operation=setresuid outcome=unknown requested=unchanged,unchanged,unchanged' \
        "$all_events"
else
    echo "SKIP credential sample: setresuid tracepoint unavailable"
fi
python3 "$root/tests/integration_tests/check_tracker_evidence.py" "$work" all
echo "All available live assertions passed."
