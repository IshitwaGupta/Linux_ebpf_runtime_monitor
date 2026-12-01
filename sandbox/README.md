# Administrator-approved sandbox demonstration

The Sandbox tab shows the latest state of each requested fixture run, its isolation settings and bounded output. Open a row for the full settings and result. Execution uses the CLI and requires root plus `--approve` every time. The launcher selects only the bundled, statically linked fixture. Alerts, quarantine and the dashboard have no execution path into the sandbox.

## Demonstrate on native Ubuntu

Build as an ordinary user. Run the following from the checkout root. The system must allow the required namespace and mount operations for the approved administrator command. The launcher aborts on failure and records a blocked run.

```bash
cmake -S . -B build/sandbox-native
cmake --build build/sandbox-native -j4
ctest --test-dir build/sandbox-native --output-on-failure

sudo install -d -m 0700 "$PWD/logs/sandbox-demo"
sudo env MONITOR_DAEMON="$PWD/build/sandbox-native/runtime-monitor" \
  bin/monitor start --background --dashboard --log-dir "$PWD/logs/sandbox-demo"
sudo cat "$PWD/logs/sandbox-demo/dashboard-token"
```

Open `http://127.0.0.1:8765`, sign in as `monitor`, and select **Sandbox**. Issue the approved checks below. The checks profile verifies a private read-only root with writable scratch, loopback disabled in an otherwise empty network namespace, only the namespace's own PIDs in procfs, capability and group removal, and resource limits. The CPU fixture verifies SIGXCPU delivery at one second. The wall fixture should return 124 after one second.

```bash
sudo env MONITOR_DAEMON="$PWD/build/sandbox-native/runtime-monitor" \
  bin/monitor sandbox run --demo checks --log-dir "$PWD/logs/sandbox-demo" --approve
sudo env MONITOR_DAEMON="$PWD/build/sandbox-native/runtime-monitor" \
  bin/monitor sandbox run --demo cpu --log-dir "$PWD/logs/sandbox-demo" --approve
wall_status=0
sudo env MONITOR_DAEMON="$PWD/build/sandbox-native/runtime-monitor" \
  bin/monitor sandbox run --demo wall --log-dir "$PWD/logs/sandbox-demo" --approve || wall_status=$?
test "$wall_status" -eq 124

sudo bin/monitor sandbox status --log-dir "$PWD/logs/sandbox-demo"
sudo bin/monitor status --log-dir "$PWD/logs/sandbox-demo"
sudo bin/monitor stop --log-dir "$PWD/logs/sandbox-demo"
```

A plain approval check can run independently of the monitor and dashboard by using the same owner-only log directory with the `sandbox run` command above. Stop and status use the service's recorded absolute log directory. An explicit `--log-dir` must match the running service.

## Isolation profile and limits

- The launcher creates user, PID, mount, network, IPC, UTS and cgroup namespaces at once. The child waits for UID and GID maps before touching its private filesystem. The launcher configures no network interfaces. [Linux user namespaces](https://man7.org/linux/man-pages/man7/user_namespaces.7.html)
- The child copies the pinned fixture into an empty tmpfs, switches its root, mounts task-only procfs read-only, and gives the fixture an 8 MiB writable `/tmp` with execution disabled. The root is remounted read-only. The profile rejects host bind mounts, external networking and user-supplied environments.
- The fixture runs as namespace UID and GID 65534 without supplementary groups, capability bounding, effective, permitted or ambient privileges, and with `no_new_privs`. The launcher supplies controlled descriptors and environment. Standard output and error share a pipe with a 4096-byte capture limit.
- CPU time, address space, file size and descriptor limits are per process. `RLIMIT_NPROC` counts processes for the mapped host UID, so sharing that UID can affect fork availability. The cgroup namespace isolates the view and supplies no aggregate cgroup limits.
- The fixture is PID 1 in its namespace. The supervisor enforces a monotonic deadline and waits for its own child. On timeout it kills that child, which also tears down remaining processes in the PID namespace. [Linux PID namespaces](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html)

This fixed academic fixture profile is intended for known harmless workloads. If AppArmor, seccomp, kernel namespace policy or mounts block setup, keep the host policy in place and inspect the blocked record in `sandbox.jsonl`. The journal is owner-only and capped at 8 MiB. A request and completed result share a session ID. A request without a result can indicate an interrupted launcher.
