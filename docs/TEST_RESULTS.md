# Final verification and preliminary benchmark

Functional evidence combines the native verification reported by the operator, aggregate counters from two local prototype harness captures, and automated regressions reproduced for this documentation update. Raw telemetry and session credentials are excluded from Git.

## Verified environment

The documented native Linux host is x86-64 Ubuntu 26.04 LTS, kernel `7.0.0-44-generic`. The recorded toolchain includes GCC 15.2.0, Clang/LLVM 21.1.8, bpftool 7.7.0, CMake 4.2.3, libbpf 1.6.3, json-c 0.18, and libyaml 0.2.5. The preliminary benchmark hardware was an Intel Core i5-1334U with 12 logical CPUs and 14 GiB usable RAM. [Setup and tool selection](setup.md)

## Automated checks

| Build | Result |
| --- | --- |
| Default | 31/31 CTest cases passed |
| Release | 31/31 CTest cases passed |

The suite covers the wire ABI and decoder, BPF object layout and loader failure injection, process tracking, YAML evaluation, scoring and correlation, logging and rollover, CLI behavior, dashboard authentication and journal views, containment on disposable processes, and sandbox admission and fail-closed behavior. The `live_yaml_detection` CTest uses a fixture. Native kernel attachment and sandbox profiles use the separate procedures below.

```bash
cmake -S . -B build/final-default
cmake --build build/final-default --parallel 4
ctest --test-dir build/final-default --output-on-failure

cmake -S . -B build/final-release -DCMAKE_BUILD_TYPE=Release
cmake --build build/final-release --parallel 4
ctest --test-dir build/final-release --output-on-failure
```

Valgrind Memcheck 3.26.0 was run during this compliance check against the default-build `test_detector` and `test_process_tracker`. Both reported zero errors and zero bytes in use at exit. This measures the two deterministic fixtures. Full live-daemon profiling and peak heap measurement remain open.

```bash
for fixture in test_detector test_process_tracker; do
  valgrind --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=all \
    --error-exitcode=99 "build/final-default/$fixture"
done
```

## Native functional results

| Check | Reported observation |
| --- | --- |
| BPF attachment and telemetry | All 13 hooks attached. Seven record types observed: `PROCESS_EXEC_ATTEMPT`, `PROCESS_EXEC`, `PROCESS_FORK`, `PROCESS_EXIT`, `FILE_OPEN`, `NETWORK_CONNECT`, and `CREDENTIAL_CHANGE`. |
| Correlation and persistence | The controlled exec → file open → loopback connect sequence produced a persisted CRITICAL alert with score 85 and linked evidence, visible in the dashboard. The file and connect records described attempts. |
| Containment | Explicit administrator approval quarantined and released a disposable process. The recorded stop and continue were checked against process observations. |
| Network policy | An explicitly approved destination restriction blocked the test connection. Removing the rule restored connectivity. |
| Sandbox | The native isolation checks, CPU profile, and wall-clock timeout profile all passed. |
| Dashboard | All eight tabs worked: Overview, Events, Alerts, Processes, File activity, Network, Quarantine, and Sandbox. |
| Persistence and lifecycle | The active event log rolled over automatically at the 16 MiB threshold. The unified session started and shut down successfully. |

[Native reproduction commands](DEMO_GUIDE.md) · [Integration harness and earlier smoke runs](../tests/integration_tests/README.md)

### Observed counters

Two locally retained harness summaries each reported 13 hooks and seven populated event families. The table contains aggregate diagnostics only. Record totals include concurrent system traffic.

| Counter | Capture A | Capture B |
| --- | ---: | ---: |
| Kernel submissions | 9,094 | 9,155 |
| Collector records / emitted | 9,094 / 9,094 | 9,155 / 9,155 |
| Ring reservation drops | 0 | 0 |
| Malformed records | 0 | 0 |
| Collector output errors | 0 | 0 |
| Exec/file metadata read failures | 42 | 37 |
| Unsupported network records | 157 | 162 |

The zero-drop counts apply to these captures. Metadata read failures limit available fields, and unsupported observations are outside the emitted network records. A known expected-event denominator and loss under sustained pressure remain unmeasured. The earlier [process tracker smoke](../tests/integration_tests/README.md#milestone-3-verified-run) preserves the targeted fixture assertions and their scope.

## Preliminary timing and resource use

| Condition | Trial 1 | Trial 2 | Trial 3 | Median |
| --- | ---: | ---: | ---: | ---: |
| Baseline, monitor off | 4.75 s | 4.34 s | 4.75 s | 4.75 s |
| Monitored | 4.42 s | 4.25 s | 4.29 s | 4.29 s |

Daemon lifetime-average CPU usage was **0.3%**. Reported daemon RSS was **18,572 KiB**. No workload slowdown was observed in these preliminary trials. Three timings per condition and the available measurement details are insufficient to establish a performance improvement or an overhead bound.

The supplied results omit the exact workload command and input size, trial order, background load, measurement interval and RSS sampling method. Keep these timings separate from the native functional harness. A reproducible evaluation still requires a recorded workload and inputs, repeated monitor-off and monitor-on trials across idle, normal and stress conditions, per-stage event loss, labeled detection precision/recall, and event-to-receipt and receipt-to-alert latency.

## Academic live workflow verification

The default and Release builds on x86-64 Linux `7.0.0-44-generic` used GCC 15.2.0, Clang 21.1.8, libbpf 1.6.3 and libyaml 0.2.5. All 34 registered checks passed in each build. The ordinary-user managed dashboard fixture ran separately with loopback access because the default sandbox denies IPv4 bind. Both offline BPF ELF checks also passed.

- `academic_live_ranking` passed synthetic wire records through the C decoder, tracker, rules, correlator and risk snapshot writer. The dashboard reader observed the same process at MEDIUM 25, HIGH 50 and CRITICAL 100, then saw the rating expire. Assertions covered rank ordering, factor sums, and timestamped evidence links.
- `academic_review` checked the authenticated and confirmed HTTP handler and its Unix review channel. The test signaled real disposable same-user children through the existing C backend and asserted their observed state and audit outcome. Its executable wraps administrator and initial-namespace admission. The test verifies stale identity, wrong workload and wrong run rejection, hold verification, Keep, Release, Terminate and orderly cleanup.
- The ordinary-user workload completed its harmless file read and connected to its own ephemeral IPv4 loopback listener. These runs had no attached monitor.
- Valgrind 3.26.0 found zero errors and zero retained allocations in the rule engine, detector, and C ranking fixture. The release ranking fixture ran 30 times in 1.78 seconds wall time, including Python and C process startup, snapshot publication, logging and dashboard joins. It is an offline fixture timing.

```bash
make -j4 test BUILD_DIR=build/academic-live
make -j4 test BUILD_DIR=build/academic-live-release CMAKE_ARGS=-DCMAKE_BUILD_TYPE=Release
/usr/bin/time -f 'Wall=%e s User=%U s System=%S s MaxRSS=%M KiB' \
  ctest --test-dir build/academic-live-release --repeat until-fail:30 -R '^academic_live_ranking$'
```

The native demonstration was outside these checks. The verification workspace had no running monitor, had a read-only `/run`, and did not expose a native systemd system manager. Start the single academic session on the authorized native host to verify syscall capture through review in the browser. [Professor walkthrough](DEMO_GUIDE.md)

## Automatic-quarantine rejection diagnostics

An old `rejected` record with `errno=1` shows that containment stopped during preflight. Kernel signal denial occurs after the intent record and is recorded as `failed`. The old record did not retain the failing check, and the reported target had already exited.

The `containment_rejection_path` fixture supplies a protected system cgroup to the real eligibility check and verifies `rejected`, `EPERM` and `failure_check=protected_cgroup`. It then injects a signal denial in an eligible context and verifies `intent` followed by `failed` with `failure_check=pidfd_send_signal`. The allowed case sends real SIGSTOP and SIGCONT to its disposable child. The `academic_watchdog` fixture checks launch routing and reaping of a real stopped child after a timeout.

An ordinary-user native probe against the already running monitor launched a fresh combined fixture in `user.slice`. The native monitor journal recorded that PID at MEDIUM 25 and CRITICAL 100. Its original PID transitioned from sleeping to job-control stop, observed through procfs. The probe cleaned up its own child with a pidfd. A separate ordinary-user systemd probe confirmed that the launcher command creates a real `user.slice` scope. These checks did not restart or replace the running monitor. The default and Release suites each cover 36 registered checks. Valgrind reported zero errors and no leaked allocations in the containment preflight fixture. The native intermediate ranking score, authenticated browser dispositions and a complete run of the patched native service remain unverified. [Native walkthrough](DEMO_GUIDE.md#professor-demonstration)

### Review queue synchronization

The native CRITICAL alert for disposable PID 120941 was rejected at `target_capabilities` before SIGSTOP, as shown by the managed service journal. Previous accepted stop signals could represent historical cases. The live review channel exposes current stopped identities held by the broker, and the dashboard uses exact process generations or alert IDs to locate them.

An ordinary-user run of the updated launcher against the running native monitor verified four empty capability masks and `no_new_privs`. The original PID reached procfs state `T`, stayed stopped after the watchdog received SIGHUP, and resumed and exited after cleanup through its pidfd. This run exercised the corrected launcher and live automatic stop. It did not restart the managed service or read private dashboard credentials.

The 36-check suite includes assertions for a capability-bearing target rejection, a generation-matched review that survives alert-tail eviction, rejection of unauthenticated or mismatched review lookups, and retention of a stopped child after a terminal interruption. [Professor demonstration](DEMO_GUIDE.md)

The operator subsequently confirmed that the final native demonstration passed live threat detection, risk scoring, automatic quarantine and administrator review. This is an operator-reported result.
