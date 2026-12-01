# Alert subsystem

The alert module accepts findings with a severity and score supplied by the detection adapter. It validates the alert fields, applies deduplication and throttling, and returns a structured alert for terminal display or persistence. The module uses synthetic fixtures until the normalized event and detection-result interfaces are agreed.

## Public API

- `src/alerts/alert_types.h` defines `mon_alert_details`, `mon_alert`, the four severity levels, and the observation status for each evidence event. An alert requires unique rule IDs, unique nonzero evidence event IDs, and an explanation. Rule names and descriptions, wall time, and process and parent context are optional. A process generation pairs host TGID with the group-leader start time.
- `src/alerts/alert_manager.h` exposes `mon_alert_manager_create`, `mon_alert_manager_submit`, and `mon_alert_manager_destroy`. Initialize the manager pointer to `NULL`. The caller owns the output alert, which can outlive the manager and the input. Calls on a manager are serialized.
- `src/alerts/alert_formatter.h` exposes `mon_alert_print(FILE *, const struct mon_alert *)`. It writes one line with severity, score, rule metadata, evidence, process context, and an explanation. It escapes backslashes, quotes, control bytes and non-ASCII bytes. Attempts display `attempt/outcome=unknown`. Confirmed outcomes display `outcome=success` or `outcome=failure`. The caller handles stream buffering and flush errors.

## Identifiers and throttling

An alert ID consists of a caller-supplied nonzero run ID and a 64-bit sequence starting at one. Reuse the run ID to qualify the collector's event history IDs when persisting evidence. Supply a new run ID at each daemon start, distinct across runs sharing logs. The manager uses the supplied `CLOCK_MONOTONIC` receipt time for ordering and throttling. Optional wall time is Unix nanoseconds and displays in UTC. Event history time can differ from alert receipt time.

The suggested settings are `MON_ALERT_DEFAULT_CAPACITY` (256 findings) and `MON_ALERT_DEFAULT_WINDOW_NS` (10 seconds). Configure both explicitly at creation. Capacity can range from 1 to `MON_ALERT_MAX_CAPACITY` (4096). The manager allocates the cache once. Each entry expires one window after emission. A suppressed submission leaves that deadline intact. New findings at capacity return `MON_ALERT_THROTTLED_CAPACITY` until a slot expires; active entries remain available for duplicate checks.

Duplicates match on severity, the set of rule IDs, and the process identity available. When the adapter supplies a canonical `finding_key` and the process generation is known, matching also uses that key and the set of evidence observation statuses. Include any distinctions the detector considers meaningful in the key. Otherwise, duplicate matching uses the exact set of evidence ID and observation pairs. The cache ignores rule and evidence order, display text, score changes within a severity, and wall time. Severity changes, different findings, and different process generations can produce separate alerts.

## Integration for Japtej

1. After the shared headers land, map a detection result into a zero-initialized `mon_alert_details`. Copy bounded rule metadata, use the processor's event history IDs, and forward process identity and ancestry when known. Preserve an attempt's unknown outcome unless an observation establishes it. Pass through the detector's score, severity and explanation. Surface fields that exceed the module's limits through integration diagnostics.
2. Create one manager per daemon run, supply a nonzero run ID unique to that run, and use nondecreasing daemon receipt times when submitting. Dispatch `MON_ALERT_EMITTED` to `mon_alert_print` and `mon_log_structured_alert`. Count duplicate and capacity results separately, and surface negative errno returns. Only the emitted result writes the caller's alert buffer.
3. Persist the same run ID alongside the processor event history IDs in the event stream so evidence references resolve. On shutdown, finish dispatching after the collector drain, close the logging outputs, and destroy the manager. The [logging handoff](logging.md#structured-alert-records) documents the alert schema and combined offline test. Daemon verification needs the agreed detection adapter and a benign control.

The module uses strict C11 and POSIX `gmtime_r` on Linux. It has no extra link dependencies. Add the following to the integration build, which already sets strict C11 globally.

```cmake
add_library(monitor_alerts STATIC
    src/alerts/alert_types.c
    src/alerts/alert_manager.c
    src/alerts/alert_formatter.c
)
target_include_directories(monitor_alerts PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src/alerts")
target_compile_options(monitor_alerts PRIVATE -Wall -Wextra -Werror -pedantic-errors)
target_link_libraries(runtime-monitor PRIVATE monitor_alerts)

if(BUILD_TESTING)
    add_executable(test_alerts tests/unit_tests/test_alerts.c)
    target_link_libraries(test_alerts PRIVATE monitor_alerts)
    target_compile_options(test_alerts PRIVATE -Wall -Wextra -Werror -pedantic-errors)
    add_test(NAME alerts COMMAND test_alerts)
endif()
```

## Standalone verification

```bash
mkdir -p build/alert-review
cc -std=c11 -Wall -Wextra -Werror -pedantic-errors -Isrc/alerts \
  src/alerts/alert_types.c src/alerts/alert_manager.c src/alerts/alert_formatter.c \
  tests/unit_tests/test_alerts.c -o build/alert-review/test_alerts
build/alert-review/test_alerts
valgrind --vgdb=no --leak-check=full --show-leak-kinds=all \
  --errors-for-leak-kinds=all --track-fds=yes --error-exitcode=99 \
  build/alert-review/test_alerts
```

The executable exits zero on success. It checks alert creation, all severities, optional process data, exact and grouped deduplication, expiry, capacity pressure, validation, terminal escaping, output errors, and cleanup with synthetic inputs.
