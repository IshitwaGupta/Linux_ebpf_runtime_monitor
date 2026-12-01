# Ishitwa’s Version 1 integration handoff

## Completed modules and APIs

| Files | Public API and role |
| --- | --- |
| `src/alerts/alert_types.c`, `src/alerts/alert_types.h` | `struct mon_alert_details`, `struct mon_alert`, `mon_alert_details_valid`, `mon_alert_severity_name`, `mon_alert_observation_name`, and `mon_alert_id_format` define and validate a structured finding and its canonical ID. |
| `src/alerts/alert_manager.c`, `src/alerts/alert_manager.h` | `mon_alert_manager_create`, `mon_alert_manager_submit`, and `mon_alert_manager_destroy` manage bounded deduplication and throttling. Output is caller-owned and populated only on `MON_ALERT_EMITTED`. See [alert policy](alerts.md#identifiers-and-throttling). |
| `src/alerts/alert_formatter.c`, `src/alerts/alert_formatter.h` | `mon_alert_print(stream, &alert)` writes one escaped terminal line. The caller owns and flushes the stream. |
| `src/logging/json_writer.c`, `src/logging/json_writer.h` | `mon_json_record_create`, `mon_json_add_*`, `mon_json_serialize`, and `mon_json_record_destroy` build versioned JSON records with json-c. Serialize returns a borrowed buffer. Builders can add child objects and arrays of objects. |
| `src/logging/jsonl_writer.c`, `src/logging/jsonl_writer.h` | `mon_log_outputs_open`, `mon_log_outputs_flush`, and `mon_log_outputs_close` manage `logs/events.jsonl` and `logs/alerts.jsonl`. `mon_log_event` and `mon_log_alert` append prebuilt records. `mon_log_add_run_id` writes the canonical run token. The `mon_jsonl_*` API supports individual paths. See [permissions and rotation](logging.md#event-and-alert-outputs). |
| `src/logging/event_logger.c`, `src/logging/event_logger.h` | `mon_event_to_json(&record, run_id, &snapshot)` builds a JSON record from the validated processor snapshot. `mon_log_structured_event(outputs, run_id, &snapshot)` appends and releases the temporary record. |
| `src/logging/alert_logger.c`, `src/logging/alert_logger.h` | `mon_alert_to_json(&record, &alert)` builds a JSON record from an emitted alert. `mon_log_structured_alert(outputs, &alert)` appends and releases the temporary record. See [alert schema version 1](logging.md#structured-alert-records). |
| `tests/unit_tests/test_alerts.c`, `tests/unit_tests/test_logging.c`, `tests/unit_tests/test_alert_logging.c`, `tests/unit_tests/test_event_logging.c`, `tests/unit_tests/test_event_logging.py` | Offline fixtures check the individual modules, alert dispatch, and a persisted event-to-alert evidence join. |

Initialize output record pointers to `NULL`. Destroy returned records with `mon_json_record_destroy`. Use the structured append APIs when only persistence is needed.

## Daemon lifecycle and dispatch

1. Load configuration, provision the owner-only log directory, and create a nonzero 64-bit run ID unique to this daemon run. Keep it for the lifetime of one event processor and one alert manager. Open the paired outputs before attaching BPF so open or permission errors fail startup. Initialize rules, processor, detection and alert manager before accepting events. Unwind initialized resources in reverse order on failure.
2. Decode the wire record, then call `mon_event_processor_record` with a snapshot output. Use the returned `mon_enriched_event` directly. Dispatch it to `mon_log_structured_event` before evaluating or dispatching findings that cite it. Preserve the snapshot ID even when terminal display filters hide an event. A zero processor ID is a processing error. Rejected records never reach these adapters.
3. Map Arihant’s findings into a zero-initialized `mon_alert_details`. Pass through severity, score, rules and explanation, and map each evidence item to the processor ID and observed semantics. Copy available process context within the alert field bounds. Supply a nondecreasing daemon `CLOCK_MONOTONIC` receipt timestamp to `mon_alert_manager_submit`. Send `MON_ALERT_EMITTED` results to both `mon_alert_print` and `mon_log_structured_alert`. Count `MON_ALERT_SUPPRESSED_DUPLICATE` and `MON_ALERT_THROTTLED_CAPACITY` separately. Surface negative returns and avoid redispatching the unchanged buffer from a suppressed submission.
4. Track event append, alert append, and terminal output failures separately. A failed event append means its evidence may be missing on disk. Keep any retry bounded and tied to the original ID. A failed append never authorizes reporting the record as persisted. The two streams have independent files and sync outcomes. Surface `-EFBIG` as a full log and follow the documented rotation policy. Include flush and close errors in shutdown diagnostics.
5. On shutdown, detach and drain the collector while the processor, detector, alert manager, and sinks are still live. Finish dispatching, flush terminal output, close the JSONL pair, and destroy the manager, detector, and processor. Use `mon_log_outputs_flush` where the daemon needs an explicit durability boundary.

## Event schema version 1 and evidence joins

Each record has `schema_version`, `run_id`, `event_id`, `timestamp_monotonic_ns`, `event_type`, `wire_schema_version`, `wire_flags`, `read_failed`, `phase`, `outcome`, `process`, and `payload`. The timestamp comes from the kernel’s monotonic clock. `process` holds the host TGID/TID and real UID/GID. It includes `start_ns` and command when available, `parent_tgid` when observed, and a `parent` object with TGID and generation when resolved. It can include raw executable context and `executable_truncated`. Unavailable optional fields are omitted. Valid zero values are retained. The corresponding `<field>_hex` key preserves non-UTF-8 bytes.

| `event_type` | Payload and semantics |
| --- | --- |
| `PROCESS_EXEC_ATTEMPT` | `execve` operation and optional raw path with `path_truncated`. Phase `attempt`, outcome `unknown`. |
| `PROCESS_EXEC` | Pre-exec `old_tid` and optional raw path with `path_truncated`. Phase `outcome`, outcome `success` for observed image replacement. |
| `PROCESS_FORK` | Creator TGID/TID and child object with TGID, optional valid TID/start time, and available parent and inherited executable context. Phase `observation`, outcome `unknown`. |
| `PROCESS_EXIT` | Group-leader scope and optional raw `wait_status`. Phase `observation`, outcome `unknown`. The wait status describes the leader observation. |
| `FILE_OPEN` | `openat` or `openat2`, signed `dirfd`, and validity-gated `open_flags`, `mode`, `resolve`, and raw path with `path_truncated`. Phase `attempt`, outcome `unknown`. |
| `NETWORK_CONNECT` | `connect`, family, `fd`, `addr_len`, protocol `unknown`, and validity-gated destination address and host-order port. Phase `attempt`, outcome `unknown`. |
| `CREDENTIAL_CHANGE` | Operation, ordered raw requested ID values with `unchanged` markers, and validity-gated old effective IDs. Phase `attempt`, outcome `unknown`. |

Join an alert reference on `(alert.run_id, evidence.event_id)` to `(event.run_id, event.event_id)`. Run IDs use 16 lowercase hex digits in both streams. Alert IDs add the manager’s decimal sequence after `:`. Use lossless integer readers for event IDs and timestamps. The alert evidence schema represents fork and exit observations with `phase=unknown` and `outcome=unknown`. The event record retains its `observation` phase. Persist events before emitting alerts that reference them. Retain the relevant event and alert archives together when evidence resolution across rotation matters.

## CMake additions for Japtej

Add after defining `monitor_userspace` and `runtime-monitor`. The repository already enables strict C11 and discovers `PkgConfig`. The JSON writer requires json-c 0.15 or newer. The event pipeline test uses Python 3’s standard library.

```cmake
pkg_check_modules(JSONC REQUIRED IMPORTED_TARGET json-c>=0.15)

add_library(monitor_alerts STATIC
    src/alerts/alert_types.c
    src/alerts/alert_manager.c
    src/alerts/alert_formatter.c)
target_include_directories(monitor_alerts PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src/alerts")
target_compile_options(monitor_alerts PRIVATE -Wall -Wextra -Werror -pedantic-errors)

add_library(monitor_logging STATIC
    src/logging/json_writer.c
    src/logging/jsonl_writer.c
    src/logging/alert_logger.c
    src/logging/event_logger.c)
target_include_directories(monitor_logging PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src/logging")
target_link_libraries(monitor_logging PUBLIC monitor_alerts monitor_userspace PRIVATE PkgConfig::JSONC)
target_compile_options(monitor_logging PRIVATE -Wall -Wextra -Werror -pedantic-errors)
target_link_libraries(runtime-monitor PRIVATE monitor_logging)

if(BUILD_TESTING)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_executable(test_alerts tests/unit_tests/test_alerts.c)
    add_executable(test_logging tests/unit_tests/test_logging.c)
    add_executable(test_alert_logging tests/unit_tests/test_alert_logging.c)
    add_executable(test_event_logging tests/unit_tests/test_event_logging.c)
    foreach(test_target IN ITEMS test_alerts test_logging test_alert_logging test_event_logging)
        target_compile_options(${test_target} PRIVATE -Wall -Wextra -Werror -pedantic-errors)
    endforeach()
    target_link_libraries(test_alerts PRIVATE monitor_alerts)
    target_link_libraries(test_logging PRIVATE monitor_logging)
    target_link_libraries(test_alert_logging PRIVATE monitor_logging)
    target_link_libraries(test_event_logging PRIVATE monitor_logging)
    target_link_options(test_logging PRIVATE
        "LINKER:--wrap=write" "LINKER:--wrap=fsync" "LINKER:--wrap=close")
    add_test(NAME alerts COMMAND test_alerts)
    add_test(NAME logging COMMAND test_logging)
    add_test(NAME alert_logging COMMAND test_alert_logging)
    add_test(NAME event_logging COMMAND Python3::Interpreter
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/unit_tests/test_event_logging.py" $<TARGET_FILE:test_event_logging>)
endif()
```

## Verification and outstanding dependencies

Reproduce the standalone event test from the repository root.

```bash
mkdir -p build/event-json-review
cc -std=c11 -Wall -Wextra -Werror -pedantic-errors -Iinclude -Isrc -Isrc/alerts -Isrc/logging \
  $(pkg-config --cflags json-c) src/event_decoder.c src/event_processor.c src/process_tracker.c \
  src/alerts/alert_types.c src/alerts/alert_manager.c src/logging/json_writer.c \
  src/logging/jsonl_writer.c src/logging/alert_logger.c src/logging/event_logger.c \
  tests/unit_tests/test_event_logging.c $(pkg-config --libs json-c) -o build/event-json-review/test_event_logging
python3 tests/unit_tests/test_event_logging.py build/event-json-review/test_event_logging
python3 tests/unit_tests/test_event_logging.py valgrind --vgdb=no --leak-check=full \
  --show-leak-kinds=all --errors-for-leak-kinds=all --track-fds=yes --error-exitcode=99 \
  build/event-json-review/test_event_logging
```

The fixture uses two separate processors with reused event IDs and different run IDs. The reader parses 18 events and two alerts, resolves all ten evidence references, and checks event types, payloads, context, validity and semantics. It also verifies that references survive in-memory history expiry and that duplicate submissions add no JSONL lines.

The documented CMake additions were applied to an isolated copy of the build configuration. GCC 15.2 Debug and Clang 21.1 Release each passed 15 of 15 offline CTests on Linux `7.0.0-44-generic`, with json-c 0.18 and Python 3.14.4. Valgrind 3.26 Memcheck passed the four alert and logging executables in both builds with zero errors, no outstanding heap bytes, and only inherited file descriptors at exit. Tracked and untracked delivery files passed Git whitespace checks. Daemon lifecycle wiring and live acceptance remain pending.

- **Japtej** owns daemon configuration, collection dispatch and lifecycle, the run ID source, CMake registration, normalized event and alert adapter agreement, and the integrated acceptance run with positive and benign controls. The event logger can already consume the current validated processor snapshot.
- **Arihant** owns YAML rule loading and evaluation, correlation, and scoring. The detection result must expose rule identifiers, severity, score, explanation, optional context and the original processor evidence IDs with observed semantics for Japtej’s alert adapter.

Both remote branch heads matched the locally inspectable commit `1702364`, containing only `main/.gitkeep` when checked. The agreed interfaces and detection implementation were unavailable through those branches.
