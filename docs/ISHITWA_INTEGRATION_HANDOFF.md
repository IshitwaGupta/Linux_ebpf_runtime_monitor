# Ishitwa’s Version 1 integration handoff

## Completed modules and APIs

| Files | Public API and role |
| --- | --- |
| `src/alerts/alert_types.c`, `src/alerts/alert_types.h` | `struct mon_alert_details`, `struct mon_dispatched_alert`, `mon_alert_details_valid`, `mon_alert_severity_name`, `mon_alert_observation_name`, and `mon_alert_id_format` define and validate a structured finding and its canonical ID. |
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

## Public-header compatibility review

The relocated telemetry headers are under `include/monitor/`. Consumers include `monitor/event_processor.h` and use the project `include/` directory as the root. The canonical wire ABI and `mon_enriched_event` layout are unchanged.

`monitor/monitor.h` includes the six telemetry and terminal headers, plus `rules.h`, `detector.h`, `logger.h`, and `config.h`. The rules, detector, and daemon configuration headers declare the teammate-side contracts. The logger adapter implements the existing public `mon_logger_config_defaults`, `mon_logger_log_event`, `mon_logger_flush`, `mon_logger_get_stats`, and `mon_logger_close` declarations.

- `src/alerts/finding_adapter.h` and `finding_adapter.c` expose `mon_finding_to_alert_details`. It maps the current public detector result to the payload accepted by the existing alert manager. It keeps the finding's severity and score, deduplicates rule and evidence IDs, resolves optional rule metadata through the caller's lookup, and carries process generation and immediate parent context. The trigger is retained as evidence when absent from the list. A finding that cannot fit the bounded output returns an error. A separately reported ancestor remains distinct from the immediate parent.
- Evidence semantics come from a retained validated event, or from the optional immutable evidence lookup for an expired event. If both are unavailable, the original processor ID is retained with unknown semantics. The daemon can supply wall time separately. The alert manager assigns the delivery ID and monotonic emission timestamp.
- `src/logging/logger_adapter.h` and `logger_adapter.c` implement the compatible public logger defaults, event logging, flush, statistics, and close APIs. The provisional `mon_logger_open_for_run` adds the required run ID. `mon_logger_log_dispatched_alert` accepts the manager's output and checks that its run ID matches. The adapter reuses the JSON builders and JSONL writer, supports independently enabled paths and per-sink flush, and checks owner-only directories and file permissions. It requires a nonzero file cap and mode `0600`. Rotation remains manual. Automatic rotation requests are rejected explicitly.
- CMake registers `monitor_alerts`, `monitor_logging`, the public-header test, and the alert, logging, evidence-linkage and adapter tests. Daemon dispatch and startup remain separate integration work.

```c
int mon_finding_to_alert_details(struct mon_alert_details *out,
                                 const struct mon_alert *finding,
                                 const struct mon_finding_sources *sources);
int mon_logger_open_for_run(struct mon_logger **out,
                            const struct mon_logger_config *config, uint64_t run_id);
int mon_logger_log_dispatched_alert(struct mon_logger *logger,
                                    const struct mon_dispatched_alert *alert);
```

With the provisional logger adapter, call `mon_logger_open_for_run` before BPF attachment with the same run ID passed to the alert manager. Append each accepted snapshot through `mon_logger_log_event` before dispatching any finding that cites it. Map the finding, submit it to the manager, and pass only `MON_ALERT_EMITTED` results to `mon_alert_print` and `mon_logger_log_dispatched_alert`. Keep the logger open through the collector drain, then close it with `mon_logger_close` and report flush or close failures.

### Decisions for Japtej and Arihant

Rename the detector result in `monitor/detector.h` to `mon_detection_finding` and assign detector-specific names to its limits. Use one public `mon_alert` type for the dispatched object. In this review the public declarations retain their original names, and our delivery type is temporarily named `mon_dispatched_alert` so both headers compile together.

Agree on carrying immutable per-evidence observation metadata keyed by original processor event ID so the adapter can preserve it after history expiry. Confirm the trigger is included in the detector's bounded evidence list and that the rule IDs and explanation remain available even when score factors are capped. The proposed owner of user-facing alert cooldown and deduplication is the existing alert manager. Arihant's detector retains correlation and score-factor deduplication.

Agree on the run ID input for public logger open and standalone event formatting. Finalize which dispatched type the public logger and terminal entry points accept and the Version 1 file-cap and rotation policy. The public `mon_logger_open`, `mon_logger_log_alert`, `mon_format_event_json`, `mon_format_alert_json`, and `mon_print_alert` declarations await those decisions. The staged relocation leaves all of Japtej's public declarations intact.

## Verification and outstanding dependencies

Reproduce the standalone event test from the repository root.

```bash
mkdir -p build/event-json-review
cc -std=c11 -Wall -Wextra -Werror -pedantic-errors -Iinclude -Isrc/alerts -Isrc/logging \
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

Use the registered suites for the integrated offline build.

```bash
make test BUILD_DIR=build/interface-integration-default
make test BUILD_DIR=build/interface-integration-release CMAKE_ARGS=-DCMAKE_BUILD_TYPE=Release
```

Both builds passed 17 of 17 offline CTests on x86-64 Ubuntu, kernel `7.0.0-44-generic`, with GCC 15.2, libbpf 1.6.3, and json-c 0.18. The standalone loader test also passed in both builds with injected libbpf failures. Valgrind 3.26 reported zero errors, zero outstanding heap bytes, and only inherited descriptors across nine offline executables per build. The adapter test includes the public umbrella and implementation headers in one translation unit and checks terminal output, matching run and evidence IDs, expired evidence semantics, file permissions, and write counts. Native live acceptance remains pending.

- **Japtej** owns the run ID source, configuration validation, collection dispatch and lifecycle, and native Ubuntu acceptance with a positive fixture and a benign control.
- **Arihant** owns YAML rule loading and evaluation, correlation, and scoring. The detector needs to supply findings containing the original processor evidence IDs and the metadata described above.
