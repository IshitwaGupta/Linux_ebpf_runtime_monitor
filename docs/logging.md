# Persistent JSONL logging

Use `mon_json_record_create` to start a record with a positive `schema_version`. The JSON schema version is independent of the BPF wire schema version. Add named scalar values, child objects, or arrays of objects through the `mon_json_add_*` functions. Object builders receive a borrowed child and return zero or a negative errno. They must finish using the child before returning. A failed builder leaves the enclosing field absent. Keys must be UTF-8 and unique within a record. The text API checks UTF-8 and accepts a byte length, including embedded NUL. The bytes API writes reversible lowercase hex for opaque input, including non-UTF-8 Linux path bytes. Give opaque fields explicit encoding names such as `path_hex`. json-c performs JSON escaping and compact serialization. The returned serialization belongs to the record. Destroy the record after the caller has finished using it.

## Event and alert outputs

Provision `logs/` with mode `0700` and ownership matching the daemon's effective user. Call `mon_log_outputs_open` with `MON_LOG_DIRECTORY` and a per-file byte cap. It opens `logs/events.jsonl` and `logs/alerts.jsonl` and syncs the directory entries. Pass schema-versioned records to `mon_log_event` and `mon_log_alert` respectively. Open returns a handle only after both streams are ready. A failed open can leave an empty file from partial initialization, but releases acquired descriptors and locks. `mon_jsonl_open` remains available for callers that configure individual paths.

The paired API checks directory ownership and permissions and opens the files relative to the checked directory descriptor. The logger creates files with mode `0600` subject to umask. It refuses final-component file symlinks, hard-linked files, non-regular files, files owned by another account, and existing files with group or other permissions. One handle at a time is allowed per file using an advisory lock. Keep the directory and its ancestors under administrator control. The API assumes local storage and cooperating writers. Serialize calls on a handle.

Pass a maximum file size to `mon_jsonl_open`. Each successful append writes an object and one newline, with a 64 KiB limit including the newline. The writer preserves existing lines and refuses to continue a file whose final line lacks a newline. Existing lines are assumed to come from a trusted writer. A failed short append is rolled back to the previous size when possible. If rollback fails, that handle refuses further appends. A crash can still leave an incomplete tail. Preserve that file separately and inspect it before restarting with an empty log.

`mon_log_outputs_flush` syncs both files. Call it at the application's durability boundary. `mon_log_outputs_close` flushes and closes both files and clears the caller's handle, including after an error. Each operation attempts both streams and returns the first negative errno. A successful append alone gives no power-loss guarantee. Provision the log directory before starting the daemon and keep it in place across restarts.

## Rotation and retention

Use a deployment-defined cap for each active file, for example 16 MiB. When an append would cross a stream's cap, it returns `-EFBIG` and leaves the file intact. Rotation is manual for the prototype. Stop the daemon so both handles are closed, rename each full file to a single owner-only archive in the same directory, and restart. Keep at most one archive per stream by expiring the previous archive before rotation. Surface errors to the operator and retain the unwritten record only according to the application's bounded retry policy. With two streams, two active files and two archives at 16 MiB each cap normal retained data at 64 MiB.

## Structured alert records

`src/logging/alert_logger.h` provides `mon_alert_to_json` for callers that need a JSON record and `mon_log_structured_alert` for a direct append to `alerts.jsonl`. Dispatch only the output of `MON_ALERT_EMITTED`. Duplicate and capacity results leave the alert output buffer untouched. The caller owns records returned by `mon_alert_to_json` and must destroy them. `mon_log_structured_alert` releases its temporary record and propagates serialization and append errors.

| Field | Alert schema version 1 |
| --- | --- |
| `schema_version`, `alert_id`, `run_id` | Version `1`, canonical alert ID (`16 lowercase hex digits:decimal sequence`, identical to terminal output), and its 16-character run ID prefix. |
| `emitted_monotonic_ns`, `wall_time_unix_ns` | Monotonic emission timestamp and optional Unix wall time in nanoseconds. Missing wall time is `null`. |
| `severity`, `score`, `explanation` | Uppercase severity and unsigned score supplied by the detector, plus the detection explanation. |
| `rules` | Array of rule objects with `id` and optional `name` and `description`. |
| `process` | `null` or an object with host `tgid`, optional `start_ns`, `comm`, `executable`, and `parent`. The parent object has `tgid` and optional `start_ns`. Start times are in monotonic nanoseconds. |
| `evidence` | Array of objects with `event_id`, `phase` (`attempt`, `outcome`, or `unknown`), and `outcome` (`success`, `failure`, or `unknown`). An attempt always has an unknown outcome. The enclosing `run_id` scopes each evidence ID. |

For non-UTF-8 text, the corresponding `<field>_hex` key carries the original bytes in lowercase hex. Use a lossless integer reader for timestamps and event IDs.

## Structured event records

`src/logging/event_logger.h` exposes `mon_event_to_json` and `mon_log_structured_event`. Both take the processor's `mon_enriched_event` snapshot and the daemon's nonzero run ID. Use the same run ID for the alert manager. The snapshot already contains the original processor-issued event ID, validated record, and process context. The [integration handoff](ISHITWA_INTEGRATION_HANDOFF.md) documents event schema version 1 and the evidence join.

## Standalone tests

```bash
mkdir -p build/logging-review
cc -std=c11 -Wall -Wextra -Werror -pedantic-errors -Isrc/logging \
  $(pkg-config --cflags json-c) src/logging/json_writer.c src/logging/jsonl_writer.c \
  tests/unit_tests/test_logging.c -Wl,--wrap=write,--wrap=fsync,--wrap=close \
  $(pkg-config --libs json-c) -o build/logging-review/test_logging
build/logging-review/test_logging
valgrind --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=all --track-fds=yes \
  --error-exitcode=99 build/logging-review/test_logging
```

The test exits zero on success. It uses synthetic records and private temporary directories. It compares persisted event and alert lines byte-for-byte with expected JSON, checks file separation and append across reopen, and verifies that partial initialization releases the first stream lock. The linker wrappers inject an interrupted write, a partial write followed by disk-full, and failed flush and close calls. The test also checks file preservation, permissions, path exclusions, and size limits.

Build and run the combined alert pipeline test from the repository root.

```bash
cc -std=c11 -Wall -Wextra -Werror -pedantic-errors -Isrc/alerts -Isrc/logging \
  $(pkg-config --cflags json-c) src/alerts/alert_types.c src/alerts/alert_manager.c \
  src/alerts/alert_formatter.c src/logging/json_writer.c src/logging/jsonl_writer.c \
  src/logging/alert_logger.c tests/unit_tests/test_alert_logging.c \
  $(pkg-config --libs json-c) -o build/logging-review/test_alert_logging
build/logging-review/test_alert_logging
valgrind --vgdb=no --leak-check=full --show-leak-kinds=all \
  --errors-for-leak-kinds=all --track-fds=yes --error-exitcode=99 \
  build/logging-review/test_alert_logging
```

The test uses synthetic findings and checks the full JSONL records and matching terminal IDs. Nine duplicate submissions and one capacity-throttled submission produce zero additional terminal or JSONL lines. It also checks invalid alert IDs and append errors.

## CMake handoff for Japtej

Add the dependency and library after `find_package(PkgConfig REQUIRED)`. Use json-c 0.15 or newer with the required 64-bit integer and length-aware serialization APIs.

```cmake
pkg_check_modules(JSONC REQUIRED IMPORTED_TARGET json-c>=0.15)
add_library(monitor_logging STATIC
    src/logging/json_writer.c
    src/logging/jsonl_writer.c
)
target_include_directories(monitor_logging PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/src/logging")
target_link_libraries(monitor_logging PRIVATE PkgConfig::JSONC)
target_compile_options(monitor_logging PRIVATE -Wall -Wextra -Werror -pedantic-errors)
```

Add the following inside `if(BUILD_TESTING)`.

```cmake
add_executable(test_logging tests/unit_tests/test_logging.c)
target_link_libraries(test_logging PRIVATE monitor_logging)
target_compile_options(test_logging PRIVATE -Wall -Wextra -Werror -pedantic-errors)
target_link_options(test_logging PRIVATE
    "LINKER:--wrap=write" "LINKER:--wrap=fsync" "LINKER:--wrap=close")
add_test(NAME logging COMMAND test_logging)
```

After defining both `monitor_logging` and `monitor_alerts`, wire the adapter and its test.

```cmake
target_sources(monitor_logging PRIVATE src/logging/alert_logger.c)
target_link_libraries(monitor_logging PUBLIC monitor_alerts)
if(BUILD_TESTING)
    add_executable(test_alert_logging tests/unit_tests/test_alert_logging.c)
    target_link_libraries(test_alert_logging PRIVATE monitor_logging)
    target_compile_options(test_alert_logging PRIVATE -Wall -Wextra -Werror -pedantic-errors)
    add_test(NAME alert_logging COMMAND test_alert_logging)
endif()
```

The [integration handoff](ISHITWA_INTEGRATION_HANDOFF.md) provides the complete CMake additions including the event adapter, the lifecycle wiring, and the outstanding detection dependencies.
