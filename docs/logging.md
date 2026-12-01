# Persistent JSONL logging

Use `mon_json_record_create` to start a record with a positive `schema_version`. The JSON schema version is independent of the BPF wire schema version. Add named scalar values through the `mon_json_add_*` functions. Keys must be UTF-8 and unique within a record. The text API checks UTF-8 and accepts a byte length, including embedded NUL. The bytes API writes reversible lowercase hex for opaque input, including non-UTF-8 Linux path bytes. Future mappings should give opaque fields explicit encoding names such as `path_hex`. json-c performs JSON escaping and compact serialization. The returned serialization belongs to the record. Destroy the record after the caller has finished using it.

## Event and alert outputs

Provision `logs/` with mode `0700` and ownership matching the daemon's effective user. Call `mon_log_outputs_open` with `MON_LOG_DIRECTORY` and a per-file byte cap. It opens `logs/events.jsonl` and `logs/alerts.jsonl` and syncs the directory entries. Pass schema-versioned records to `mon_log_event` and `mon_log_alert` respectively. Open returns a handle only after both streams are ready. A failed open can leave an empty file from partial initialization, but releases acquired descriptors and locks. `mon_jsonl_open` remains available for callers that configure individual paths.

The paired API checks directory ownership and permissions and opens the files relative to the checked directory descriptor. The logger creates files with mode `0600` subject to umask. It refuses final-component file symlinks, hard-linked files, non-regular files, files owned by another account, and existing files with group or other permissions. One handle at a time is allowed per file using an advisory lock. Keep the directory and its ancestors under administrator control. The API assumes local storage and cooperating writers. Serialize calls on a handle.

Pass a maximum file size to `mon_jsonl_open`. Each successful append writes an object and one newline, with a 64 KiB limit including the newline. The writer preserves existing lines and refuses to continue a file whose final line lacks a newline. Existing lines are assumed to come from a trusted writer. A failed short append is rolled back to the previous size when possible. If rollback fails, that handle refuses further appends. A crash can still leave an incomplete tail. Preserve that file separately and inspect it before restarting with an empty log.

`mon_log_outputs_flush` syncs both files. Call it at the application's durability boundary. `mon_log_outputs_close` flushes and closes both files and clears the caller's handle, including after an error. Each operation attempts both streams and returns the first negative errno. A successful append alone gives no power-loss guarantee. Provision the log directory before starting the daemon and keep it in place across restarts.

## Rotation and retention

Use a deployment-defined cap for each active file, for example 16 MiB. When an append would cross a stream's cap, it returns `-EFBIG` and leaves the file intact. Rotation is manual for the prototype. Stop the daemon so both handles are closed, rename each full file to a single owner-only archive in the same directory, and restart. Keep at most one archive per stream by expiring the previous archive before rotation. Surface errors to the operator and retain the unwritten record only according to the application's bounded retry policy. With two streams, two active files and two archives at 16 MiB each cap normal retained data at 64 MiB.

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

Link `runtime-monitor` against `monitor_logging`. Open the sinks at startup before BPF attachment. Build the event and alert records from the agreed normalized event and structured alert interfaces, and document each format's version and field mappings. Preserve field validity and attempt/outcome semantics. Report append errors through the daemon's output diagnostics and close the sinks after the final collector drain, propagating flush and close errors. The existing wire schema and `mon_enriched_event` wrapper are present. The agreed normalized event and structured alert headers are pending, so the sinks currently accept caller-built records and the daemon has yet to write either stream.
