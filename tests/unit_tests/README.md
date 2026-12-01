# Strict C11 unit tests

Run `make test` for the ABI fixtures and offline BPF checks, or run `ctest --test-dir build -R '^event_abi$' --output-on-failure` after building to run only the ABI test.

The ABI test checks the schema version, event IDs, stats indexes, and the wire bytes for a worker-thread fork and an `openat2` record with partial data. The headers assert every field offset and record size when included by either the BPF compiler or the C11 test. Decoder and collector fixtures cover all seven types, malformed records, an unaligned input, independent callback storage, PID filtering, terminal escaping and rejection counters.

`process_tracker` covers fork ancestry, incomplete identities and parent observations, delayed exec and exit, PID reuse, worker-thread activity, idle expiry and capacity eviction. `event_processor` covers stable history IDs, owned snapshots, overwrite behavior, delayed enrichment, expiry independent of history, and collector integration before the display filter.

The telemetry regression cases exercise contradictory process identities, inappropriate validity flags, partial records, relative and escaped paths, empty versus unreadable paths, truncation, IPv4 and IPv6 display with host-order ports, all six credential operations, and processing versus output errors. The processor test confirms that a rejected fork populates neither history nor tracker state. Assertions remain enabled in Release builds.

### Loader failure fixtures

The `loader_failures` CTest opens the real linked ELF and replaces libbpf load, configuration updates, attach and link destruction at link time. It covers required-only retry, a failed retry, immediate permission and process-only failures, configuration failure, optional attachment skips, and reverse-order rollback. It requires a linker that supports `--wrap`.

```bash
build_dir=build/telemetry-review
cmake -S . -B "$build_dir" -DCMAKE_BUILD_TYPE=
cmake --build "$build_dir" --parallel 4
ctest --test-dir "$build_dir" -R '^loader_failures$' --output-on-failure
```

For Release, use a separate build directory and `-DCMAKE_BUILD_TYPE=Release`. The injected error messages are expected. The fixture mocks BPF load and attachment. For Memcheck, run `valgrind --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=all --error-exitcode=99 "$build_dir/test_loader_failures" "$build_dir/bpf/monitor.bpf.o"`.
