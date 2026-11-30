# Strict C11 unit tests

Run `make test` for the ABI fixtures and offline BPF checks, or run `ctest --test-dir build -R '^event_abi$' --output-on-failure` after building to run only the ABI test.

The ABI test checks the schema version, event IDs, stats indexes, and the wire bytes for a worker-thread fork and an `openat2` record with partial data. The headers assert every field offset and record size when included by either the BPF compiler or the C11 test. Decoder and collector fixtures cover all seven types, malformed records, an unaligned input, independent callback storage, PID filtering, terminal escaping and rejection counters.

`process_tracker` covers fork ancestry, incomplete identities and parent observations, delayed exec and exit, PID reuse, worker-thread activity, idle expiry and capacity eviction. `event_processor` covers stable history IDs, owned snapshots, overwrite behavior, delayed enrichment, expiry independent of history, and collector integration before the display filter.
