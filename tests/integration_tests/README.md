# Integration tests

The standalone filesystem and network scripts generate manual telemetry. Use the bounded live smoke test described in the [setup instructions](../../docs/setup.md#live-collection) to check decoded records and shutdown after obtaining approval for BPF load and attachment.

The smoke test verifies process activity first, then filesystem, loopback, and the credential request if the kernel supports its hook. It uses an unprivileged fixture process and keeps its output in a private ignored build directory.

## Verified run

The manually authenticated smoke test passed on x86-64 Ubuntu Linux 7.0.0-44-generic on 30 November 2026.

| Scope | Hooks attached | Decoded | Emitted for fixture | Filtered |
| --- | ---: | ---: | ---: | ---: |
| Process | 4 | 248 | 5 | 243 |
| All events | 13 | 1226 | 7 | 1219 |

Both monitors and workloads exited zero. There were zero ring drops, malformed records and output errors in both captures. Process assertions verified the missing-executable attempt, fork, successful image replacement and leader exit. The all-events assertions verified the fixture open, IPv4 loopback destination and unchanged-ID credential request. Open, connect and credential records report an unknown syscall outcome.

The process attempt uses the generic typed syscall-entry hook filtered to native execve. The [event schema](../../docs/event_schema.md) explains how this differs from the named per-syscall tracepoint in the proposal. Attachment counts indicate hook availability on the tested kernel. Targeted live samples cover openat, IPv4 connect and setresuid. See the [roadmap results](../../docs/implementation_plan.md#milestone-2-results) for remaining coverage.
