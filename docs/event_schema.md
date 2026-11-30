# Event wire schema

The canonical definitions are [event.h](../include/shared/event.h) and [event_types.h](../include/shared/event_types.h). **Schema version 2** identifies this wire format. **Product Version 1** remains an observational monitor. Schema 2 changes the process generation, validity flags, fork and file payload layouts, and statistics array bound relative to the draft schema. Milestone 2 adds event ID 4 without changing existing records. Older consumers encountering ID 4 should reject the record as unknown.

## Record and identity contract

Records begin with a 64-byte header. It includes the schema version, event ID, total record size, monotonic capture timestamp in nanoseconds, process start time in nanoseconds, host TGID/TID, current real-parent TGID, real UID/GID in the initial user namespace, validity flags and a 16-byte task name. Capture time comes from `bpf_ktime_get_ns()`. Scalars are host-endian and endpoint addresses are network-order bytes. Explicit padding is reserved. The producer zeroes the record before filling it.

Use `(pid, start_time_ns)` as a boot-scoped process key only when `MON_FLAG_START_TIME_VALID` is set. The producer reads the thread-group leader's `task_struct.start_time`, so regular worker-thread activity uses the process generation. Linux preserves that birth time across a non-leader exec. A missing generation must remain unknown. Do not use a bare PID to join historical events across reuse. Persistent data spanning boots needs a boot identifier from user space. `ppid` is a snapshot of a numeric relationship, so historical parent linking requires corroboration from the tracker. `comm` is a task name. [Linux exec implementation](https://github.com/torvalds/linux/blob/master/fs/exec.c)

`MON_FLAG_READ_FAILED` is a summary. Evaluate the relevant validity flag before interpreting a captured field. A failed field can contain zero, so zero alone cannot express absence. `PATH_VALID` applies to the exec filename or open pathname. A string length excludes the terminating NUL. A capture of 255 bytes is conservatively marked `PATH_TRUNCATED`, since the helper also returns the buffer limit when the path is exactly that long. Unavailable paths carry no usable bytes. These paths are raw snapshots and require additional context for interpretation.

## Event payloads

| ID | Record | Bytes | Meaning and validity |
| --- | --- | ---: | --- |
| 1 | `PROCESS_EXEC` | 328 | Successful image replacement from `sched_process_exec`, with pre-exec TID and optional raw filename. |
| 2 | `PROCESS_FORK` | 96 | Process creation from `sched_process_fork`, with creator TGID/TID and a child TGID. The creator is also the header subject. `CHILD_ID_VALID` covers the child identity including TID and generation. `CHILD_PPID_VALID` independently covers the child's real-parent TGID, which can differ from the creator. Thread creation within the same TGID is filtered. |
| 3 | `PROCESS_EXIT` | 72 | Exit of the group leader task. `EXIT_CODE_VALID` covers the raw wait-status value. An exit during non-leader exec or while other threads remain is possible. The tracker should treat this as an advisory lifecycle event and avoid deleting the whole generation based on it alone. The producer consumes only the first tracepoint argument so it can build against both scheduler prototype shapes. |
| 4 | `PROCESS_EXEC_ATTEMPT` | 328 | `tp_btf/sys_enter` filtered to native `execve`, including failed calls. Compat exec and `execveat` attempts are outside this hook's coverage. The header describes the calling task before image replacement. The path length is at byte 64 and the optional raw path is at byte 72. No arguments, environment, or syscall result are collected. |
| 10 | `FILE_OPEN` | 360 | `openat` or `openat2` attempt, with dirfd, raw path, and 64-bit flags, mode and resolve values. Each has its own validity flag. `resolve` is available only with `openat2`. Its fields are bounded by the declared `open_how` size. Interpret mode when applicable to `O_CREAT` or `O_TMPFILE`. Result validity is reserved. Relative paths, symlinks and legacy syscalls limit coverage. |
| 20 | `NETWORK_CONNECT` | 96 | IPv4 or IPv6 connect attempt, with family, fd, caller length and attempt semantics. With `ENDPOINT_VALID`, the destination port is host-order and the 16-byte field holds the four IPv4 bytes or all 16 IPv6 bytes. A short read, failed read or inconsistent family snapshot leaves the endpoint unavailable. Transport protocol, IPv6 scope, source address, and connection outcome are unavailable. |
| 30 | `CREDENTIAL_CHANGE` | 96 | UID/GID syscall-entry request, with operation and argument count. For re/res operations, `0xffffffff` means unchanged. `OLD_IDS_VALID` covers the pair of pre-call effective IDs. The event describes a request, even if the syscall later fails. |

Native `openat` uses `raw_tp/sys_enter` in place of the proposal's named `sys_enter_openat`. It filters by native syscall number and ABI, reads the syscall registers with CO-RE, and copies the pathname with a bounded user-memory helper. The path can be relative to the supplied dirfd, truncated or unavailable. The record reports an attempt with unknown outcome. Compat `openat` and legacy `open` and `creat` are outside coverage. `openat2` uses its named syscall tracepoint. The raw hook has been verified on x86-64 Ubuntu Linux `7.0.0-44-generic`. Other kernel versions and AArch64 remain unverified.

The decoder checks the callback's length before reading the header, validates the version, type and exact size before copying the payload, and rejects invalid strings and payload combinations. It copies records out of the callback buffer and counts rejection reasons. The monitor treats exec attempts and image replacements as distinct records. It does not pair them, and it covers `execveat` only when a successful image replacement reaches the scheduler hook.

The original proposal calls for the named per-syscall `sys_enter_execve` tracepoint. This build attaches the generic typed raw `tp_btf/sys_enter` tracepoint, then filters its syscall number and ABI to native `execve`. The mechanism produces an entry observation with unknown outcome. The separate `sched_process_exec` record means the image was replaced.

## Shared maps and counters

| Map | Shape |
| --- | --- |
| `mon_events` | 4 MiB ring buffer used by every linked program |
| `mon_stats_map` | Per-CPU array indexed by event ID, with 40 slots and five 64-bit counters per slot |
| `mon_config_map` | One configuration entry. Key zero selects the host TGID to self-filter. Zero disables self-filtering. |

`SEEN` counts reservation attempts after early filtering. `SUBMITTED` counts completed submissions, and `DROPPED` counts failed reservations. `READ_FAILED` counts once per submitted record with the flag, plus failed pre-reservation reads of the address family, fork child TGID or native `openat` registers. `UNSUPPORTED` counts connect attempts rejected before reservation for a short family field or unsupported family. Report these scopes independently and sum per-CPU counts in the future collector. Ring visibility follows reservation order. Since record timestamps are filled after reservation, consumers must tolerate out-of-order timestamps. [Linux ring-buffer documentation](https://docs.kernel.org/bpf/ringbuf.html)
