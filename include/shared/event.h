#ifndef MON_SHARED_EVENT_H
#define MON_SHARED_EVENT_H

/*
 * event.h - canonical wire structures. Shared by BPF C and C11 user space.
 *
 * Every record in the ring buffer starts with struct mon_event_header and is
 * exactly `header.event_size` bytes. The decoder checks schema_version,
 * event_type and event_size BEFORE touching any payload field.
 *
 * Layout rules:
 *   - fixed-width integers only, naturally aligned, explicit padding,
 *     no implicit holes (enforced by the static asserts at the bottom).
 *   - strings are fixed buffers + explicit length; truncation is flagged in
 *     header.flags, never silent.
 *   - all structs are multiples of 8 bytes.
 *   - scalar integers use host byte order. IP address bytes use network order.
 */

#include "event_types.h"

/*
 * Fixed-width types come from the compiler's predefined macros, not from
 * <stdint.h> or vmlinux.h, so this header has no include-order dependency and
 * means the same thing in BPF C (clang -target bpf) and C11.
 */
typedef __UINT8_TYPE__  mon_u8;
typedef __UINT16_TYPE__ mon_u16;
typedef __UINT32_TYPE__ mon_u32;
typedef __UINT64_TYPE__ mon_u64;
typedef __INT32_TYPE__  mon_s32;

#ifdef __cplusplus
#define MON_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#define MON_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

/* ========================================================================= */
/* Common header - 64 bytes, first member of every event                      */
/* ========================================================================= */
struct mon_event_header {
	mon_u16 schema_version;   /* MON_SCHEMA_VERSION                                   */
	mon_u16 event_type;       /* enum mon_event_type                                  */
	mon_u32 event_size;       /* total record size in bytes, header included          */
	mon_u64 timestamp_ns;     /* bpf_ktime_get_ns(): CLOCK_MONOTONIC (not wall clock, */
	                          /* excludes suspend)                                    */
	mon_u64 start_time_ns;    /* group leader start time, CLOCK_MONOTONIC.
	                          * Use with pid only when START_TIME_VALID is set. */
	mon_u32 pid;              /* host thread-group ID */
	mon_u32 tid;              /* host thread ID */
	mon_u32 ppid;             /* tgid of real_parent at event time                    */
	mon_u32 uid;              /* REAL uid  (init user namespace)                      */
	mon_u32 gid;              /* REAL gid  (init user namespace)                      */
	mon_u32 flags;            /* MON_FLAG_*                                           */
	char    comm[MON_TASK_COMM_LEN]; /* task name, NOT an executable path             */
};

/* ========================================================================= */
/* Process events                                                            */
/* ========================================================================= */

/* sched_process_exec. header.* describes the process AFTER exec (new comm).  */
struct mon_process_exec_event {
	struct mon_event_header hdr;
	mon_u32 old_pid;          /* tid before exec (differs from tid if a non-leader */
	                          /* thread called execve)                             */
	mon_u16 filename_len;     /* strlen of filename, excluding NUL                 */
	mon_u16 _pad0;
	char    filename[MON_MAX_PATH_LEN]; /* path as passed to execve: may be        */
	                          /* relative or a script path. NOT canonicalised.     */
};

/* Native execve entry. Header describes the calling task before image replacement. */
struct mon_process_exec_attempt_event {
	struct mon_event_header hdr;
	mon_u16 path_len;
	mon_u16 _pad0;
	mon_u32 _pad1;
	char path[MON_MAX_PATH_LEN];
};

/* sched_process_fork. Thread creation (CLONE_THREAD) is NOT emitted.          */
/* header.* describes the creator (current task at fork time).                  */
struct mon_process_fork_event {
	struct mon_event_header hdr;
	mon_u32 creator_tgid;
	mon_u32 creator_tid;
	mon_u32 child_tgid;
	mon_u32 child_tid;
	mon_u64 child_start_time_ns;
	mon_u32 child_ppid;       /* child's real_parent TGID at the hook */
	mon_u32 _pad0;
};

/* sched_process_exit. Emitted only when the exiting task is the thread-group  */
/* leader (tid == pid). Leader exit does not prove group death.                   */
struct mon_process_exit_event {
	struct mon_event_header hdr;
	mon_s32 exit_code;        /* task->exit_code: wait-status encoding           */
	                          /* (code << 8) | signal. Raw, not decoded.         */
	mon_u32 _pad0;
};

/* ========================================================================= */
/* Filesystem events                                                         */
/* ========================================================================= */

/* sys_enter_openat / sys_enter_openat2. ENTRY hook => an ATTEMPT. The file     */
/* may not exist or the open may fail. `result` is reserved for a later exit    */
/* hook and is only valid if MON_FLAG_RESULT_VALID is set.       */
struct mon_file_open_event {
	struct mon_event_header hdr;
	mon_u64 open_flags;       /* O_* flags or raw open_how.flags */
	mon_u64 mode;             /* raw mode, meaningful for O_CREAT or O_TMPFILE */
	mon_u64 resolve;          /* open_how.resolve (openat2 only) */
	mon_s32 dfd;              /* directory fd (AT_FDCWD == -100) */
	mon_s32 result;           /* reserved, see above                              */
	mon_u16 path_len;         /* strlen of path, excluding NUL                    */
	mon_u8  syscall_kind;     /* MON_FILE_SYSCALL_*                               */
	mon_u8  _pad0;
	mon_u32 _pad1;
	char    path[MON_MAX_PATH_LEN]; /* exactly what user space passed. Possibly   */
	                          /* relative to dfd, not resolved/canonical.         */
};

/* ========================================================================= */
/* Network events                                                            */
/* ========================================================================= */

/* sys_enter_connect for AF_INET / AF_INET6 only (AF_UNIX etc. are counted as   */
/* "unsupported", not emitted). ENTRY hook => an ATTEMPT, not a connection.    */
struct mon_net_connect_event {
	struct mon_event_header hdr;
	mon_u16 family;           /* MON_AF_INET / MON_AF_INET6                       */
	mon_u16 protocol;         /* MON_PROTO_UNKNOWN in v1                          */
	mon_u16 dst_port;         /* host byte order                                  */
	mon_u8  semantics;        /* MON_NET_SEM_*                                    */
	mon_u8  _pad0;
	mon_s32 fd;               /* socket fd passed to connect()                    */
	mon_u32 addr_len;         /* addrlen argument as passed by the caller         */
	mon_u8  dst_addr[16];     /* IPv4: first 4 bytes. IPv6: all 16. Network order */
	                          /* bytes, i.e. as they appear on the wire.          */
	                          /* Source address is unknown at connect() entry.    */
};

/* ========================================================================= */
/* Credential events                                                         */
/* ========================================================================= */

/* sys_enter_set{uid,gid,reuid,regid,resuid,resgid}. ENTRY hook => a REQUEST.   */
/* The kernel may reject it. `requested[]` are the raw syscall args; 0xFFFFFFFF */
/* means "leave unchanged" for the re/res variants. old_euid/old_egid are the   */
/* effective IDs at request time when OLD_IDS_VALID is set. hdr.uid/gid are real IDs.      */
struct mon_cred_change_event {
	struct mon_event_header hdr;
	mon_u32 operation;        /* MON_CRED_OP_*                                    */
	mon_u32 nargs;            /* number of valid entries in requested[]           */
	mon_u32 requested[3];
	mon_u32 old_euid;
	mon_u32 old_egid;
	mon_u32 _pad0;
};

/* ========================================================================= */
/* Kernel-side maps (value layouts shared with user space)                   */
/* ========================================================================= */

/* PERCPU_ARRAY value, indexed by event type. User space sums across CPUs.   */
struct mon_stats {
	mon_u64 c[MON_STAT_MAX];  /* indexed by enum mon_stat_idx                     */
};

/* ARRAY value, key 0. Written by the loader before programs are attached.    */
struct mon_config {
	mon_u32 monitor_tgid;     /* events from this tgid are dropped in-kernel      */
	                          /* (stops the monitor observing itself). 0 = off.   */
	mon_u32 reserved;
};

/* ========================================================================= */
/* Compile-time layout checks. If one fires, you changed the ABI.            */
/* ========================================================================= */
#define MON_ASSERT_OFFSET(t, m, n) \
	MON_STATIC_ASSERT(__builtin_offsetof(struct t, m) == (n), #t "." #m " offset")

MON_STATIC_ASSERT(sizeof(struct mon_event_header) == 64, "mon_event_header size");
MON_ASSERT_OFFSET(mon_event_header, schema_version, 0);
MON_ASSERT_OFFSET(mon_event_header, event_type, 2);
MON_ASSERT_OFFSET(mon_event_header, event_size, 4);
MON_ASSERT_OFFSET(mon_event_header, timestamp_ns, 8);
MON_ASSERT_OFFSET(mon_event_header, start_time_ns, 16);
MON_ASSERT_OFFSET(mon_event_header, pid, 24);
MON_ASSERT_OFFSET(mon_event_header, tid, 28);
MON_ASSERT_OFFSET(mon_event_header, ppid, 32);
MON_ASSERT_OFFSET(mon_event_header, uid, 36);
MON_ASSERT_OFFSET(mon_event_header, gid, 40);
MON_ASSERT_OFFSET(mon_event_header, flags, 44);
MON_ASSERT_OFFSET(mon_event_header, comm, 48);

MON_STATIC_ASSERT(sizeof(struct mon_process_exec_event) == 328, "mon_process_exec_event size");
MON_ASSERT_OFFSET(mon_process_exec_event, hdr, 0);
MON_ASSERT_OFFSET(mon_process_exec_event, old_pid, 64);
MON_ASSERT_OFFSET(mon_process_exec_event, filename_len, 68);
MON_ASSERT_OFFSET(mon_process_exec_event, _pad0, 70);
MON_ASSERT_OFFSET(mon_process_exec_event, filename, 72);

MON_STATIC_ASSERT(sizeof(struct mon_process_exec_attempt_event) == 328, "mon_process_exec_attempt_event size");
MON_ASSERT_OFFSET(mon_process_exec_attempt_event, hdr, 0);
MON_ASSERT_OFFSET(mon_process_exec_attempt_event, path_len, 64);
MON_ASSERT_OFFSET(mon_process_exec_attempt_event, _pad0, 66);
MON_ASSERT_OFFSET(mon_process_exec_attempt_event, _pad1, 68);
MON_ASSERT_OFFSET(mon_process_exec_attempt_event, path, 72);

MON_STATIC_ASSERT(sizeof(struct mon_process_fork_event) == 96, "mon_process_fork_event size");
MON_ASSERT_OFFSET(mon_process_fork_event, hdr, 0);
MON_ASSERT_OFFSET(mon_process_fork_event, creator_tgid, 64);
MON_ASSERT_OFFSET(mon_process_fork_event, creator_tid, 68);
MON_ASSERT_OFFSET(mon_process_fork_event, child_tgid, 72);
MON_ASSERT_OFFSET(mon_process_fork_event, child_tid, 76);
MON_ASSERT_OFFSET(mon_process_fork_event, child_start_time_ns, 80);
MON_ASSERT_OFFSET(mon_process_fork_event, child_ppid, 88);
MON_ASSERT_OFFSET(mon_process_fork_event, _pad0, 92);

MON_STATIC_ASSERT(sizeof(struct mon_process_exit_event) == 72, "mon_process_exit_event size");
MON_ASSERT_OFFSET(mon_process_exit_event, hdr, 0);
MON_ASSERT_OFFSET(mon_process_exit_event, exit_code, 64);
MON_ASSERT_OFFSET(mon_process_exit_event, _pad0, 68);

MON_STATIC_ASSERT(sizeof(struct mon_file_open_event) == 360, "mon_file_open_event size");
MON_ASSERT_OFFSET(mon_file_open_event, hdr, 0);
MON_ASSERT_OFFSET(mon_file_open_event, open_flags, 64);
MON_ASSERT_OFFSET(mon_file_open_event, mode, 72);
MON_ASSERT_OFFSET(mon_file_open_event, resolve, 80);
MON_ASSERT_OFFSET(mon_file_open_event, dfd, 88);
MON_ASSERT_OFFSET(mon_file_open_event, result, 92);
MON_ASSERT_OFFSET(mon_file_open_event, path_len, 96);
MON_ASSERT_OFFSET(mon_file_open_event, syscall_kind, 98);
MON_ASSERT_OFFSET(mon_file_open_event, _pad0, 99);
MON_ASSERT_OFFSET(mon_file_open_event, _pad1, 100);
MON_ASSERT_OFFSET(mon_file_open_event, path, 104);

MON_STATIC_ASSERT(sizeof(struct mon_net_connect_event) == 96, "mon_net_connect_event size");
MON_ASSERT_OFFSET(mon_net_connect_event, hdr, 0);
MON_ASSERT_OFFSET(mon_net_connect_event, family, 64);
MON_ASSERT_OFFSET(mon_net_connect_event, protocol, 66);
MON_ASSERT_OFFSET(mon_net_connect_event, dst_port, 68);
MON_ASSERT_OFFSET(mon_net_connect_event, semantics, 70);
MON_ASSERT_OFFSET(mon_net_connect_event, _pad0, 71);
MON_ASSERT_OFFSET(mon_net_connect_event, fd, 72);
MON_ASSERT_OFFSET(mon_net_connect_event, addr_len, 76);
MON_ASSERT_OFFSET(mon_net_connect_event, dst_addr, 80);

MON_STATIC_ASSERT(sizeof(struct mon_cred_change_event) == 96, "mon_cred_change_event size");
MON_ASSERT_OFFSET(mon_cred_change_event, hdr, 0);
MON_ASSERT_OFFSET(mon_cred_change_event, operation, 64);
MON_ASSERT_OFFSET(mon_cred_change_event, nargs, 68);
MON_ASSERT_OFFSET(mon_cred_change_event, requested, 72);
MON_ASSERT_OFFSET(mon_cred_change_event, old_euid, 84);
MON_ASSERT_OFFSET(mon_cred_change_event, old_egid, 88);
MON_ASSERT_OFFSET(mon_cred_change_event, _pad0, 92);

MON_STATIC_ASSERT(sizeof(struct mon_stats) == 8 * MON_STAT_MAX, "mon_stats size");
MON_ASSERT_OFFSET(mon_stats, c, 0);

MON_STATIC_ASSERT(sizeof(struct mon_config) == 8, "mon_config size");
MON_ASSERT_OFFSET(mon_config, monitor_tgid, 0);
MON_ASSERT_OFFSET(mon_config, reserved, 4);

/* Every event record must fit the decoder's limit. One line per event type:
 * a new event struct is not complete until it is listed here. */
#define MON_ASSERT_EVENT_FITS(t) \
	MON_STATIC_ASSERT(sizeof(struct t) <= MON_MAX_EVENT_SIZE, #t " exceeds MON_MAX_EVENT_SIZE")

MON_ASSERT_EVENT_FITS(mon_process_exec_event);
MON_ASSERT_EVENT_FITS(mon_process_exec_attempt_event);
MON_ASSERT_EVENT_FITS(mon_process_fork_event);
MON_ASSERT_EVENT_FITS(mon_process_exit_event);
MON_ASSERT_EVENT_FITS(mon_file_open_event);
MON_ASSERT_EVENT_FITS(mon_net_connect_event);
MON_ASSERT_EVENT_FITS(mon_cred_change_event);

#endif /* MON_SHARED_EVENT_H */
