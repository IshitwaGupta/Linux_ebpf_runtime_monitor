#ifndef MON_SHARED_EVENT_TYPES_H
#define MON_SHARED_EVENT_TYPES_H

/*
 * event_types.h - stable IDs, enums and constants shared by BPF C and C11.
 *
 * RULES (from the architecture plan, section 4.3):
 *   - Only #defines and enums in this file. No structs, no pointers.
 *   - Never renumber or reuse an ID. Add new IDs, never change old ones.
 *   - Any change here is an ABI change: bump MON_SCHEMA_VERSION if the
 *     meaning of an existing field changes, and update docs/event_schema.md.
 */

#define MON_SCHEMA_VERSION 2

#define MON_TASK_COMM_LEN   16
#define MON_MAX_PATH_LEN    256
#define MON_MAX_EVENT_SIZE  512   /* upper bound; decoder rejects anything larger */

/* ---- Event type IDs (header.event_type) ---------------------------------- */
enum mon_event_type {
	MON_EVENT_UNKNOWN       = 0,

	/* process lifecycle: 1..9 */
	MON_EVENT_PROCESS_EXEC  = 1,
	MON_EVENT_PROCESS_FORK  = 2,
	MON_EVENT_PROCESS_EXIT  = 3,
	MON_EVENT_PROCESS_EXEC_ATTEMPT = 4,

	/* filesystem: 10..19 */
	MON_EVENT_FILE_OPEN     = 10,

	/* network: 20..29 */
	MON_EVENT_NET_CONNECT   = 20,

	/* privilege / credentials: 30..39 (only 30 is used today) */
	MON_EVENT_CRED_CHANGE   = 30,

	/* Size of per-type stats array. Must be > the largest event ID. */
	MON_EVENT_TYPE_MAX      = 40
};

/* ---- Header flags (header.flags) ----------------------------------------- */
#define MON_FLAG_PATH_TRUNCATED   (1u << 0)  /* conservative capture limit */
#define MON_FLAG_READ_FAILED      (1u << 1)  /* unreadable or incomplete data */
#define MON_FLAG_RESULT_VALID     (1u << 2)  /* reserved for syscall outcomes */
#define MON_FLAG_START_TIME_VALID (1u << 3)
#define MON_FLAG_PPID_VALID       (1u << 4)
#define MON_FLAG_COMM_VALID       (1u << 5)
#define MON_FLAG_PATH_VALID       (1u << 6)
#define MON_FLAG_OPEN_FLAGS_VALID (1u << 7)
#define MON_FLAG_OPEN_MODE_VALID  (1u << 8)
#define MON_FLAG_RESOLVE_VALID    (1u << 9)
#define MON_FLAG_ENDPOINT_VALID   (1u << 10)
#define MON_FLAG_OLD_IDS_VALID    (1u << 11)
#define MON_FLAG_CHILD_ID_VALID   (1u << 12)
#define MON_FLAG_CHILD_PPID_VALID (1u << 13)
#define MON_FLAG_EXIT_CODE_VALID  (1u << 14)

/* ---- File events --------------------------------------------------------- */
#define MON_FILE_SYSCALL_OPENAT   1
#define MON_FILE_SYSCALL_OPENAT2  2

/* ---- Network events ------------------------------------------------------ */
#define MON_AF_INET    2    /* Linux AF_INET  */
#define MON_AF_INET6   10   /* Linux AF_INET6 */

#define MON_PROTO_UNKNOWN 0 /* connect() entry does not tell us the protocol */

#define MON_NET_SEM_CONNECT_ATTEMPT 1  /* syscall entry: an ATTEMPT, not success */
#define MON_NET_SEM_ESTABLISHED     2  /* reserved for a later socket-state hook */

/* ---- Credential events --------------------------------------------------- */
#define MON_CRED_OP_SETUID    1
#define MON_CRED_OP_SETGID    2
#define MON_CRED_OP_SETREUID  3
#define MON_CRED_OP_SETREGID  4
#define MON_CRED_OP_SETRESUID 5
#define MON_CRED_OP_SETRESGID 6

/* ---- Kernel-side counters (index into struct mon_stats.c[]) --------------- */
enum mon_stat_idx {
	MON_STAT_SEEN        = 0,  /* hook fired, passed self-filter, tried to reserve */
	MON_STAT_SUBMITTED   = 1,  /* record made it into the ring buffer              */
	MON_STAT_DROPPED     = 2,  /* ring buffer full: reservation failed             */
	MON_STAT_READ_FAILED = 3,  /* flagged submission or failed pre-reservation read */
	MON_STAT_UNSUPPORTED = 4,  /* hook fired but event deliberately not emitted    */
	MON_STAT_MAX         = 5
};

#endif /* MON_SHARED_EVENT_TYPES_H */
