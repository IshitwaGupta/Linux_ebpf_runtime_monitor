#ifndef MON_COMMON_BPF_H
#define MON_COMMON_BPF_H

/*
 * common.bpf.h - BPF-only helpers, shared maps and the event-emission path.
 * Included by every *.bpf.c. BPF only.
 *
 * Build requirements supplied by CMake:
 *   - vmlinux.h generated on the TARGET machine, directory passed with -I:
 *       bpftool btf dump file /sys/kernel/btf/vmlinux format c > build/vmlinux.h
 *   - -I include   (resolves "shared/event.h"; this file and the .bpf.c files
 *                   find each other by relative path, so -I bpf is NOT needed)
 *   - -D__TARGET_ARCH_x86   (or arm64) for libbpf's bpf_tracing.h
 *   - libbpf headers (<bpf/bpf_helpers.h> etc.) on the include path
 *   - -g -O2 -target bpf (BTF is required for CO-RE and for linking)
 *
 * ONE SET OF MAPS: each .bpf.c is compiled to its own .bpf.o and each one
 * includes this header, so every object contains its own definition of
 * mon_events / mon_stats_map / mon_config_map. They are declared __weak so the
 * identical copies can be merged into ONE map each when the objects are linked
 * with libbpf's static linker (two STRONG definitions of one name would be a
 * link conflict). Build one object for libbpf's file-based loader:
 *     bpftool gen object monitor.bpf.o process_monitor.bpf.o \
 *         filesystem_monitor.bpf.o network_monitor.bpf.o privilege_monitor.bpf.o
 * Each object still compiles and loads on its own (plan sec. 3.4); a
 * standalone load just gets a private copy of the three maps. Without the link
 * step the four programs would write to four separate ring buffers.
 * The three definitions below must stay identical in every object, which is
 * why they live only in this header.
 */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

#include "shared/event_types.h"
#include "shared/event.h"

#ifndef __weak
#define __weak __attribute__((weak))   /* libbpf's bpf_helpers.h defines this too */
#endif

/* ---- Maps (all __weak: see "ONE SET OF MAPS" above) ------------------------ */

/* Event transport. 4 MiB default; loader may override with
 * bpf_map__set_max_entries() before load (must be a power of two). */
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} mon_events __weak SEC(".maps");

/* Per-event-type counters, per CPU. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, MON_EVENT_TYPE_MAX);
	__type(key, __u32);
	__type(value, struct mon_stats);
} mon_stats_map __weak SEC(".maps");

/* Single-entry config written by the loader. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct mon_config);
} mon_config_map __weak SEC(".maps");

/* ---- Counters ------------------------------------------------------------- */

static __always_inline void mon_stat_inc(__u32 type, __u32 which)
{
	struct mon_stats *s;
	__u32 key = type;

	if (type >= MON_EVENT_TYPE_MAX || which >= MON_STAT_MAX)
		return;
	s = bpf_map_lookup_elem(&mon_stats_map, &key);
	if (!s)
		return;
	s->c[which]++;   /* per-CPU slot: no atomics needed */
}

/* ---- Self filter ---------------------------------------------------------- */

/* Returns 1 if the current task belongs to the monitor process itself.
 * Without this, the monitor logging its own activity feeds itself events. */
static __always_inline int mon_ignore_self(void)
{
	struct mon_config *cfg;
	__u32 key = 0;
	__u32 tgid = bpf_get_current_pid_tgid() >> 32;

	cfg = bpf_map_lookup_elem(&mon_config_map, &key);
	if (!cfg || cfg->monitor_tgid == 0)
		return 0;
	return cfg->monitor_tgid == tgid;
}

/* ---- Header --------------------------------------------------------------- */

static __always_inline int mon_read_ppid(struct task_struct *task, mon_u32 *ppid)
{
	struct task_struct *parent;

	if (BPF_CORE_READ_INTO(&parent, task, real_parent) || !parent)
		return -1;
	return BPF_CORE_READ_INTO(ppid, parent, tgid);
}

static __always_inline void mon_fill_header(struct mon_event_header *h,
					    __u16 type, __u32 size)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	struct task_struct *leader;
	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u64 uid_gid = bpf_get_current_uid_gid();

	h->schema_version = MON_SCHEMA_VERSION;
	h->event_type = type;
	h->event_size = size;
	h->timestamp_ns = bpf_ktime_get_ns();
	/* Every thread in a TGID must use the same process generation. */
	if (!BPF_CORE_READ_INTO(&leader, task, group_leader) && leader &&
	    !BPF_CORE_READ_INTO(&h->start_time_ns, leader, start_time))
		h->flags |= MON_FLAG_START_TIME_VALID;
	else
		h->flags |= MON_FLAG_READ_FAILED;
	h->pid = pid_tgid >> 32;
	h->tid = (__u32)pid_tgid;
	if (!mon_read_ppid(task, &h->ppid))
		h->flags |= MON_FLAG_PPID_VALID;
	else
		h->flags |= MON_FLAG_READ_FAILED;
	h->uid = (__u32)uid_gid;
	h->gid = uid_gid >> 32;
	if (!bpf_get_current_comm(h->comm, sizeof(h->comm)))
		h->flags |= MON_FLAG_COMM_VALID;
	else
		h->flags |= MON_FLAG_READ_FAILED;
}

/* ---- Reserve / submit ----------------------------------------------------- */

/* Reserve `size` bytes in the ring buffer, zero them (ring buffer memory is
 * NOT zeroed - skipping this leaks stale kernel memory to user space) and
 * fill the common header. `size` must be a compile-time constant at the
 * call site (always pass sizeof(*e)). Returns NULL if the buffer is full. */
static __always_inline void *mon_reserve(__u32 type, __u32 size)
{
	void *e;

	mon_stat_inc(type, MON_STAT_SEEN);
	e = bpf_ringbuf_reserve(&mon_events, size, 0);
	if (!e) {
		mon_stat_inc(type, MON_STAT_DROPPED);
		return NULL;
	}
	__builtin_memset(e, 0, size);
	mon_fill_header(e, type, size);
	return e;
}

static __always_inline void mon_submit(void *e, __u32 type)
{
	struct mon_event_header *h = e;

	if (h->flags & MON_FLAG_READ_FAILED)
		mon_stat_inc(type, MON_STAT_READ_FAILED);
	bpf_ringbuf_submit(e, 0);
	mon_stat_inc(type, MON_STAT_SUBMITTED);
}

/* ---- String capture ------------------------------------------------------- */

/* Copy a NUL-terminated string (user or kernel memory) into a
 * MON_MAX_PATH_LEN buffer. Returns strlen (without NUL) and sets
 * MON_FLAG_PATH_TRUNCATED / MON_FLAG_READ_FAILED in *flags.
 * Truncation is detected conservatively: a string of exactly
 * MON_MAX_PATH_LEN-1 characters is also flagged truncated. */
static __always_inline __u16 mon_copy_str(char *dst, const void *src,
						  int from_user, __u32 *flags)
{
	long n;

	if (from_user)
		n = bpf_probe_read_user_str(dst, MON_MAX_PATH_LEN, src);
	else
		n = bpf_probe_read_kernel_str(dst, MON_MAX_PATH_LEN, src);

	if (n <= 0) {
		*flags |= MON_FLAG_READ_FAILED;
		return 0;
	}
	*flags |= MON_FLAG_PATH_VALID;
	if (n >= MON_MAX_PATH_LEN)
		*flags |= MON_FLAG_PATH_TRUNCATED;
	return (__u16)(n - 1);
}

#endif /* MON_COMMON_BPF_H */
