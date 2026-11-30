// filesystem_monitor.bpf.c - file open attempts
//
// Hooks: tracepoint/syscalls/sys_enter_openat
//        tracepoint/syscalls/sys_enter_openat2
//
// What this PROVES: a process called openat/openat2 with this path and these
// flags. It does NOT prove the open succeeded or that the file exists.
//
// Known gaps (document these in docs/event_schema.md):
//   - The legacy open() and creat() syscalls are not hooked (x86_64 still has
//     them; modern glibc uses openat, but static/old binaries may not).
//   - Path is read from user memory in a non-sleepable context. If the page
//     is swapped out the read fails: event is still sent with
//     MON_FLAG_READ_FAILED and path_len == 0.
//   - Path is exactly what the caller passed: relative paths, symlinks and
//     ".." are NOT resolved. Use dfd + cwd in user space if you need more.
//   - openat2: flags, mode and resolve are captured independently when they
//     fit in the caller's declared buffer and the user-memory read succeeds.
//   - Volume: every open on the machine is emitted. Expect a lot. Kernel-side
//     filtering is a planned follow-up, not in this version.

#include "common.bpf.h"

// Local copy of uapi struct open_how (stable uapi layout: three u64,
// OPEN_HOW_SIZE_VER0 == 24). Used for field offsets only; the struct itself is
// never read in one piece because the caller may have passed a smaller one.
struct mon_open_how {
	__u64 flags;
	__u64 mode;
	__u64 resolve;
};
_Static_assert(sizeof(struct mon_open_how) == 24, "open_how size");
_Static_assert(__builtin_offsetof(struct mon_open_how, flags) == 0, "open_how.flags");
_Static_assert(__builtin_offsetof(struct mon_open_how, mode) == 8, "open_how.mode");
_Static_assert(__builtin_offsetof(struct mon_open_how, resolve) == 16, "open_how.resolve");

// Read one u64 member of the caller's open_how, but only if the whole member
// lies inside the first `usize` bytes the caller said it passed.
// Returns 0 on success, -1 if the member is outside `usize` or the read fails.
static __always_inline int read_how_u64(const char *how_p, __u64 usize,
					__u32 off, mon_u64 *out)
{
	if (usize < (__u64)off + sizeof(*out))
		return -1;
	return bpf_probe_read_user(out, sizeof(*out), how_p + off) ? -1 : 0;
}

static __always_inline struct mon_file_open_event *
reserve_file_open(struct trace_event_raw_sys_enter *ctx, __u8 syscall_kind)
{
	struct mon_file_open_event *e;

	if (mon_ignore_self())
		return NULL;

	e = mon_reserve(MON_EVENT_FILE_OPEN, sizeof(*e));
	if (!e)
		return NULL;

	e->dfd = (int)ctx->args[0];
	e->syscall_kind = syscall_kind;
	e->path_len = mon_copy_str(e->path, (const void *)ctx->args[1], 1,
				   &e->hdr.flags);
	return e;
}

// int openat(int dfd, const char *filename, int flags, umode_t mode)
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_sys_enter_openat(struct trace_event_raw_sys_enter *ctx)
{
	struct mon_file_open_event *e = reserve_file_open(ctx, MON_FILE_SYSCALL_OPENAT);

	if (!e)
		return 0;

	e->open_flags = (__u32)ctx->args[2];
	e->mode = (__u16)ctx->args[3];
	e->hdr.flags |= MON_FLAG_OPEN_FLAGS_VALID | MON_FLAG_OPEN_MODE_VALID;
	mon_submit(e, MON_EVENT_FILE_OPEN);
	return 0;
}

// int openat2(int dfd, const char *filename, struct open_how *how, size_t usize)
SEC("tracepoint/syscalls/sys_enter_openat2")
int handle_sys_enter_openat2(struct trace_event_raw_sys_enter *ctx)
{
	struct mon_file_open_event *e = reserve_file_open(ctx, MON_FILE_SYSCALL_OPENAT2);
	const char *how_p = (const char *)ctx->args[2];
	__u64 usize = ctx->args[3];

	if (!e)
		return 0;

	if (!read_how_u64(how_p, usize, __builtin_offsetof(struct mon_open_how, flags),
			  &e->open_flags))
		e->hdr.flags |= MON_FLAG_OPEN_FLAGS_VALID;
	else
		e->hdr.flags |= MON_FLAG_READ_FAILED;

	if (!read_how_u64(how_p, usize, __builtin_offsetof(struct mon_open_how, mode),
			  &e->mode))
		e->hdr.flags |= MON_FLAG_OPEN_MODE_VALID;
	else
		e->hdr.flags |= MON_FLAG_READ_FAILED;

	if (!read_how_u64(how_p, usize, __builtin_offsetof(struct mon_open_how, resolve),
			  &e->resolve))
		e->hdr.flags |= MON_FLAG_RESOLVE_VALID;
	else
		e->hdr.flags |= MON_FLAG_READ_FAILED;

	mon_submit(e, MON_EVENT_FILE_OPEN);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
