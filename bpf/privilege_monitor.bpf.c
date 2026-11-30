// privilege_monitor.bpf.c - credential change REQUESTS
//
// Hooks: tracepoint/syscalls/sys_enter_{setuid,setgid,setreuid,setregid,
//                                       setresuid,setresgid}
//
// What this PROVES: a process asked the kernel to change its IDs, and what it
// asked for. It does NOT prove the change happened: an unprivileged process
// calling setuid(0) is rejected by the kernel and still shows up here. That
// is still a useful signal (failed escalation attempt), but alerts must say
// "requested", not "became root".
//
// Not covered in v1 (deferred per plan section 3.1):
//   - the committed/effective result (needs an fentry/kprobe on commit_creds
//     or a sys_exit hook), so we cannot tell success from failure;
//   - capset(), setfsuid/setfsgid, setgroups, prctl, ptrace;
//   - the 16-bit/32-bit compat variants of these syscalls;
//   - privilege gained via exec of a setuid binary (no syscall involved).

#include "common.bpf.h"

static __always_inline int emit_cred(struct trace_event_raw_sys_enter *ctx,
				     __u32 op, __u32 nargs)
{
	struct mon_cred_change_event *e;
	struct task_struct *task;
	const struct cred *cred;
	kuid_t euid;
	kgid_t egid;

	if (mon_ignore_self())
		return 0;

	e = mon_reserve(MON_EVENT_CRED_CHANGE, sizeof(*e));
	if (!e)
		return 0;

	e->operation = op;
	e->nargs = nargs;

	// Syscall args are 64-bit registers; uid_t/gid_t are 32 bits. Truncate.
	// For re/res variants, (uid_t)-1 arrives as 0xFFFFFFFF = "unchanged".
	e->requested[0] = (__u32)ctx->args[0];
	if (nargs > 1)
		e->requested[1] = (__u32)ctx->args[1];
	if (nargs > 2)
		e->requested[2] = (__u32)ctx->args[2];

	task = (struct task_struct *)bpf_get_current_task();
	if (!BPF_CORE_READ_INTO(&cred, task, cred) && cred &&
	    !BPF_CORE_READ_INTO(&euid, cred, euid) &&
	    !BPF_CORE_READ_INTO(&egid, cred, egid)) {
		e->old_euid = euid.val;
		e->old_egid = egid.val;
		e->hdr.flags |= MON_FLAG_OLD_IDS_VALID;
	} else {
		e->hdr.flags |= MON_FLAG_READ_FAILED;
	}

	mon_submit(e, MON_EVENT_CRED_CHANGE);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_setuid")
int handle_sys_enter_setuid(struct trace_event_raw_sys_enter *ctx)
{
	return emit_cred(ctx, MON_CRED_OP_SETUID, 1);
}

SEC("tracepoint/syscalls/sys_enter_setgid")
int handle_sys_enter_setgid(struct trace_event_raw_sys_enter *ctx)
{
	return emit_cred(ctx, MON_CRED_OP_SETGID, 1);
}

SEC("tracepoint/syscalls/sys_enter_setreuid")
int handle_sys_enter_setreuid(struct trace_event_raw_sys_enter *ctx)
{
	return emit_cred(ctx, MON_CRED_OP_SETREUID, 2);
}

SEC("tracepoint/syscalls/sys_enter_setregid")
int handle_sys_enter_setregid(struct trace_event_raw_sys_enter *ctx)
{
	return emit_cred(ctx, MON_CRED_OP_SETREGID, 2);
}

SEC("tracepoint/syscalls/sys_enter_setresuid")
int handle_sys_enter_setresuid(struct trace_event_raw_sys_enter *ctx)
{
	return emit_cred(ctx, MON_CRED_OP_SETRESUID, 3);
}

SEC("tracepoint/syscalls/sys_enter_setresgid")
int handle_sys_enter_setresgid(struct trace_event_raw_sys_enter *ctx)
{
	return emit_cred(ctx, MON_CRED_OP_SETRESGID, 3);
}

char LICENSE[] SEC("license") = "GPL";
