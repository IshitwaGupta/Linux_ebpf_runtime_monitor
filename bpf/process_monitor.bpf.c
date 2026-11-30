// process_monitor.bpf.c - exec attempts and process lifecycle telemetry
//
// Hooks: tp_btf/sys_enter (native execve), tp_btf/sched_process_exec, tp_btf/sched_process_fork,
//        tp_btf/sched_process_exit
//
// tp_btf = BTF-enabled tracepoints: arguments arrive as typed, trusted kernel
// pointers (task_struct *), so no raw tracepoint struct parsing is needed.
// Requires CONFIG_DEBUG_INFO_BTF (i.e. /sys/kernel/btf/vmlinux exists).
//
// What each hook PROVES:
//   exec : an execve succeeded far enough that the task image was replaced.
//   fork : a new PROCESS (not thread) was created.
//   exit : the thread-group leader task is exiting.
//
// Check the argument lists against the target's scheduler BTF typedefs:
//   bpftool btf dump file /sys/kernel/btf/vmlinux format c | \
//     grep -E 'btf_trace_sched_process_(exec|fork|exit)\)'
// (the leading `void *` in each printed prototype is the tracepoint's data
// pointer and is not one of the program's arguments.)
//   exec: (p, old_pid, bprm)       fork: (parent, child)
//   exit: (p) on older kernels, (p, bool group_dead) on 6.18
// A program may declare FEWER leading args than the tracepoint passes but not
// MORE, which is why exit declares only `p` and fits both shapes.

#include "common.bpf.h"

#if defined(__TARGET_ARCH_x86)
/* Native x86-64 syscall table and thread_info's TS_COMPAT flag. */
#define MON_NR_EXECVE 59
#define MON_EXECVE_FILENAME_REG di
#define MON_TS_COMPAT 0x0002

static __always_inline bool mon_native_syscall(struct pt_regs *regs)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task();
	unsigned int status;

	(void)regs;
	return !BPF_CORE_READ_INTO(&status, task, thread_info.status) &&
	       !(status & MON_TS_COMPAT);
}
#elif defined(__TARGET_ARCH_arm64)
/* Native AArch64 syscall table and PSR_MODE32_BIT. */
#define MON_NR_EXECVE 221
#define MON_EXECVE_FILENAME_REG orig_x0
#define MON_PSR_MODE32_BIT 0x10

static __always_inline bool mon_native_syscall(struct pt_regs *regs)
{
	unsigned long pstate;

	return !BPF_CORE_READ_INTO(&pstate, regs, pstate) &&
	       !(pstate & MON_PSR_MODE32_BIT);
}
#else
#error Unsupported architecture for native execve tracing
#endif

SEC("tp_btf/sys_enter")
int BPF_PROG(handle_sys_enter_execve, struct pt_regs *regs, long id)
{
	struct mon_process_exec_attempt_event *e;
	unsigned long filename;

	if (id != MON_NR_EXECVE || !mon_native_syscall(regs) || mon_ignore_self())
		return 0;

	e = mon_reserve(MON_EVENT_PROCESS_EXEC_ATTEMPT, sizeof(*e));
	if (!e)
		return 0;

	if (!BPF_CORE_READ_INTO(&filename, regs, MON_EXECVE_FILENAME_REG))
		e->path_len = mon_copy_str(e->path, (const void *)filename, 1,
					   &e->hdr.flags);
	else
		e->hdr.flags |= MON_FLAG_READ_FAILED;
	mon_submit(e, MON_EVENT_PROCESS_EXEC_ATTEMPT);
	return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(handle_sched_process_exec, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	struct mon_process_exec_event *e;
	const char *fname;

	if (mon_ignore_self())
		return 0;

	e = mon_reserve(MON_EVENT_PROCESS_EXEC, sizeof(*e));
	if (!e)
		return 0;

	e->old_pid = old_pid;

	// bprm->filename is the pathname given to execve (may be relative; for
	// scripts it is the script, not the interpreter). Not canonicalised.
	if (!BPF_CORE_READ_INTO(&fname, bprm, filename) && fname)
		e->filename_len = mon_copy_str(e->filename, fname, 0, &e->hdr.flags);
	else
		e->hdr.flags |= MON_FLAG_READ_FAILED;

	mon_submit(e, MON_EVENT_PROCESS_EXEC);
	return 0;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(handle_sched_process_fork, struct task_struct *parent,
	     struct task_struct *child)
{
	struct mon_process_fork_event *e;
	__u32 creator_tgid = bpf_get_current_pid_tgid() >> 32;
	__u32 child_tgid;

	if (mon_ignore_self())
		return 0;
	if (BPF_CORE_READ_INTO(&child_tgid, child, tgid)) {
		mon_stat_inc(MON_EVENT_PROCESS_FORK, MON_STAT_READ_FAILED);
		return 0;
	}

	// New thread inside the same process: not interesting for the process
	// tree and very high volume in multithreaded programs. Skip.
	if (child_tgid == creator_tgid)
		return 0;

	e = mon_reserve(MON_EVENT_PROCESS_FORK, sizeof(*e));
	if (!e)
		return 0;

	e->creator_tgid = e->hdr.pid;
	e->creator_tid = e->hdr.tid;
	e->child_tgid = child_tgid;
	if (!BPF_CORE_READ_INTO(&e->child_tid, child, pid) &&
	    !BPF_CORE_READ_INTO(&e->child_start_time_ns, child, start_time))
		e->hdr.flags |= MON_FLAG_CHILD_ID_VALID;
	else
		e->hdr.flags |= MON_FLAG_READ_FAILED;
	if (!mon_read_ppid(child, &e->child_ppid))
		e->hdr.flags |= MON_FLAG_CHILD_PPID_VALID;
	else
		e->hdr.flags |= MON_FLAG_READ_FAILED;

	mon_submit(e, MON_EVENT_PROCESS_FORK);
	return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(handle_sched_process_exit, struct task_struct *p)
{
	struct mon_process_exit_event *e;
	__u64 pid_tgid = bpf_get_current_pid_tgid();

	// Fires once per THREAD. Only report the thread-group leader.
	// Known gap: if the leader thread exits while other threads keep
	// running, this fires early; the user-space tracker must tolerate it.
	if ((__u32)pid_tgid != pid_tgid >> 32)
		return 0;

	if (mon_ignore_self())
		return 0;

	e = mon_reserve(MON_EVENT_PROCESS_EXIT, sizeof(*e));
	if (!e)
		return 0;

	if (!BPF_CORE_READ_INTO(&e->exit_code, p, exit_code))
		e->hdr.flags |= MON_FLAG_EXIT_CODE_VALID;
	else
		e->hdr.flags |= MON_FLAG_READ_FAILED;

	mon_submit(e, MON_EVENT_PROCESS_EXIT);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
