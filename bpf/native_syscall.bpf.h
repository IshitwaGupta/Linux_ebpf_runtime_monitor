#ifndef MON_NATIVE_SYSCALL_BPF_H
#define MON_NATIVE_SYSCALL_BPF_H

#if defined(__TARGET_ARCH_x86)
/* Native x86-64 syscall table and thread_info's TS_COMPAT flag. */
#define MON_NR_EXECVE 59
#define MON_NR_OPENAT 257
#define MON_SYSCALL_ARG1_REG di
#define MON_SYSCALL_ARG2_REG si
#define MON_SYSCALL_ARG3_REG dx
#define MON_SYSCALL_ARG4_REG r10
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
#define MON_NR_OPENAT 56
#define MON_SYSCALL_ARG1_REG orig_x0
#define MON_SYSCALL_ARG2_REG regs[1]
#define MON_SYSCALL_ARG3_REG regs[2]
#define MON_SYSCALL_ARG4_REG regs[3]
#define MON_PSR_MODE32_BIT 0x10

static __always_inline bool mon_native_syscall(struct pt_regs *regs)
{
	unsigned long pstate;

	return !BPF_CORE_READ_INTO(&pstate, regs, pstate) &&
	       !(pstate & MON_PSR_MODE32_BIT);
}
#else
#error Unsupported architecture for native syscall tracing
#endif

#endif
