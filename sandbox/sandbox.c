#define _GNU_SOURCE

#include "sandbox.h"

#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/close_range.h>
#include <poll.h>
#include <sched.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CLONE_STACK_SIZE (1024u * 1024u)
#define MAX_FIXTURE_BYTES (16u * 1024u * 1024u)
#define SANDBOX_ID 65534u
#define NS_PER_SECOND UINT64_C(1000000000)

struct sandbox_ctx {
    const struct mon_sandbox_config *config;
    const char *root;
    int executable;
    int input;
    int gate[2];
    int control[2];
    int output[2];
};

static void format_error(char *buffer, size_t size, const char *format, ...)
{
    if (!buffer || !size)
        return;
    va_list args;
    va_start(args, format);
    vsnprintf(buffer, size, format, args);
    va_end(args);
}

void mon_sandbox_config_init(struct mon_sandbox_config *config)
{
    memset(config, 0, sizeof(*config));
    config->limits.cpu_time_seconds = 30;
    config->limits.wall_time_seconds = 60;
    config->limits.memory_bytes = 512 * 1024 * 1024;  /* 512 MB */
    config->limits.file_size_bytes = 10 * 1024 * 1024; /* 10 MB */
    config->limits.open_files = 64;
    config->limits.processes = 16;
    config->network_mode = MON_SANDBOX_NET_NONE;
    config->capture_stdio = true;
    config->target_uid = 0;
    config->target_gid = 0;
}

static int setup_limits(const struct mon_sandbox_limits *limits, char *error, size_t error_size)
{
    struct rlimit rlim;

    /* CPU time limit */
    rlim.rlim_cur = limits->cpu_time_seconds;
    rlim.rlim_max = limits->cpu_time_seconds + 1; /* Hard limit slightly higher */
    if (setrlimit(RLIMIT_CPU, &rlim) < 0) {
        format_error(error, error_size, "setrlimit(RLIMIT_CPU): %s", strerror(errno));
        return -errno;
    }

    /* Virtual memory limit */
    rlim.rlim_cur = limits->memory_bytes;
    rlim.rlim_max = limits->memory_bytes;
    if (setrlimit(RLIMIT_AS, &rlim) < 0) {
        format_error(error, error_size, "setrlimit(RLIMIT_AS): %s", strerror(errno));
        return -errno;
    }

    /* File size limit */
    rlim.rlim_cur = limits->file_size_bytes;
    rlim.rlim_max = limits->file_size_bytes;
    if (setrlimit(RLIMIT_FSIZE, &rlim) < 0) {
        format_error(error, error_size, "setrlimit(RLIMIT_FSIZE): %s", strerror(errno));
        return -errno;
    }

    /* Open files limit */
    rlim.rlim_cur = limits->open_files;
    rlim.rlim_max = limits->open_files;
    if (setrlimit(RLIMIT_NOFILE, &rlim) < 0) {
        format_error(error, error_size, "setrlimit(RLIMIT_NOFILE): %s", strerror(errno));
        return -errno;
    }

    /* Process limit */
    rlim.rlim_cur = limits->processes;
    rlim.rlim_max = limits->processes;
    if (setrlimit(RLIMIT_NPROC, &rlim) < 0) {
        format_error(error, error_size, "setrlimit(RLIMIT_NPROC): %s", strerror(errno));
        return -errno;
    }

    /* Core dump limit - disable */
    rlim.rlim_cur = 0;
    rlim.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &rlim) < 0)
        return -errno;

    return 0;
}

static uint64_t now_ns(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
        return 0;
    return (uint64_t)now.tv_sec * NS_PER_SECOND + (uint64_t)now.tv_nsec;
}

bool mon_sandbox_prerequisites_available(void)
{
    return geteuid() == 0 && access("/proc/self/ns/user", F_OK) == 0 &&
           access("/proc/self/ns/mnt", F_OK) == 0 && access("/proc/self/ns/pid", F_OK) == 0 &&
           access("/proc/self/ns/net", F_OK) == 0;
}

const char *mon_sandbox_prerequisites_status(void)
{
    return mon_sandbox_prerequisites_available()
        ? "Administrator and namespace interfaces present; isolation is verified during each launch"
        : "Sandbox requires an administrator and Linux namespace interfaces";
}

int mon_sandbox_validate(const struct mon_sandbox_config *config, char *error, size_t size)
{
    if (!config || config->executable[0] != '/' ||
        !memchr(config->executable, '\0', sizeof(config->executable)) ||
        !config->argv || !config->argv[0]) {
        format_error(error, size, "absolute fixture path and arguments are required");
        return -EINVAL;
    }
    if (!config->approved) {
        format_error(error, size, "explicit administrator approval is required");
        return -EPERM;
    }
    if (config->network_mode != MON_SANDBOX_NET_NONE || config->fs_rule_count ||
        config->working_dir[0] || config->envp || config->log_path[0]) {
        format_error(error, size, "this profile supports only a private filesystem and disabled network");
        return -ENOTSUP;
    }
    const struct mon_sandbox_limits *limits = &config->limits;
    if (limits->cpu_time_seconds < 1 || limits->cpu_time_seconds > 60 ||
        limits->wall_time_seconds < 1 || limits->wall_time_seconds > 120 ||
        limits->memory_bytes < 8u * 1024u * 1024u || limits->memory_bytes > 512u * 1024u * 1024u ||
        limits->file_size_bytes < 1 || limits->file_size_bytes > 16u * 1024u * 1024u ||
        limits->open_files < 4 || limits->open_files > 128 ||
        limits->processes < 1 || limits->processes > 64 ||
        config->target_uid == (uid_t)-1 || config->target_gid == (gid_t)-1) {
        format_error(error, size, "resource limit or target identity is out of range");
        return -EINVAL;
    }
    if (!mon_sandbox_prerequisites_available()) {
        format_error(error, size, "%s", mon_sandbox_prerequisites_status());
        return -EPERM;
    }
    for (int fd = STDIN_FILENO; fd <= STDERR_FILENO; ++fd)
        if (fcntl(fd, F_GETFD) < 0) {
            format_error(error, size, "standard file descriptors must be open");
            return -EBADF;
        }
    return 0;
}

static int write_all(int fd, const void *buffer, size_t length)
{
    const char *position = buffer;
    while (length) {
        ssize_t count = write(fd, position, length);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0)
            return count < 0 ? -errno : -EIO;
        position += count;
        length -= (size_t)count;
    }
    return 0;
}

static int write_map(pid_t child, const char *kind, unsigned id)
{
    char path[64], map[64];
    snprintf(path, sizeof(path), "/proc/%ld/%s", (long)child, kind);
    int length = snprintf(map, sizeof(map), "0 0 1\n%u %u 1\n", SANDBOX_ID, id);
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    int result = write_all(fd, map, (size_t)length);
    close(fd);
    return result;
}

static void fail_child(const struct sandbox_ctx *ctx, const char *stage, int failure)
{
    char message[240];
    int size = snprintf(message, sizeof(message), "E%s: %s", stage, strerror(failure));
    if (size > 0)
        (void)write_all(ctx->control[1], message,
                        (size_t)size < sizeof(message) ? (size_t)size : sizeof(message) - 1);
    _exit(126);
}

static int copy_fixture(int source, int target)
{
    char buffer[16384];
    size_t total = 0;
    for (;;) {
        ssize_t bytes = read(source, buffer, sizeof(buffer));
        if (bytes < 0 && errno == EINTR)
            continue;
        if (bytes <= 0)
            return bytes < 0 ? -errno : 0;
        total += (size_t)bytes;
        if (total > MAX_FIXTURE_BYTES)
            return -EFBIG;
        int result = write_all(target, buffer, (size_t)bytes);
        if (result)
            return result;
    }
}

static void setup_filesystem(const struct sandbox_ctx *ctx)
{
    if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0 ||
        mount("tmpfs", ctx->root, "tmpfs", MS_NOSUID | MS_NODEV, "size=24m,mode=0755") < 0 ||
        chdir(ctx->root) < 0)
        fail_child(ctx, "private root mount", errno);
    int fd = open("workload", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0555);
    if (fd < 0)
        fail_child(ctx, "fixture creation", errno);
    int result = copy_fixture(ctx->executable, fd);
    if (result)
        fail_child(ctx, "fixture copy", -result);
    if (close(fd) < 0 || close(ctx->executable) < 0 || chroot(".") < 0 || chdir("/") < 0)
        fail_child(ctx, "private root activation", errno);
    if (mkdir("/proc", 0555) < 0 || mkdir("/tmp", 0755) < 0 ||
        mount("proc", "/proc", "proc", MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, "subset=pid") < 0 ||
        mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=8m,mode=1777") < 0 ||
        mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV, NULL) < 0)
        fail_child(ctx, "filesystem restrictions", errno);
}

static void drop_credentials(const struct sandbox_ctx *ctx)
{
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0)
        fail_child(ctx, "privilege restrictions", errno);
    for (int cap = 0; ; ++cap) {
        int present = prctl(PR_CAPBSET_READ, cap, 0, 0, 0);
        if (present < 0 && errno == EINVAL)
            break;
        if (present < 0 || (present && prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0))
            fail_child(ctx, "capability bounding set", errno);
    }
    if (setgroups(0, NULL) < 0 || setresgid(SANDBOX_ID, SANDBOX_ID, SANDBOX_ID) < 0 ||
        setresuid(SANDBOX_ID, SANDBOX_ID, SANDBOX_ID) < 0)
        fail_child(ctx, "credential drop", errno);
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct data[2] = {{0}};
    if (syscall(SYS_capset, &header, data) < 0 || prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0)
        fail_child(ctx, "capability drop", errno);
}

static int child_main(void *argument)
{
    const struct sandbox_ctx *ctx = argument;
    close(ctx->gate[1]);
    close(ctx->control[0]);
    close(ctx->output[0]);
    char token;
    if (read(ctx->gate[0], &token, 1) != 1 || token != 'R')
        _exit(126);
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0 || getpid() != 1 ||
        sethostname("monitor-sandbox", sizeof("monitor-sandbox") - 1) < 0)
        fail_child(ctx, "namespace setup", errno ? errno : EIO);
    setup_filesystem(ctx);
    char error[128];
    int result = setup_limits(&ctx->config->limits, error, sizeof(error));
    if (result)
        fail_child(ctx, "resource limits", -result);
    drop_credentials(ctx);
    struct pollfd parent = {.fd = ctx->gate[0], .events = 0};
    if (poll(&parent, 1, 0) != 0)
        fail_child(ctx, "supervisor disappeared", EPIPE);
    if (dup2(ctx->input, STDIN_FILENO) < 0 || dup2(ctx->output[1], STDOUT_FILENO) < 0 ||
        dup2(ctx->output[1], STDERR_FILENO) < 0 ||
        syscall(SYS_close_range, 3u, UINT_MAX, CLOSE_RANGE_CLOEXEC) < 0)
        fail_child(ctx, "descriptor isolation", errno);
    if (write_all(ctx->control[1], "R", 1) != 0)
        _exit(126);
    char *const env[] = {"LANG=C", "HOME=/tmp", "TMPDIR=/tmp", NULL};
    execve("/workload", ctx->config->argv, env);
    fail_child(ctx, "fixture exec", errno);
    return 126;
}

static void capture(int fd, struct mon_sandbox_result *result, bool keep)
{
    char chunk[1024];
    for (unsigned i = 0; i < 8; ++i) {
        ssize_t count = read(fd, chunk, sizeof(chunk));
        if (count <= 0)
            return;
        size_t available = sizeof(result->output) - result->output_size;
        size_t length = (size_t)count <= available ? (size_t)count : available;
        if (keep) {
            memcpy(result->output + result->output_size, chunk, length);
            result->output_size += length;
            result->output_truncated |= (size_t)count > available;
        }
    }
}

static int monitor_child(const struct sandbox_ctx *ctx, pid_t child, uint64_t start,
                         struct mon_sandbox_result *result)
{
    int status;
    struct rusage usage = {0};
    uint64_t deadline = start + ctx->config->limits.wall_time_seconds * NS_PER_SECOND;
    bool interrupted = false;
    bool clock_failed = false;
    for (;;) {
        capture(ctx->output[0], result, ctx->config->capture_stdio);
        pid_t waited = wait4(child, &status, WNOHANG, &usage);
        if (waited == child)
            break;
        if (waited < 0) {
            if (errno == EINTR)
                continue;
            return -errno;
        }
        interrupted = ctx->config->stop_requested && *ctx->config->stop_requested;
        uint64_t now = now_ns();
        clock_failed = !now;
        if (interrupted || clock_failed || now >= deadline) {
            result->timed_out = !interrupted && !clock_failed;
            (void)kill(child, SIGKILL); /* Own unreaped child and namespace init. */
            do {
                waited = wait4(child, &status, 0, &usage);
            } while (waited < 0 && errno == EINTR);
            if (waited < 0)
                return -errno;
            break;
        }
        struct pollfd output = {.fd = ctx->output[0], .events = POLLIN};
        (void)poll(&output, 1, 20);
    }
    capture(ctx->output[0], result, ctx->config->capture_stdio);
    char control[256];
    ssize_t length = read(ctx->control[0], control, sizeof(control) - 1);
    if (length < 0)
        return -errno;
    control[length] = '\0';
    result->isolation_ready = control[0] == 'R';
    if (clock_failed) {
        format_error(result->error, sizeof(result->error), "monotonic clock failed");
        return -EIO;
    }
    if (result->isolation_ready && control[1] == 'E') {
        format_error(result->error, sizeof(result->error), "%s", control + 2);
        return -ENOEXEC;
    }
    if (!result->isolation_ready) {
        format_error(result->error, sizeof(result->error), "%s", control[0] == 'E' ? control + 1 :
                     result->timed_out ? "isolation setup timed out" :
                     interrupted ? "interrupted during isolation setup" : "isolation setup did not finish");
        return -ECANCELED;
    }
    result->wall_time_us = (now_ns() - start) / 1000;
    result->cpu_time_us = ((uint64_t)usage.ru_stime.tv_sec + (uint64_t)usage.ru_utime.tv_sec) * 1000000 +
                          (uint64_t)usage.ru_stime.tv_usec + (uint64_t)usage.ru_utime.tv_usec;
    result->peak_memory_bytes = (uint64_t)usage.ru_maxrss * 1024;
    if (WIFEXITED(status))
        result->exit_code = WEXITSTATUS(status);
    if (WIFSIGNALED(status))
        result->signal = WTERMSIG(status);
    if (interrupted) {
        format_error(result->error, sizeof(result->error), "interrupted");
        return -EINTR;
    }
    return 0;
}

int mon_sandbox_execute(const struct mon_sandbox_config *config, struct mon_sandbox_result *result)
{
    if (!result)
        return -EINVAL;
    *result = (struct mon_sandbox_result){.exit_code = -1};
    int status = mon_sandbox_validate(config, result->error, sizeof(result->error));
    if (status)
        return status;
    struct sandbox_ctx ctx = {
        .config = config, .executable = -1, .input = -1,
        .gate = {-1, -1}, .control = {-1, -1}, .output = {-1, -1},
    };
    char root[] = "/tmp/monitor-sandbox.XXXXXX";
    void *stack = NULL;
    struct stat info;
    if (!mkdtemp(root))
        return -errno;
    ctx.root = root;
    ctx.executable = open(config->executable, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (ctx.executable < 0 || fstat(ctx.executable, &info) < 0) {
        status = -errno;
        goto cleanup;
    }
    if (!S_ISREG(info.st_mode) || !(info.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) ||
        info.st_size <= 0 || (uint64_t)info.st_size > MAX_FIXTURE_BYTES) {
        status = -EINVAL;
        goto cleanup;
    }
    ctx.input = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (ctx.input < 0 || socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ctx.gate) < 0 ||
        pipe2(ctx.control, O_CLOEXEC) < 0 ||
        pipe2(ctx.output, O_CLOEXEC) < 0 || fcntl(ctx.output[0], F_SETFL, O_NONBLOCK) < 0) {
        status = -errno;
        goto cleanup;
    }
    stack = malloc(CLONE_STACK_SIZE);
    if (!stack) {
        status = -ENOMEM;
        goto cleanup;
    }
    uint64_t start = now_ns();
    if (!start) {
        status = -EIO;
        goto cleanup;
    }
    int flags = CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET |
                CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | SIGCHLD;
    pid_t child = clone(child_main, (char *)stack + CLONE_STACK_SIZE, flags, &ctx);
    if (child < 0) {
        status = -errno;
        format_error(result->error, sizeof(result->error), "cannot create required namespaces: %s", strerror(-status));
        goto cleanup;
    }
    close(ctx.gate[0]); ctx.gate[0] = -1;
    close(ctx.control[1]); ctx.control[1] = -1;
    close(ctx.output[1]); ctx.output[1] = -1;
    status = write_map(child, "uid_map", config->target_uid ? config->target_uid : SANDBOX_ID);
    if (!status)
        status = write_map(child, "gid_map", config->target_gid ? config->target_gid : SANDBOX_ID);
    if (!status && config->stop_requested && *config->stop_requested)
        status = -EINTR;
    if (!status) {
        ssize_t sent = send(ctx.gate[1], "R", 1, MSG_NOSIGNAL);
        if (sent != 1)
            status = sent < 0 ? -errno : -EIO;
    }
    if (status) {
        format_error(result->error, sizeof(result->error), "cannot configure sandbox ID maps or gate: %s", strerror(-status));
        (void)kill(child, SIGKILL);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
    } else {
        status = monitor_child(&ctx, child, start, result);
    }

cleanup:
    if (status && !result->error[0])
        format_error(result->error, sizeof(result->error), "sandbox launch: %s", strerror(-status));
    int fds[] = {ctx.executable, ctx.input, ctx.gate[0], ctx.gate[1],
                 ctx.control[0], ctx.control[1], ctx.output[0], ctx.output[1]};
    for (size_t i = 0; i < sizeof(fds) / sizeof(fds[0]); ++i)
        if (fds[i] >= 0)
            close(fds[i]);
    free(stack);
    if (rmdir(root) < 0 && !status) {
        status = -errno;
        format_error(result->error, sizeof(result->error), "remove empty staging directory: %s", strerror(-status));
    }
    return status;
}
