#define _GNU_SOURCE

#include "process_identity.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/magic.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <time.h>
#include <unistd.h>

/* Initial namespace inode numbers from Linux's nsfs UAPI. */
static const uint64_t host_pid_ns = UINT64_C(0xeffffffc);
static const uint64_t host_user_ns = UINT64_C(0xeffffffd);
static const uint64_t host_time_ns = UINT64_C(0xeffffffa);

static int read_proc(int directory, const char *name, char *buffer, size_t size)
{
    int fd = openat(directory, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -errno;
    size_t used = 0;
    int result = 0;
    while (used < size - 1) {
        ssize_t count = read(fd, buffer + used, size - 1 - used);
        if (count < 0 && errno == EINTR)
            continue;
        if (count <= 0) {
            if (count < 0)
                result = -errno;
            break;
        }
        used += (size_t)count;
    }
    close(fd);
    if (result)
        return result;
    if (!used || used == size - 1)
        return -EIO;
    buffer[used] = '\0';
    return 0;
}

int mon_containment_host_context(char boot_id[MON_BOOT_ID_BYTES])
{
    struct statfs fs;
    struct stat ns;
    if (statfs("/proc", &fs) < 0 || fs.f_type != PROC_SUPER_MAGIC ||
        stat("/proc/self/ns/pid", &ns) < 0 || ns.st_ino != host_pid_ns ||
        stat("/proc/self/ns/user", &ns) < 0 || ns.st_ino != host_user_ns ||
        stat("/proc/self/ns/time", &ns) < 0 || ns.st_ino != host_time_ns)
        return -EOPNOTSUPP;
    char pid[32], proc_self[32];
    int length = snprintf(pid, sizeof(pid), "%jd", (intmax_t)getpid());
    if (readlink("/proc/self", proc_self, sizeof(proc_self)) != length ||
        memcmp(pid, proc_self, (size_t)length))
        return -EOPNOTSUPP;
    char text[64];
    int result = read_proc(AT_FDCWD, "/proc/sys/kernel/random/boot_id", text, sizeof(text));
    if (result)
        return result;
    if (strlen(text) != MON_BOOT_ID_BYTES || text[MON_BOOT_ID_BYTES - 1] != '\n')
        return -EBADMSG;
    memcpy(boot_id, text, MON_BOOT_ID_BYTES - 1);
    boot_id[MON_BOOT_ID_BYTES - 1] = '\0';
    return 0;
}

int mon_containment_admin_context(char boot_id[MON_BOOT_ID_BYTES])
{
    return geteuid() == 0 ? mon_containment_host_context(boot_id) : -EACCES;
}

static int live(const struct mon_process_handle *handle)
{
    struct pollfd fd = {.fd = handle->pidfd, .events = POLLIN};
    int result;
    do {
        result = poll(&fd, 1, 0);
    } while (result < 0 && errno == EINTR);
    return result < 0 ? -errno : result > 0 ? -ESRCH : 0;
}

int mon_process_open(pid_t pid, struct mon_process_handle *handle)
{
    *handle = (struct mon_process_handle){.pidfd = -1, .procfd = -1};
    if (pid < 1)
        return -EINVAL;
    handle->pidfd = (int)syscall(SYS_pidfd_open, pid, 0);
    if (handle->pidfd < 0)
        return -errno;
    char path[64];
    snprintf(path, sizeof(path), "/proc/%jd", (intmax_t)pid);
    handle->procfd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    int result = handle->procfd < 0 ? -errno : live(handle);
    if (result)
        mon_process_close(handle);
    return result;
}

void mon_process_close(struct mon_process_handle *handle)
{
    if (handle->procfd >= 0)
        close(handle->procfd);
    if (handle->pidfd >= 0)
        close(handle->pidfd);
    *handle = (struct mon_process_handle){.pidfd = -1, .procfd = -1};
}

static int read_stat(int procfd, uint64_t *start_ticks, char *state, pid_t *parent)
{
    char text[4096];
    int result = read_proc(procfd, "stat", text, sizeof(text));
    if (result)
        return result;
    /* comm can contain spaces, parentheses, and newlines. */
    char *end = strrchr(text, ')');
    if (!end || end[1] != ' ' || !end[2] || end[3] != ' ')
        return -EBADMSG;
    *state = end[2];
    char *save = NULL;
    char *token = strtok_r(end + 4, " ", &save);
    for (unsigned field = 4; field <= 22; ++field) {
        if (!token)
            return -EBADMSG;
        if (field == 4 || field == 22) {
            char *tail;
            errno = 0;
            uintmax_t value = strtoumax(token, &tail, 10);
            if (token[0] < '0' || token[0] > '9' || *tail || errno)
                return -EBADMSG;
            if (field == 4) {
                if (value > INT32_MAX)
                    return -EBADMSG;
                *parent = (pid_t)value;
            } else {
                *start_ticks = value;
            }
        }
        token = strtok_r(NULL, " ", &save);
    }
    return 0;
}

static uint64_t clock_ticks(uint64_t ns, uint64_t hz)
{
    const uint64_t second = UINT64_C(1000000000);
    return (ns / second) * hz + ((ns % second) * hz) / second;
}

static uint64_t ns_from_timespec(struct timespec time)
{
    return (uint64_t)time.tv_sec * UINT64_C(1000000000) + (uint64_t)time.tv_nsec;
}

int mon_process_clock_anchor(struct mon_process_clock_anchor *anchor)
{
    struct timespec boot, monotonic;
    if (clock_gettime(CLOCK_BOOTTIME, &boot) < 0 ||
        clock_gettime(CLOCK_MONOTONIC, &monotonic) < 0)
        return -errno;
    *anchor = (struct mon_process_clock_anchor){ns_from_timespec(monotonic), ns_from_timespec(boot)};
    return 0;
}

int mon_process_capture(pid_t pid, uint64_t start_ns, uint64_t event_ns,
                        const struct mon_process_clock_anchor *anchor, const char *boot_id,
                        struct mon_process_identity *out)
{
    long hz = sysconf(_SC_CLK_TCK);
    if (!boot_id[0] || !start_ns || start_ns > event_ns || hz <= 0 || hz > 1000000 ||
        !anchor->monotonic_ns || event_ns < anchor->monotonic_ns ||
        event_ns - anchor->monotonic_ns > UINT64_MAX - anchor->boottime_ns)
        return -EINVAL;
    uint64_t earliest_event_boot_ns = anchor->boottime_ns + (event_ns - anchor->monotonic_ns);
    struct mon_process_handle handle;
    int result = mon_process_open(pid, &handle);
    if (result)
        return result;
    uint64_t ticks;
    char state;
    pid_t parent;
    result = read_stat(handle.procfd, &ticks, &state, &parent);
    /* The pre-event anchor gives a lower bound on event boottime even if the
     * host suspended later. Require the entire start tick to predate the
     * event so a replacement PID allocated after it cannot share this tick. */
    if (!result && (ticks < clock_ticks(start_ns, (uint64_t)hz) ||
                    ticks >= clock_ticks(earliest_event_boot_ns, (uint64_t)hz)))
        result = -ESTALE;
    if (!result)
        result = live(&handle);
    if (!result) {
        *out = (struct mon_process_identity){.pid = pid, .start_ticks = ticks};
        memcpy(out->boot_id, boot_id, sizeof(out->boot_id));
    }
    mon_process_close(&handle);
    return result;
}

static int protect_ancestors(pid_t target, const char **check)
{
    pid_t pid = getpid();
    for (unsigned depth = 0; depth < 256 && pid > 1; ++depth) {
        *check = "protected_ancestor";
        if (pid == target)
            return -EPERM;
        char path[64];
        snprintf(path, sizeof(path), "/proc/%jd", (intmax_t)pid);
        *check = "ancestor_proc_open";
        int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0)
            return -errno;
        uint64_t ticks;
        char state;
        *check = "ancestor_stat";
        int result = read_stat(fd, &ticks, &state, &pid);
        close(fd);
        if (result)
            return result;
    }
    *check = "ancestor_chain_incomplete";
    return pid == 1 ? 0 : -EPERM;
}

static int check_credentials(int procfd, const char **check)
{
    char text[16384];
    *check = "target_status";
    int result = read_proc(procfd, "status", text, sizeof(text));
    if (result)
        return result;
    unsigned fields = 0;
    char *save = NULL;
    for (char *line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        unsigned real, effective, saved, fs, pid;
        char extra;
        uint64_t caps;
        if (!strncmp(line, "Uid:", 4)) {
            *check = "target_uids";
            if (sscanf(line + 4, "%u %u %u %u %c", &real, &effective, &saved, &fs, &extra) != 4 ||
                real < 1000 || real == 65534 || real != effective || real != saved || real != fs)
                return -EPERM;
            fields |= 1u;
        } else if (!strncmp(line, "NSpid:", 6)) {
            *check = "target_pid_namespace";
            if (sscanf(line + 6, "%u %c", &pid, &extra) != 1)
                return -EPERM;
            fields |= 2u;
        } else if (!strncmp(line, "TracerPid:", 10)) {
            *check = "target_tracer";
            if (sscanf(line + 10, "%u %c", &pid, &extra) != 1 || pid)
                return -EPERM;
            fields |= 32u;
        } else if (!strncmp(line, "CapInh:", 7) || !strncmp(line, "CapPrm:", 7) ||
                   !strncmp(line, "CapEff:", 7) || !strncmp(line, "CapAmb:", 7)) {
            *check = "target_capabilities";
            if (sscanf(line + 7, "%" SCNx64 " %c", &caps, &extra) != 1 || caps)
                return -EPERM;
            fields += 4u;
        }
    }
    *check = "target_status_incomplete";
    if (fields != 51u)
        return -EPERM;
    *check = "target_cgroup_read";
    result = read_proc(procfd, "cgroup", text, sizeof(text));
    if (result)
        return result;
    *check = "protected_cgroup";
    if (strstr(text, "/system.slice") || strstr(text, "/init.scope"))
        return -EPERM;
    struct stat self, target;
    *check = "user_namespace_access";
    if (stat("/proc/self/ns/user", &self) < 0 || fstatat(procfd, "ns/user", &target, 0) < 0)
        return -errno;
    *check = "target_user_namespace";
    if (self.st_dev != target.st_dev || self.st_ino != target.st_ino)
        return -EPERM;
    *check = "target_executable_access";
    if (stat("/proc/self/exe", &self) < 0 || fstatat(procfd, "exe", &target, 0) < 0)
        return -errno;
    *check = "protected_monitor_executable";
    return self.st_dev == target.st_dev && self.st_ino == target.st_ino ? -EPERM : 0;
}

int mon_process_verify(const struct mon_process_handle *handle,
                       uint64_t start_ticks, bool check_policy, char *state, const char **check)
{
    const char *unused;
    if (!check)
        check = &unused;
    uint64_t actual;
    pid_t parent;
    *check = "target_stat";
    int result = read_stat(handle->procfd, &actual, state, &parent);
    if (result)
        return result;
    *check = "target_start_ticks";
    if (actual != start_ticks)
        return -ESTALE;
    *check = "target_liveness";
    if (*state == 'Z' || *state == 'X' || *state == 'x')
        return -ESRCH;
    if (check_policy) {
        result = check_credentials(handle->procfd, check);
        if (result)
            return result;
    }
    *check = "target_liveness";
    return live(handle);
}

int mon_process_signal(const struct mon_process_handle *handle, int signal_number)
{
    return syscall(SYS_pidfd_send_signal, handle->pidfd, signal_number, NULL, 0) < 0 ? -errno : 0;
}

int mon_process_check_target(pid_t pid, const char **check)
{
    *check = "protected_pid";
    return pid <= 1 ? -EPERM : protect_ancestors(pid, check);
}
