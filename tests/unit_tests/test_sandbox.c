#define _GNU_SOURCE
#include "sandbox.h"

#include <assert.h>
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static unsigned clone_attempts;

uid_t __wrap_geteuid(void)
{
    return 0; /* Only the library's administrator guard is simulated. */
}

int __wrap_clone(int (*entry)(void *), void *stack, int flags, void *argument, ...)
{
    (void)entry;
    (void)stack;
    (void)argument;
    const int required = CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNS | CLONE_NEWNET |
                         CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC;
    assert((flags & required) == required);
    ++clone_attempts;
    errno = EPERM;
    return -1;
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    struct mon_sandbox_config config;
    struct mon_sandbox_result result;
    mon_sandbox_config_init(&config);
    snprintf(config.executable, sizeof(config.executable), "%s", argv[1]);
    char *child[] = {"/workload", "checks", NULL};
    config.argv = child;
    assert(mon_sandbox_execute(&config, &result) == -EPERM);
    assert(strstr(result.error, "approval") && !clone_attempts);
    config.approved = true;
    config.network_mode = MON_SANDBOX_NET_LOOPBACK;
    assert(mon_sandbox_execute(&config, &result) == -ENOTSUP && !clone_attempts);
    config.network_mode = MON_SANDBOX_NET_NONE;
    config.limits.wall_time_seconds = 0;
    assert(mon_sandbox_execute(&config, &result) == -EINVAL && !clone_attempts);
    config.limits.wall_time_seconds = 1;
    int sockets[2];
    if (!mon_sandbox_prerequisites_available() || socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) < 0)
        return 77;
    close(sockets[0]);
    close(sockets[1]);
    assert(mon_sandbox_execute(&config, &result) == -EPERM);
    assert(clone_attempts == 1 && strstr(result.error, "required namespaces"));
    assert(!result.isolation_ready && !result.output_size && result.exit_code == -1);
    return 0;
}
