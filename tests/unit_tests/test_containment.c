#define _GNU_SOURCE

#include "containment.h"
#include "process_identity.h"
#include "alert_logger.h"
#include "jsonl_writer.h"

#include <assert.h>
#include <inttypes.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static const char boot_id[] = "12345678-1234-1234-1234-123456789abc";
static bool allow_fixture;

int __real_mon_containment_admin_context(char boot[MON_BOOT_ID_BYTES]);

/* Only this test executable bypasses root and host-namespace admission.
 * All procfs reads, policy checks, pidfds, signals and JSONL writes are real. */
int __wrap_mon_containment_admin_context(char boot[MON_BOOT_ID_BYTES])
{
    if (!allow_fixture)
        return __real_mon_containment_admin_context(boot);
    memcpy(boot, boot_id, sizeof(boot_id));
    return 0;
}

static uint64_t now_ns(void)
{
    struct timespec ts;
    assert(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static pid_t start_child(void)
{
    int ready[2];
    assert(pipe2(ready, O_CLOEXEC) == 0);
    pid_t parent = getpid();
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid() != parent)
            _exit(125);
        execl("/bin/sleep", "sleep", "20", (char *)NULL);
        _exit(126);
    }
    close(ready[1]);
    char value;
    assert(read(ready[0], &value, 1) == 0);
    close(ready[0]);
    return child;
}

static void add_alert(struct mon_log_outputs *logs, struct mon_process_identity identity,
                      unsigned sequence, uint64_t start_ns, bool proof)
{
    struct mon_dispatched_alert alert = {
        .id = {.run_id = 1, .sequence = sequence},
        .details = {
            .severity = MON_ALERT_LOW, .score = 1, .rule_count = 1,
            .rules = {{.id = "CONTAINMENT_TEST"}},
            .evidence_count = 1, .evidence = {{1, MON_ALERT_SUCCEEDED}},
            .explanation = "Harmless containment fixture",
            .process = {.tgid = (uint32_t)identity.pid, .generation_known = true, .start_ns = start_ns},
        },
        .containment_start_ticks = identity.start_ticks,
    };
    if (proof)
        memcpy(alert.containment_boot_id, identity.boot_id, sizeof(alert.containment_boot_id));
    assert(mon_log_structured_alert(logs, &alert) == 0);
}

static int command(char *action, char *directory, unsigned sequence, bool approve)
{
    char id[MON_ALERT_ID_BYTES];
    assert(mon_alert_id_format(id, sizeof(id),
                               (struct mon_alert_id){.run_id = 1, .sequence = sequence}) == 0);
    char *argv[] = {action, "--log-dir", directory, "--alert", id, "--approve"};
    return mon_containment_command(approve ? 6 : 5, argv);
}

static void observed(pid_t child, int options, int signal_number)
{
    int status;
    assert(waitpid(child, &status, options) == child);
    if (options == WUNTRACED)
        assert(WIFSTOPPED(status) && WSTOPSIG(status) == signal_number);
    else if (options == WCONTINUED)
        assert(WIFCONTINUED(status));
    else
        assert(WIFSIGNALED(status) && WTERMSIG(status) == signal_number);
}

static void check_journal(char *directory, unsigned expected_sent, unsigned expected_rejected)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/quarantine.jsonl", directory);
    FILE *audit = fopen(path, "r");
    assert(audit);
    unsigned intents = 0, sent = 0, rejected = 0;
    char line[4096];
    while (fgets(line, sizeof(line), audit)) {
        assert(strstr(line, "\"schema_version\":1"));
        assert(strstr(line, "\"request_id\":"));
        if (strstr(line, "\"stage\":\"intent\""))
            ++intents;
        if (strstr(line, "\"stage\":\"signal_sent\""))
            ++sent;
        if (strstr(line, "\"stage\":\"rejected\""))
            ++rejected;
    }
    assert(intents == expected_sent && sent == expected_sent && rejected == expected_rejected);
    assert(fclose(audit) == 0);
    assert(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/events.jsonl", directory);
    assert(unlink(path) == 0);
    assert(rmdir(directory) == 0);
}

static void remove_alerts(char *directory, struct mon_log_outputs **logs)
{
    assert(mon_log_outputs_close(logs) == 0);
    char path[256];
    snprintf(path, sizeof(path), "%s/alerts.jsonl", directory);
    assert(unlink(path) == 0);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "containment")) {
        allow_fixture = true;
        return mon_containment_command(argc - 2, argv + 2);
    }
    if (argc == 2 && !strcmp(argv[1], "combined")) {
        sleep(15);
        return 0;
    }
    bool preflight_only = argc == 2 && !strcmp(argv[1], "--preflight-only");
    assert(argc == 1 || preflight_only);
    if (geteuid() < 1000 || geteuid() == 65534)
        return 77;
    alarm(15);
    char directory[] = "/tmp/monitor-containment.XXXXXX";
    assert(mkdtemp(directory));
    assert(command("quarantine", directory, 1, false) == 2);
    assert(command("quarantine", directory, 1, true) == 1);
    allow_fixture = true;

    struct mon_process_clock_anchor anchor;
    assert(mon_process_clock_anchor(&anchor) == 0);
    uint64_t before_fork = now_ns();
    pid_t child = start_child();
    struct timespec delay = {.tv_nsec = 100000000};
    assert(nanosleep(&delay, NULL) == 0);
    struct mon_process_identity identity;
    assert(mon_process_capture(child, before_fork, now_ns(), &anchor, boot_id, &identity) == 0);
    struct mon_process_identity invalid;
    assert(mon_process_capture(child, before_fork, before_fork, &anchor, boot_id, &invalid) < 0);

    struct mon_log_outputs *logs = NULL;
    assert(mon_log_outputs_open(&logs, directory, 1024 * 1024) == 0);
    add_alert(logs, identity, 1, before_fork, true);
    add_alert(logs, identity, 2, before_fork, true);
    invalid = identity;
    ++invalid.start_ticks;
    add_alert(logs, invalid, 3, before_fork, true);
    invalid = identity;
    invalid.boot_id[0] = '9';
    add_alert(logs, invalid, 4, before_fork, true);
    invalid = identity;
    invalid.pid = 1;
    add_alert(logs, invalid, 5, before_fork, true);
    invalid.pid = getpid();
    add_alert(logs, invalid, 6, before_fork, true);
    add_alert(logs, identity, 7, before_fork, false);
    assert(mon_log_outputs_flush(logs) == 0);

    assert(command("release", directory, 1, true) == 1);
    assert(command("terminate", directory, 1, true) == 1);
    for (unsigned id = 3; id <= 7; ++id)
        assert(command("quarantine", directory, id, true) == 1);
    assert(command("status", directory, 1, false) == 0);
    if (preflight_only) {
        /* Memcheck 3.26 does not implement pidfd_send_signal. The child is
         * still ours and unreaped, so ordinary SIGTERM is safe test cleanup. */
        assert(kill(child, SIGTERM) == 0);
        observed(child, 0, SIGTERM);
        remove_alerts(directory, &logs);
        check_journal(directory, 0, 7);
        return 0;
    }

    struct mon_process_handle handle;
    assert(mon_process_open(child, &handle) == 0);
    assert(mon_process_signal(&handle, SIGSTOP) == 0);
    observed(child, WUNTRACED, SIGSTOP);
    assert(command("quarantine", directory, 1, true) == 1);
    assert(command("release", directory, 1, true) == 1);
    assert(mon_process_signal(&handle, SIGCONT) == 0);
    observed(child, WCONTINUED, SIGCONT);

    assert(command("quarantine", directory, 1, true) == 0);
    observed(child, WUNTRACED, SIGSTOP);
    assert(command("quarantine", directory, 2, true) == 1);
    assert(command("release", directory, 2, true) == 1);
    assert(command("terminate", directory, 1, false) == 2);
    assert(command("status", directory, 1, false) == 0);
    assert(command("release", directory, 1, true) == 0);
    observed(child, WCONTINUED, SIGCONT);
    assert(command("terminate", directory, 1, true) == 1);
    assert(command("quarantine", directory, 2, true) == 0);
    observed(child, WUNTRACED, SIGSTOP);

    remove_alerts(directory, &logs);
    assert(command("terminate", directory, 2, true) == 0);
    observed(child, 0, SIGKILL);
    assert(command("status", directory, 2, false) == 0);
    assert(mon_process_signal(&handle, SIGCONT) < 0);
    mon_process_close(&handle);

    check_journal(directory, 4, 12);
    return 0;
}
