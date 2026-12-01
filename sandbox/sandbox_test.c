#define _POSIX_C_SOURCE 200809L
#include "sandbox.h"
#include "jsonl_writer.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#ifndef MON_SANDBOX_DEMO_PATH
#error "The build must supply the bundled fixture path"
#endif

static volatile sig_atomic_t stop_requested;

static void stop(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

static int add_text(struct mon_json_record *record, const char *key, const char *value)
{
    return mon_json_add_text(record, key, value, strlen(value));
}

static int add_settings(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_sandbox_config *config = context;
    int result = add_text(record, "network", "isolated; loopback down");
    if (!result) result = add_text(record, "filesystem", "read-only private root; bounded writable /tmp");
    if (!result) result = add_text(record, "processes", "private PID namespace and read-only procfs");
    if (!result) result = add_text(record, "privileges", "non-root; capabilities cleared; no_new_privs");
    if (!result) result = mon_json_add_uint(record, "wall_seconds", config->limits.wall_time_seconds);
    if (!result) result = mon_json_add_uint(record, "cpu_seconds", config->limits.cpu_time_seconds);
    if (!result) result = mon_json_add_uint(record, "memory_bytes", config->limits.memory_bytes);
    if (!result) result = mon_json_add_uint(record, "file_bytes", config->limits.file_size_bytes);
    if (!result) result = mon_json_add_uint(record, "open_files", config->limits.open_files);
    if (!result) result = mon_json_add_uint(record, "uid_process_limit", config->limits.processes);
    return result;
}

static int add_result(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_sandbox_result *sandbox = context;
    int result = mon_json_add_bool(record, "isolation_ready", sandbox->isolation_ready);
    if (!result) result = mon_json_add_int(record, "exit_code", sandbox->exit_code);
    if (!result) result = mon_json_add_int(record, "signal", sandbox->signal);
    if (!result) result = mon_json_add_bool(record, "timed_out", sandbox->timed_out);
    if (!result) result = mon_json_add_uint(record, "wall_time_us", sandbox->wall_time_us);
    if (!result) result = mon_json_add_uint(record, "cpu_time_us", sandbox->cpu_time_us);
    if (!result) result = mon_json_add_uint(record, "peak_memory_bytes", sandbox->peak_memory_bytes);
    if (!result) result = mon_json_add_bool(record, "output_truncated", sandbox->output_truncated);
    if (!result && sandbox->error[0])
        result = mon_json_add_text_or_hex(record, "error", "error_hex", sandbox->error, strlen(sandbox->error));
    return result;
}

static int journal(struct mon_jsonl *file, const char *session, const char *profile, const char *status,
                   const struct mon_sandbox_config *config, const struct mon_sandbox_result *sandbox)
{
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) < 0)
        return -errno;
    struct mon_json_record *record = NULL;
    int result = mon_json_record_create(&record, 1);
    if (!result) result = add_text(record, "session_id", session);
    if (!result) result = add_text(record, "profile", profile);
    if (!result) result = add_text(record, "status", status);
    if (!result) result = mon_json_add_uint(record, "actor_euid", geteuid());
    if (!result) result = mon_json_add_uint(record, "wall_time_unix_ns",
                                  (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec);
    if (!result) result = mon_json_add_object(record, "settings", add_settings, config);
    if (!result && sandbox) result = mon_json_add_object(record, "result", add_result, sandbox);
    if (!result && sandbox && sandbox->output_size)
        result = mon_json_add_text_or_hex(record, "output", "output_hex", sandbox->output, sandbox->output_size);
    if (!result) result = mon_jsonl_append(file, record);
    if (!result) result = mon_jsonl_flush(file);
    mon_json_record_destroy(record);
    return result;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--status")) {
        puts(mon_sandbox_prerequisites_status());
        return mon_sandbox_prerequisites_available() ? 0 : 1;
    }
    if (argc != 6 || strcmp(argv[1], "--demo") || strcmp(argv[3], "--log-dir") ||
        strcmp(argv[5], "--approve") ||
        (strcmp(argv[2], "checks") && strcmp(argv[2], "wall") && strcmp(argv[2], "cpu"))) {
        fputs("Usage: runtime-monitor-sandbox --demo checks|wall|cpu --log-dir DIR --approve\n"
              "       runtime-monitor-sandbox --status\n", stderr);
        return 2;
    }
    if (geteuid() != 0) {
        fputs("Sandbox execution requires an administrator.\n", stderr);
        return 1;
    }
    struct sigaction action = {.sa_handler = stop};
    if (sigemptyset(&action.sa_mask) < 0 || sigaction(SIGINT, &action, NULL) < 0 ||
        sigaction(SIGTERM, &action, NULL) < 0) {
        perror("Set sandbox shutdown handlers");
        return 1;
    }
    struct mon_sandbox_config config;
    mon_sandbox_config_init(&config);
    char *child[] = {"/workload", argv[2], NULL};
    snprintf(config.executable, sizeof(config.executable), "%s", MON_SANDBOX_DEMO_PATH);
    config.argv = child;
    config.approved = true;
    config.stop_requested = &stop_requested;
    config.limits.wall_time_seconds = !strcmp(argv[2], "wall") ? 1 : 8;
    config.limits.cpu_time_seconds = !strcmp(argv[2], "cpu") ? 1 : 3;
    config.limits.memory_bytes = 32u * 1024u * 1024u;
    config.limits.file_size_bytes = 64u * 1024u;
    config.limits.processes = 64;
    unsigned char nonce[16];
    if (getrandom(nonce, sizeof(nonce), 0) != sizeof(nonce)) {
        fputs("Cannot generate sandbox session ID.\n", stderr);
        return 1;
    }
    char session[33];
    for (size_t i = 0; i < sizeof(nonce); ++i)
        snprintf(session + 2 * i, 3, "%02x", (unsigned)nonce[i]);
    int directory = mon_log_open_private_directory(argv[4]);
    if (directory < 0) {
        fprintf(stderr, "Open sandbox log directory: %s\n", strerror(-directory));
        return 1;
    }
    struct mon_jsonl *file = NULL;
    int status = mon_jsonl_open_private_at(&file, directory, "sandbox.jsonl", 8u * 1024u * 1024u);
    close(directory);
    if (!status)
        status = journal(file, session, argv[2], "running", &config, NULL);
    if (status) {
        fprintf(stderr, "Persist administrator approval: %s\n", strerror(-status));
        mon_jsonl_close(&file);
        return 1;
    }

    struct mon_sandbox_result result;
    int execution = mon_sandbox_execute(&config, &result);
    const char *outcome = execution ? (result.isolation_ready ? "failed" : "blocked") :
        result.timed_out ? "timed_out" : result.exit_code == 0 ? "complete" : "failed";
    status = journal(file, session, argv[2], outcome, &config, &result);
    int closed = mon_jsonl_close(&file);
    if (status || closed) {
        fprintf(stderr, "Persist sandbox result: %s\n", strerror(-(status ? status : closed)));
        return 1;
    }
    printf("Sandbox %s %s\n", session, outcome);
    if (result.output_size)
        fwrite(result.output, 1, result.output_size, stdout);
    if (result.error[0])
        fprintf(stderr, "%s\n", result.error);
    if (execution)
        return 1;
    return result.timed_out ? 124 : result.exit_code == 0 ? 0 : 1;
}
