#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <bpf/libbpf.h>

#include "monitor/collector.h"
#include "monitor/config.h"
#include "monitor/event_processor.h"
#include "monitor/loader.h"
#include "containment.h"
#include "dashboard_policy.h"
#include "live_risk.h"
#include "prototype_output.h"

#ifndef MON_DEFAULT_BPF_OBJECT
#define MON_DEFAULT_BPF_OBJECT "build/bpf/monitor.bpf.o"
#endif
#ifndef MON_DEFAULT_RULES_DIR
#define MON_DEFAULT_RULES_DIR "rules"
#endif

static volatile sig_atomic_t stop_requested;
static bool verbose_libbpf;

static void request_stop(int signum)
{
    (void)signum;
    stop_requested = 1;
}

static int install_signal_handlers(void)
{
    struct sigaction action = {.sa_handler = request_stop};
    struct sigaction ignore = {.sa_handler = SIG_IGN};

    if (sigemptyset(&action.sa_mask) < 0 || sigemptyset(&ignore.sa_mask) < 0 ||
        sigaction(SIGINT, &action, NULL) < 0 || sigaction(SIGTERM, &action, NULL) < 0 ||
        sigaction(SIGPIPE, &ignore, NULL) < 0) {
        perror("Install signal handlers");
        return -1;
    }
    return 0;
}

static int log_libbpf(enum libbpf_print_level level, const char *format, va_list args)
{
    if (level == LIBBPF_DEBUG && !verbose_libbpf)
        return 0;
    return vfprintf(stderr, format, args);
}

static void usage(FILE *stream, const char *program)
{
    fprintf(stream, "Usage: %s [--object PATH] [--scope process|all] [--pid TGID]\n"
            "       [--check-object] [--process-context] [--verbose] [--help]\n"
            "       [--log-dir PATH] [--demo-root PATH] [--rules-dir PATH] [--config PATH]\n"
            "       %s containment ACTION --log-dir DIR --alert ID [--approve]\n"
            "Default scope: process. --pid filters terminal output by host TGID.\n"
            "--process-context prints retained context for displayed events to stderr.\n"
            "--check-object validates the ELF without BPF load or attachment.\n"
            "--demo-root enables three benign fixture rules and requires --scope all and --log-dir.\n", program, program);
}

static bool parse_pid(const char *text, mon_u32 *pid)
{
    if (!text[0] || text[strspn(text, "0123456789")])
        return false;

    errno = 0;
    uintmax_t value = strtoumax(text, NULL, 10);
    if (errno || !value || value > UINT32_MAX)
        return false;
    *pid = (mon_u32)value;
    return true;
}

/* 1 prints help, 0 runs the monitor, and -1 indicates an invalid invocation. */
static int parse_options(int argc, char **argv, struct mon_daemon_config *config,
                         const char **config_path)
{
    bool rules_explicit = false;
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (strcmp(arg, "--help") == 0)
            return 1;
        if (strcmp(arg, "--verbose") == 0) {
            config->verbose_libbpf = true;
        } else if (strcmp(arg, "--process-context") == 0) {
            config->print_process_context = true;
        } else if (strcmp(arg, "--check-object") == 0) {
            config->check_object_only = true;
        } else if (strcmp(arg, "--object") == 0 && i + 1 < argc && argv[i + 1][0]) {
            config->bpf_object_path = argv[++i];
        } else if (strcmp(arg, "--log-dir") == 0 && i + 1 < argc && argv[i + 1][0]) {
            config->log_dir = argv[++i];
        } else if (strcmp(arg, "--demo-root") == 0 && i + 1 < argc && argv[i + 1][0]) {
            config->demo_root = argv[++i];
        } else if (strcmp(arg, "--rules-dir") == 0 && i + 1 < argc && argv[i + 1][0]) {
            config->rules_path = argv[++i];
            rules_explicit = true;
        } else if (strcmp(arg, "--config") == 0 && i + 1 < argc && argv[i + 1][0]) {
            *config_path = argv[++i];
        } else if (strcmp(arg, "--scope") == 0 && i + 1 < argc) {
            const char *scope = argv[++i];
            if (strcmp(scope, "process") != 0 && strcmp(scope, "all") != 0)
                return -1;
            config->scope = strcmp(scope, "process") == 0 ? MON_SCOPE_PROCESS : MON_SCOPE_ALL;
        } else if (strcmp(arg, "--pid") == 0 && i + 1 < argc) {
            if (!parse_pid(argv[++i], &config->pid_filter))
                return -1;
        } else {
            return -1;
        }
    }
    /* Keep the original three-alert fixture profile unless rules are selected explicitly. */
    if (config->demo_root && !rules_explicit)
        config->rules_path = NULL;
    return 0;
}

static int collect_until_stopped(struct mon_collector *collector, struct mon_prototype_output *output)
{
    int risk = mon_live_risk_descriptor();
    mon_u64 published = 0;
    while (!stop_requested) {
        int status = mon_collector_poll(collector, 250);
        if (status < 0 && status != -EINTR) {
            fprintf(stderr, "Poll ring buffer failed: %s (%d)\n", strerror(-status), status);
            return -1;
        }
        struct timespec now;
        if (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
            mon_u64 timestamp = (mon_u64)now.tv_sec * UINT64_C(1000000000) + (mon_u64)now.tv_nsec;
            mon_event_processor_advance(collector->processor, timestamp);
            mon_detector_advance(output->detector, timestamp);
            if (risk >= 0 && timestamp - published >= UINT64_C(500000000)) {
                if (mon_live_risk_publish(risk, output, timestamp))
                    fputs("Could not publish live risk snapshot\n", stderr);
                published = timestamp;
            }
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "containment"))
        return mon_containment_command(argc - 2, argv + 2);
    struct mon_daemon_config config = mon_daemon_config_defaults(MON_DEFAULT_BPF_OBJECT);
    config.rules_path = MON_DEFAULT_RULES_DIR;
    const char *config_path = NULL;
    int parsed = parse_options(argc, argv, &config, &config_path);
    if (parsed != 0) {
        usage(parsed < 0 ? stderr : stdout, argv[0]);
        return parsed < 0 ? 2 : 0;
    }
    struct mon_rule_error yaml_error;
    if (config_path && mon_detector_config_load_file(&config.detector, config_path, &yaml_error)) {
        fprintf(stderr, "Load detector config %s:%zu:%zu: %s\n",
                yaml_error.path, yaml_error.line, yaml_error.column, yaml_error.message);
        return 2;
    }
    char config_error[256];
    if (!mon_daemon_config_validate(&config, config_error, sizeof(config_error))) {
        fprintf(stderr, "%s\n", config_error);
        return 2;
    }
    bool process_only = config.scope == MON_SCOPE_PROCESS;

    struct mon_loader loader = {0};
    struct mon_prototype_output output = {0};
    struct mon_collector collector = {
        .output = config.print_events ? stdout : NULL, .pid_filter = config.pid_filter,
        .stop_requested = &stop_requested, .process_output = config.print_process_context ? stderr : NULL,
    };
    int exit_status = EXIT_FAILURE;
    bool collecting = false;

    verbose_libbpf = config.verbose_libbpf;
    libbpf_set_print(log_libbpf);
    if (mon_loader_open(&loader, config.bpf_object_path, process_only) < 0)
        goto cleanup;

    if (config.check_object_only) {
        printf("BPF object checks passed (scope=%s)\n", process_only ? "process" : "all");
        exit_status = EXIT_SUCCESS;
        goto cleanup;
    }

    if (install_signal_handlers() < 0)
        goto cleanup;
    collector.processor = mon_event_processor_create(config.processor);
    if (!collector.processor) {
        fputs("Could not allocate process tracker or event history\n", stderr);
        goto cleanup;
    }
    int output_status = mon_prototype_output_open_daemon(&output, &config, collector.processor);
    if (output_status < 0) {
        fprintf(stderr, "Initialize rules/logging (%s): %s\n",
                config.rules_path ? config.rules_path : "disabled", strerror(-output_status));
        goto cleanup;
    }
    collector.on_event = mon_prototype_output_event;
    collector.event_context = &output;
    collector.network_activity = output.network_activity;
    collector.network_run_id = output.run_id;
    if (setvbuf(stdout, NULL, _IOLBF, 0) != 0) {
        fputs("Could not enable line buffering for event output\n", stderr);
        goto cleanup;
    }
    mon_dashboard_policy_publish(output.rules, &config.detector, output.run_id);
    if (mon_loader_load(&loader, (mon_u32)getpid()) < 0 ||
        mon_collector_open(&collector, bpf_map__fd(loader.events)) < 0)
        goto cleanup;

    if (stop_requested) {
        exit_status = EXIT_SUCCESS;
        goto cleanup;
    }
    if (mon_loader_attach(&loader) < 0)
        goto cleanup;

    collecting = true;
    fprintf(stderr, "Collecting scope=%s hooks=%u\n",
            process_only ? "process" : "all", loader.link_count);
    if (collect_until_stopped(&collector, &output) == 0)
        exit_status = EXIT_SUCCESS;

cleanup:
    if (mon_loader_detach(&loader) < 0)
        exit_status = EXIT_FAILURE;
    if (collecting && exit_status == EXIT_SUCCESS) {
        int status = mon_collector_drain(&collector);
        if (status < 0 || fflush(stdout) == EOF) {
            fputs("Could not drain or flush remaining events\n", stderr);
            exit_status = EXIT_FAILURE;
        }
    }
    if (collecting) {
        mon_collector_report(&collector);
        mon_loader_report_stats(&loader);
    }
    mon_collector_close(&collector);
    int log_status = mon_prototype_output_close(&output);
    if (log_status < 0) {
        fprintf(stderr, "Close JSONL output: %s\n", strerror(-log_status));
        exit_status = EXIT_FAILURE;
    }
    mon_event_processor_destroy(collector.processor);
    mon_loader_close(&loader);
    if (config.print_process_context && collecting && exit_status == EXIT_SUCCESS)
        fputs("Shutdown complete\n", stderr);
    return exit_status;
}
