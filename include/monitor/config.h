#ifndef MON_CONFIG_H
#define MON_CONFIG_H

#include <stdbool.h>
#include <stddef.h>

#include "monitor/detector.h"
#include "monitor/event_processor.h"
#include "monitor/logger.h"

enum mon_monitor_scope {
    MON_SCOPE_PROCESS = 0,
    MON_SCOPE_ALL = 1,
};

/* Unified runtime configuration for the C11 monitor daemon and CLI interface. */
struct mon_daemon_config {
    const char *bpf_object_path;
    const char *rules_path; /* Path to rules directory or single YAML rule file (optional). */
    const char *log_dir;    /* Private directory for paired JSONL outputs (optional). */
    const char *demo_root;  /* Opt-in fixture profile (optional). */
    enum mon_monitor_scope scope;
    mon_u32 pid_filter;     /* Display filter only; tracking/detection always see all events. */
    bool check_object_only;
    bool print_events;
    bool print_process_context;
    bool print_alerts;
    bool verbose_libbpf;
    struct mon_event_processor_config processor;
    struct mon_detector_config detector;
    struct mon_logger_config logger;
};

struct mon_daemon_config mon_daemon_config_defaults(const char *default_bpf_object);
bool mon_daemon_config_validate(const struct mon_daemon_config *config,
                                char *err_buf, size_t err_buf_size);

#endif /* MON_CONFIG_H */
