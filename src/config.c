#include "monitor/config.h"

#include <limits.h>
#include <stdint.h>
#include <stdio.h>

struct mon_daemon_config mon_daemon_config_defaults(const char *default_bpf_object)
{
    return (struct mon_daemon_config){
        .bpf_object_path = default_bpf_object,
        .rules_path = "rules",
        .scope = MON_SCOPE_PROCESS,
        .print_events = true,
        .print_alerts = true,
        .processor = {
            .tracker = {
                .capacity = 4096,
                .idle_ttl_ns = UINT64_C(300000000000),
                .reorder_window_ns = UINT64_C(5000000000),
            },
            .history_capacity = 4096,
        },
        .detector = mon_detector_config_defaults(),
        .logger = mon_logger_config_defaults(),
    };
}

bool mon_daemon_config_validate(const struct mon_daemon_config *config,
                                char *err_buf, size_t err_buf_size)
{
    const char *error = "";
    if (!config || !config->bpf_object_path || !config->bpf_object_path[0])
        error = "a BPF object path is required";
    else if (config->scope != MON_SCOPE_PROCESS && config->scope != MON_SCOPE_ALL)
        error = "scope must be process or all";
    else if ((config->rules_path && !config->rules_path[0]) ||
             (config->log_dir && !config->log_dir[0]) || (config->demo_root && !config->demo_root[0]))
        error = "configured paths must be nonempty";
    else if (config->demo_root && (!config->log_dir || config->scope != MON_SCOPE_ALL || config->check_object_only))
        error = "--demo-root requires --scope all and --log-dir during collection";
    else if (!config->processor.history_capacity ||
             config->processor.history_capacity > SIZE_MAX / sizeof(struct mon_enriched_event) ||
             !config->processor.tracker.capacity || config->processor.tracker.capacity >= UINT_MAX ||
             !config->processor.tracker.idle_ttl_ns ||
             config->processor.tracker.reorder_window_ns > config->processor.tracker.idle_ttl_ns)
        error = "invalid processor history or tracker configuration";
    else if (!mon_detector_config_valid(&config->detector))
        error = "invalid detector thresholds, capacity, time window or rule cap";
    else if (config->log_dir && (!config->logger.max_file_bytes || config->logger.max_file_bytes > INT64_MAX ||
                                config->logger.file_mode != 0600 || config->logger.max_rotated_files))
        error = "daemon JSONL requires a finite size limit, mode 0600 and manual rotation";
    if (err_buf && err_buf_size)
        snprintf(err_buf, err_buf_size, "%s", error);
    return !error[0];
}
