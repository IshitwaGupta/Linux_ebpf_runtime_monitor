#ifndef MON_PROTOTYPE_OUTPUT_H
#define MON_PROTOTYPE_OUTPUT_H

#include <stdbool.h>
#include <stdint.h>
#include "shared/event_types.h"
#include "monitor/network_activity.h"
#include "process_identity.h"

struct mon_log_outputs;
struct mon_alert_manager;
struct mon_enriched_event;
struct mon_rule_set;
struct mon_detector;
struct mon_alert;
struct mon_daemon_config;
struct mon_network_activity_store;
struct mon_event_processor;

struct mon_prototype_output {
    struct mon_log_outputs *logs;
    struct mon_alert_manager *alerts;
    struct mon_rule_set *rules;
    struct mon_detector *detector;
    struct mon_alert *findings;
    struct mon_event_processor *processor;
    struct mon_network_activity_store *network_activity;
    uint64_t run_id;
    char containment_boot_id[MON_BOOT_ID_BYTES];
    struct mon_process_clock_anchor containment_clock;
    bool demo_enabled;
    bool print_alerts;
    char exec_path[MON_MAX_PATH_LEN];
    char file_path[MON_MAX_PATH_LEN];
};

int mon_prototype_output_open(struct mon_prototype_output *output, const char *log_dir, const char *demo_root);
int mon_prototype_output_open_config(struct mon_prototype_output *output, const char *log_dir,
                                     const char *demo_root, const char *rules_dir,
                                     struct mon_event_processor *processor);
int mon_prototype_output_open_daemon(struct mon_prototype_output *output,
                                    const struct mon_daemon_config *config,
                                    struct mon_event_processor *processor);
int mon_prototype_output_event(void *context, const struct mon_enriched_event *snapshot);
int mon_prototype_output_close(struct mon_prototype_output *output);

#endif
