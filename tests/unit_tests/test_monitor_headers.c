#include <stddef.h>
#include <stdio.h>

#include "monitor/monitor.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

_Static_assert(MON_LOG_SCHEMA_VERSION == 1, "unexpected JSON log schema version");
_Static_assert(MON_SEVERITY_LOW < MON_SEVERITY_MEDIUM &&
               MON_SEVERITY_MEDIUM < MON_SEVERITY_HIGH &&
               MON_SEVERITY_HIGH < MON_SEVERITY_CRITICAL,
               "severity ordering must remain monotonic");
_Static_assert(MON_CORR_NONE == 0 && MON_CORR_ANCESTRY_CHAIN == 3,
               "correlation kinds must stay stable");
_Static_assert(sizeof(struct mon_rule_addr) == 20, "unexpected mon_rule_addr size");

int main(void)
{
    struct mon_rule rule = {
        .id = "PROCESS_001",
        .name = "Suspicious execution location",
        .event_type = MON_EVENT_PROCESS_EXEC,
        .severity = MON_SEVERITY_HIGH,
        .match_mode = MON_RULE_MATCH_ALL,
        .enabled = true,
        .conditions = {
            .present_mask = MON_RULE_COND_PATH_PREFIX,
            .path_prefixes = {"/tmp/", "/var/tmp/"},
            .path_prefix_count = 2,
        },
        .tags = {"process", "execution"},
        .tag_count = 2,
    };
    struct mon_alert alert = {
        .alert_id = 1,
        .timestamp_ns = 1000,
        .severity = MON_SEVERITY_HIGH,
        .risk_score = 75,
        .correlation = MON_CORR_ANCESTRY_CHAIN,
        .trigger_event_id = 42,
        .evidence_ids = {41, 42},
        .evidence_count = 2,
    };
    struct mon_daemon_config config = {
        .bpf_object_path = "build/bpf/monitor.bpf.o",
        .rules_path = "rules",
        .scope = MON_SCOPE_ALL,
        .print_events = true,
        .print_alerts = true,
    };

    CHECK(rule.event_type == MON_EVENT_PROCESS_EXEC);
    CHECK(rule.conditions.path_prefix_count == 2);
    CHECK(alert.evidence_count == 2 && alert.risk_score == 75);
    CHECK(config.scope == MON_SCOPE_ALL && config.print_alerts);
    return 0;
}
