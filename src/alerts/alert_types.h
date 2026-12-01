#ifndef MON_ALERT_TYPES_H
#define MON_ALERT_TYPES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "monitor/detector.h"

#define MON_ALERT_MAX_RULES 16u
#define MON_DISPATCH_MAX_EVIDENCE 16u
#define MON_ALERT_RULE_ID_BYTES 64u
#define MON_ALERT_FINDING_KEY_BYTES 128u
#define MON_ALERT_ID_BYTES 38u /* 16 hex digits, colon, up to 20 decimal digits, NUL. */

enum mon_alert_severity {
    MON_ALERT_LOW,
    MON_ALERT_MEDIUM,
    MON_ALERT_HIGH,
    MON_ALERT_CRITICAL,
};

enum mon_alert_observation {
    MON_ALERT_OBSERVATION_UNKNOWN,
    MON_ALERT_ATTEMPT,
    MON_ALERT_SUCCEEDED,
    MON_ALERT_FAILED,
};

struct mon_alert_id {
    uint64_t run_id;
    uint64_t sequence;
};

struct mon_alert_rule {
    char id[MON_ALERT_RULE_ID_BYTES];
    char name[128];
    char description[256];
};

struct mon_alert_evidence {
    uint64_t event_id; /* Event history ID scoped to this daemon run. */
    enum mon_alert_observation observation;
};

struct mon_alert_process {
    uint32_t tgid; /* Host process ID. Zero indicates unavailable. */
    bool generation_known;
    uint64_t start_ns; /* Group-leader start time in CLOCK_MONOTONIC nanoseconds. */
    uint32_t parent_tgid;
    bool parent_generation_known;
    uint64_t parent_start_ns;
    char comm[32];
    char executable[257];
};

/* Zero-initialized alert payload populated by an adapter. Strings are bounded
 * and NUL-terminated. Unique rule IDs, unique evidence IDs and an explanation
 * are required. Other text can be empty. */
struct mon_alert_details {
    enum mon_alert_severity severity;
    uint32_t score;
    bool wall_time_known;
    uint64_t wall_time_unix_ns;
    struct mon_alert_process process;
    size_t rule_count;
    struct mon_alert_rule rules[MON_ALERT_MAX_RULES];
    size_t evidence_count;
    struct mon_alert_evidence evidence[MON_DISPATCH_MAX_EVIDENCE];
    char explanation[512];
    mon_event_id trigger_event_id;
    enum mon_correlation_kind correlation;
    char correlation_pattern[MON_CORRELATION_ID_MAX];
    struct mon_process_id ancestor;
    size_t score_factor_count;
    struct mon_score_factor score_factors[MON_DETECTOR_MAX_FACTORS];
    /* Optional, canonical subject of the finding within the rules and process. */
    char finding_key[MON_ALERT_FINDING_KEY_BYTES];
};

struct mon_dispatched_alert {
    struct mon_alert_id id;
    uint64_t emitted_monotonic_ns;
    struct mon_alert_details details;
    char containment_boot_id[37];
    uint64_t containment_start_ticks;
};

const char *mon_alert_severity_name(enum mon_alert_severity severity);
const char *mon_alert_observation_name(enum mon_alert_observation observation);
const char *mon_alert_correlation_name(enum mon_correlation_kind correlation);
bool mon_alert_details_valid(const struct mon_alert_details *details);
/* Writes the canonical terminal and JSON identifier. Returns zero or a negative errno. */
int mon_alert_id_format(char *text, size_t size, struct mon_alert_id id);

#endif
