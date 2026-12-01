#ifndef MON_DETECTOR_H
#define MON_DETECTOR_H

#include <stdbool.h>
#include <stddef.h>

#include "monitor/rules.h"

#define MON_DETECTOR_MAX_FACTORS 16
#define MON_ALERT_MAX_EVIDENCE   16
#define MON_ALERT_REASON_MAX     160
#define MON_ALERT_SUMMARY_MAX    256

struct mon_detector;

/* How an alert was correlated across one or more events. */
enum mon_correlation_kind {
    MON_CORR_NONE = 0,           /* Single-event rule match */
    MON_CORR_EXEC_PAIR = 1,      /* execve attempt linked with successful exec image */
    MON_CORR_PROCESS_BURST = 2,  /* Multiple rule hits within one process generation */
    MON_CORR_ANCESTRY_CHAIN = 3, /* Parent/child sequence within correlation window */
};

/* One explainable contribution to a process or alert risk score. */
struct mon_score_factor {
    char rule_id[MON_RULE_ID_MAX];
    mon_event_id event_id;
    mon_u32 points;
    bool capped;
    bool deduplicated;
    char reason[MON_ALERT_REASON_MAX];
};

struct mon_risk_assessment {
    mon_u32 total_score;
    enum mon_severity severity;
    struct mon_score_factor factors[MON_DETECTOR_MAX_FACTORS];
    size_t factor_count;
    char summary[MON_ALERT_SUMMARY_MAX];
};

/* Alert record produced by the detection & correlation engine. */
struct mon_alert {
    mon_u64 alert_id; /* Monotonic ID scoped to one detector lifetime. */
    mon_u64 timestamp_ns; /* Capture timestamp (CLOCK_MONOTONIC) of triggering event. */
    enum mon_severity severity;
    mon_u32 risk_score;
    enum mon_correlation_kind correlation;
    struct mon_process_snapshot process;
    struct mon_process_id ancestor; /* Non-zero TGID when linked to an ancestor generation. */
    mon_event_id trigger_event_id;
    mon_event_id evidence_ids[MON_ALERT_MAX_EVIDENCE];
    size_t evidence_count;
    struct mon_risk_assessment assessment;
};

struct mon_detector_config {
    size_t process_window_capacity; /* Max tracked process score windows (LRU evicted). */
    mon_u64 correlation_window_ns;  /* Bounded lookback for ancestry/burst correlation. */
    mon_u64 alert_cooldown_ns;      /* Minimum interval before re-alerting same (pid, rule). */
    mon_u32 threshold_low;
    mon_u32 threshold_medium;
    mon_u32 threshold_high;
    mon_u32 threshold_critical;
    mon_u32 per_rule_cap;           /* Max points one rule may contribute per process window. */
    mon_u32 ancestry_bonus;         /* Extra score points for proven parent/child correlation. */
    bool deduplicate_exec_pairs;    /* Avoid double-counting execve attempt + exec success. */
};

struct mon_detector_stats {
    mon_u64 events_evaluated;
    mon_u64 rule_matches;
    mon_u64 alerts_emitted;
    mon_u64 alerts_suppressed;
    mon_u64 exec_pairs_deduplicated;
    mon_u64 ancestry_correlations;
};

/* Populate safe default thresholds, caps and correlation windows. */
struct mon_detector_config mon_detector_config_defaults(void);

/* The detector borrows both rule_set and processor; caller keeps them valid for detector lifetime. */
struct mon_detector *mon_detector_create(const struct mon_rule_set *rules,
                                         struct mon_event_processor *processor,
                                         struct mon_detector_config config);
void mon_detector_destroy(struct mon_detector *detector);

/* Advance monotonic watermark and expire old correlation/cooldown state. */
void mon_detector_advance(struct mon_detector *detector, mon_u64 now_ns);

/* Evaluate one enriched event against loaded rules and correlation state.
 * Writes up to `alert_capacity` alerts into `alerts` and sets `*alerts_out` (if non-NULL).
 * Returns 0 on success, -1 on invalid arguments or internal error. */
int mon_detector_evaluate(struct mon_detector *detector,
                          const struct mon_enriched_event *event,
                          struct mon_alert *alerts,
                          size_t alert_capacity,
                          size_t *alerts_out);

/* Query current retained risk score for a specific process generation. */
bool mon_detector_process_score(const struct mon_detector *detector,
                                struct mon_process_id id,
                                struct mon_risk_assessment *assessment);

void mon_detector_get_stats(const struct mon_detector *detector,
                            struct mon_detector_stats *stats);

enum mon_severity mon_severity_for_score(const struct mon_detector_config *config,
                                         mon_u32 score);

#endif /* MON_DETECTOR_H */
