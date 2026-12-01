#ifndef MON_DETECTION_H
#define MON_DETECTION_H

/*
 * detection - the single entry point for the whole detection pipeline.
 *
 *   enriched event -> rule_engine -> correlation_engine -> risk_scorer -> alert_manager -> sinks
 *
 * The daemon creates one mon_detection, attaches it to the event processor, and
 * adds sinks (terminal text, JSONL file) to its alert manager. It never calls
 * the four modules directly. Everything here is single-threaded and runs on the
 * ring-buffer callback path, so it must stay cheap: events that match no rule
 * cost one pass over the rules for their event type and nothing else.
 */

#include "detection/alert_manager.h"

struct mon_detection;

struct mon_detection_config {
    const char *rules_path; /* a rules directory (all *.yaml) or a single YAML file */
    struct mon_correlation_config correlation; /* parent_of is set by mon_detection_attach() */
    struct mon_risk_config risk;
    struct mon_alert_manager_config alerts;
};

struct mon_detection_stats {
    mon_u64 events_seen;
    mon_u64 events_matched;     /* events that matched at least one rule */
    mon_u64 rule_matches;
    mon_u64 matches_truncated;  /* more simultaneous matches than the per-event limit */
    mon_u64 correlation_hits;
    mon_u64 alerts_created;
    mon_u64 alerts_merged;
    mon_u64 alert_errors;
};

/* Fills every nested config with its default. rules_path must still be set. */
void mon_detection_config_default(struct mon_detection_config *config);

/* NULL on error; `error` receives a "file:line: message" for rule problems. */
struct mon_detection *mon_detection_create(const struct mon_detection_config *config,
                                           char *error, size_t error_len);
void mon_detection_destroy(struct mon_detection *detection);

struct mon_alert_manager *mon_detection_alerts(struct mon_detection *detection);
size_t mon_detection_rule_count(const struct mon_detection *detection);
size_t mon_detection_enabled_rule_count(const struct mon_detection *detection);

/*
 * Evaluate one normalised event. Returns the number of NEW alerts created
 * (merged repeats are not counted).
 */
size_t mon_detection_process(struct mon_detection *detection, const struct mon_enriched_event *event);

/* Adapter with the event processor's consumer signature. `context` is a mon_detection. */
void mon_detection_consume(void *context, const struct mon_enriched_event *event);

/* Resolve process ancestry through `parent_of` (used by tests; the daemon uses attach). */
void mon_detection_set_ancestry(struct mon_detection *detection, mon_parent_fn parent_of, void *context);

/*
 * Production wiring: resolves ancestry through the processor's process tracker
 * and registers mon_detection_consume as the processor's event consumer. The
 * processor must outlive the detection or be detached first.
 */
void mon_detection_attach(struct mon_detection *detection, struct mon_event_processor *processor);
void mon_detection_detach(struct mon_detection *detection, struct mon_event_processor *processor);

/* Advance detection's clock (expires idle correlation state). Kernel monotonic ns. */
void mon_detection_advance(struct mon_detection *detection, mon_u64 now_ns);

/* Publish pending alert updates (repeat counts); call once at shutdown. */
void mon_detection_flush(struct mon_detection *detection);

void mon_detection_stats_get(const struct mon_detection *detection, struct mon_detection_stats *stats);
/* Human-readable counters, e.g. at shutdown. */
void mon_detection_report(const struct mon_detection *detection, FILE *stream);

#endif
