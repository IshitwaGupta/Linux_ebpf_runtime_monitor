#ifndef MON_CORRELATION_ENGINE_H
#define MON_CORRELATION_ENGINE_H

/*
 * correlation_engine - process-aware, time-windowed behaviour sequences.
 *
 * Input: the rule matches for one event (the rule engine's output). Each match
 * becomes a "signal" stored against the acting process, keyed by
 * (tgid, start_time) so a reused PID never inherits another process's history.
 *
 * A pattern is a list of steps. A step is satisfied by a signal whose rule
 * carries one of the step's tags, so correlation is driven by the `tags:` in
 * the YAML rules. When a new signal arrives for process P, the engine looks at
 * P's signals plus those of P's ancestors (up to max_ancestor_depth, resolved
 * through the parent callback, i.e. the process tracker) inside the pattern's
 * window. If every step is satisfied by a distinct signal, the pattern fires.
 *
 * Properties (all tested):
 *   - bounded memory: fixed number of process contexts and signals per context;
 *     the least recently active context is evicted when full.
 *   - expiry: contexts idle for longer than `retention_ns` are dropped.
 *   - fires once per (pattern, process); the alert manager de-duplicates across
 *     the process lineage.
 *   - ordered patterns tolerate `ordering_slack_ns` of event-time skew.
 *   - evidence: every hit carries copies of its signals, each with the event ID
 *     and a self-contained summary of the first event.
 *
 * Known limits (documented, not hidden):
 *   - Lineage is searched upward only: a signal in a CHILD does not trigger a
 *     pattern for its PARENT until the parent produces a signal of its own.
 *   - Ordering is judged by the first occurrence of each signal.
 *   - Events whose process identity is unknown (tgid 0) cannot be correlated.
 *   - Patterns are a built-in table; YAML-defined patterns are future work.
 */

#include "detection/rule_engine.h"

#define MON_CORR_MAX_STEPS            6
#define MON_CORR_STEP_ALTERNATIVES    4
#define MON_CORR_MAX_CONTEXT_SIGNALS  12
#define MON_CORR_MAX_HIT_SIGNALS      16
#define MON_CORR_MAX_ANCESTOR_DEPTH   8
#define MON_CORR_MAX_PATTERNS         32

struct mon_corr_step {
    /* Satisfied by a signal whose rule has ANY of these tags. NULL-terminated if shorter. */
    const char *tags[MON_CORR_STEP_ALTERNATIVES];
};

struct mon_corr_pattern {
    const char *id;
    const char *name;
    const char *description;
    enum mon_severity severity; /* floor for the resulting alert */
    unsigned bonus;             /* risk points added once when the pattern fires */
    mon_u64 window_ns;
    bool ordered;
    size_t step_count;
    struct mon_corr_step steps[MON_CORR_MAX_STEPS];
    /* If non-NULL and the pattern with this ID fires on the same event for the
     * same process, this (narrower) hit is suppressed to avoid duplicate alerts. */
    const char *suppressed_by;
};

struct mon_correlation_config {
    size_t max_contexts;          /* default 1024 */
    mon_u64 retention_ns;         /* default 120 s; raised to the longest window if smaller */
    unsigned max_ancestor_depth;  /* default 4 */
    mon_u64 ordering_slack_ns;    /* default 10 ms */
    const struct mon_corr_pattern *patterns; /* NULL: built-in defaults */
    size_t pattern_count;
    mon_parent_fn parent_of;      /* NULL: no ancestry, each process is correlated alone */
    void *parent_context;
};

struct mon_corr_hit {
    const struct mon_corr_pattern *pattern;
    struct mon_process_id subject; /* process whose signal completed the pattern */
    struct mon_process_id origin;  /* process of the earliest signal in the lineage */
    struct mon_signal signals[MON_CORR_MAX_HIT_SIGNALS]; /* all in-window lineage signals, by first_ns */
    size_t signal_count;
    size_t step_signal[MON_CORR_MAX_STEPS]; /* index into signals[] satisfying each step */
    mon_u64 first_ns;
    mon_u64 last_ns;
};

struct mon_correlation_stats {
    mon_u64 signals_added;
    mon_u64 signals_repeated;
    mon_u64 signals_dropped;      /* context full of more severe signals */
    mon_u64 hits;
    mon_u64 hits_suppressed;
    mon_u64 contexts_evicted;     /* table full */
    mon_u64 contexts_expired;
    mon_u64 unidentified_events;  /* matches that could not be correlated: tgid 0 */
    mon_u64 lineage_truncated;    /* ancestor chain deeper than max_ancestor_depth */
};

struct mon_correlation_engine;

void mon_correlation_config_default(struct mon_correlation_config *config);
/* The built-in patterns (CORR_001 .. CORR_004). Static storage. */
const struct mon_corr_pattern *mon_correlation_default_patterns(size_t *count);

/* NULL on invalid config (no steps, zero window, more than 32 patterns, ...) or OOM. */
struct mon_correlation_engine *mon_correlation_engine_create(const struct mon_correlation_config *config);
void mon_correlation_engine_destroy(struct mon_correlation_engine *engine);

/*
 * Feed one event's rule matches. Writes up to hit_capacity hits and returns how
 * many. Events without matches only advance the clock. Event time is the kernel
 * monotonic clock; out-of-order events are accepted.
 */
size_t mon_correlation_observe(struct mon_correlation_engine *engine,
                               const struct mon_enriched_event *event,
                               const struct mon_rule_match *matches, size_t match_count,
                               struct mon_corr_hit *hits, size_t hit_capacity);

/* Advance the clock without an event (expires idle contexts). */
void mon_correlation_advance(struct mon_correlation_engine *engine, mon_u64 now_ns);

size_t mon_correlation_context_count(const struct mon_correlation_engine *engine);
void mon_correlation_stats_get(const struct mon_correlation_engine *engine,
                               struct mon_correlation_stats *stats);

#endif
