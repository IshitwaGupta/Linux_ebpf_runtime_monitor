#ifndef MON_ALERT_MANAGER_H
#define MON_ALERT_MANAGER_H

/*
 * alert_manager - creates, de-duplicates, stores and publishes alerts.
 *
 * Alerts reach the outside world only through sinks. Two are built in:
 *   text  - human readable, multi-line, for a terminal (stderr by default)
 *   JSONL - one JSON object per line, for log files, scripts and a future
 *           dashboard (schema "mon.alert.v1", documented in docs/detection.md)
 * Custom sinks are plain callbacks. The CLI and a frontend consume the same
 * `struct mon_alert`; neither contains detection logic.
 *
 * De-duplication: an alert is identified by (kind, rule ID, origin process).
 * A repeat inside dedup_window_ns is merged into the existing alert (count,
 * last_ns, higher score/severity, extra evidence up to the cap) instead of
 * creating a new one. A merge publishes an UPDATE only if severity escalated;
 * other merges are published by mon_alert_manager_flush() at shutdown.
 *
 * IDs are sequential per daemon run: ALR-000001, ALR-000002, ...
 *
 * Storage is a bounded ring of `capacity` alerts; the oldest is overwritten.
 * Sinks are called synchronously on the caller's thread. A slow sink (a stalled
 * disk, a blocked pipe) therefore slows event processing; see docs/detection.md.
 * Single-threaded.
 */

#include <stdio.h>

#include "detection/risk_scorer.h"

#define MON_ALERT_MAX_EVIDENCE MON_CORR_MAX_HIT_SIGNALS
#define MON_ALERT_MAX_SINKS    4

enum mon_alert_kind {
    MON_ALERT_RULE,        /* one rule matched */
    MON_ALERT_CORRELATION, /* a multi-event behaviour pattern fired */
};

enum mon_alert_phase {
    MON_ALERT_NEW,
    MON_ALERT_UPDATE,
};

enum mon_alert_submit_result {
    MON_ALERT_SUBMIT_ERROR,
    MON_ALERT_SUBMIT_NEW,
    MON_ALERT_SUBMIT_MERGED,
};

struct mon_alert {
    mon_u64 id;
    char id_text[16];
    enum mon_alert_kind kind;
    char rule_id[MON_RULE_ID_MAX];   /* rule ID, or correlation pattern ID */
    char name[MON_RULE_NAME_MAX];
    char description[MON_RULE_DESC_MAX];
    char tags[MON_RULE_MAX_TAGS][MON_TAG_MAX];
    size_t tag_count;
    enum mon_severity severity;
    unsigned score;                  /* 0-100 priority, not a probability */
    mon_u32 count;                   /* occurrences merged into this alert */
    struct mon_process_id process;   /* acting process (for correlation: the one that completed it) */
    struct mon_process_id origin;    /* start of the chain; equals process for rule alerts */
    mon_u32 uid;
    char comm[MON_TASK_COMM_LEN];
    char image[MON_MAX_PATH_LEN];
    bool image_valid;
    mon_u64 first_ns;                /* kernel CLOCK_MONOTONIC */
    mon_u64 last_ns;
    mon_u64 wall_time_ns;            /* CLOCK_REALTIME when the alert was created */
    struct mon_evidence evidence[MON_ALERT_MAX_EVIDENCE];
    size_t evidence_count;
    struct mon_risk_reason reasons[MON_RISK_MAX_REASONS];
    size_t reason_count;
};

typedef void (*mon_alert_sink_fn)(void *context, const struct mon_alert *alert,
                                  enum mon_alert_phase phase);

struct mon_alert_manager_config {
    size_t capacity;          /* alerts kept in memory. default 512 */
    mon_u64 dedup_window_ns;  /* default 30 s */
    mon_u64 (*wall_clock_ns)(void *context); /* NULL: CLOCK_REALTIME */
    void *clock_context;
};

struct mon_alert_manager_stats {
    mon_u64 submitted;
    mon_u64 created;
    mon_u64 merged;
    mon_u64 overwritten;   /* ring wrapped: oldest alert dropped from memory */
    mon_u64 updates_published;
    mon_u64 sink_errors;
    mon_u64 by_severity[MON_SEVERITY_COUNT]; /* created alerts, indexed by severity */
};

struct mon_alert_manager;

void mon_alert_manager_config_default(struct mon_alert_manager_config *config);
struct mon_alert_manager *mon_alert_manager_create(const struct mon_alert_manager_config *config);
void mon_alert_manager_destroy(struct mon_alert_manager *manager);

/* Sinks only receive alerts at or above min_severity. Returns 0, or -1 if full/invalid. */
int mon_alert_manager_add_sink(struct mon_alert_manager *manager, mon_alert_sink_fn fn, void *context,
                               enum mon_severity min_severity);
int mon_alert_manager_add_text_sink(struct mon_alert_manager *manager, FILE *stream,
                                    enum mon_severity min_severity);
int mon_alert_manager_add_jsonl_sink(struct mon_alert_manager *manager, FILE *stream,
                                     enum mon_severity min_severity);

/*
 * Submit an alert (id, id_text, wall_time_ns and count are filled in here; a
 * candidate's count of 0 is treated as 1). Returns NEW, MERGED or ERROR. If
 * out_id is non-NULL it receives the ID of the new or merged-into alert.
 */
enum mon_alert_submit_result mon_alert_manager_submit(struct mon_alert_manager *manager,
                                                      const struct mon_alert *candidate,
                                                      mon_u64 *out_id);

/* Publishes an UPDATE for every alert whose count grew since it was last published. */
void mon_alert_manager_flush(struct mon_alert_manager *manager);

/* Query. peek() returns NULL for unknown/overwritten IDs; the pointer is valid until the next submit. */
mon_u64 mon_alert_manager_total(const struct mon_alert_manager *manager); /* alerts created */
const struct mon_alert *mon_alert_manager_peek(const struct mon_alert_manager *manager, mon_u64 id);
void mon_alert_manager_stats_get(const struct mon_alert_manager *manager,
                                 struct mon_alert_manager_stats *stats);

/* Writers used by the built-in sinks. Return 0, or -1 on a write error. */
int mon_alert_write_text(FILE *stream, const struct mon_alert *alert, enum mon_alert_phase phase);
int mon_alert_write_json(FILE *stream, const struct mon_alert *alert, enum mon_alert_phase phase);

#endif
