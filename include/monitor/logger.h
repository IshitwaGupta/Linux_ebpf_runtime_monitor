#ifndef MON_LOGGER_H
#define MON_LOGGER_H

#include <stdbool.h>
#include <stddef.h>

#include "monitor/detector.h"

#define MON_LOG_SCHEMA_VERSION 1

struct mon_logger;
struct mon_dispatched_alert;

enum mon_log_sink_kind {
    MON_LOG_SINK_EVENTS = 0,
    MON_LOG_SINK_ALERTS = 1,
};

struct mon_logger_config {
    const char *events_path;    /* JSON Lines path for enriched events (NULL disables). */
    const char *alerts_path;    /* JSON Lines path for emitted alerts (NULL disables). */
    mon_u64 max_file_bytes;     /* Rotate file when size reaches limit (0 = no rotation). */
    unsigned int max_rotated_files; /* Retained rotated files per sink (0 = overwrite/none). */
    unsigned int file_mode;     /* Restrictive POSIX file mode (e.g., 0600). */
    bool flush_per_event;
    bool flush_per_alert;
};

struct mon_logger_stats {
    mon_u64 events_written;
    mon_u64 alerts_written;
    mon_u64 bytes_written;
    mon_u64 rotations;
    mon_u64 write_errors;
    mon_u64 dropped_records;
};

struct mon_logger_config mon_logger_config_defaults(void);

/* Share the nonzero run ID with alert dispatch for evidence linkage. Initialize
 * *out to NULL and use paths in trusted private directories. Returns negative errno. */
int mon_logger_open_for_run(struct mon_logger **out, const struct mon_logger_config *config,
                            mon_u64 run_id);
int mon_logger_log_dispatched_alert(struct mon_logger *logger, const struct mon_dispatched_alert *alert);

/* Older signatures omit the shared run ID or use pre-dispatch findings. */
struct mon_logger *mon_logger_open(const struct mon_logger_config *config);
int mon_logger_log_event(struct mon_logger *logger, const struct mon_enriched_event *event);
int mon_logger_log_alert(struct mon_logger *logger, const struct mon_alert *alert);
int mon_logger_flush(struct mon_logger *logger);
void mon_logger_get_stats(const struct mon_logger *logger, struct mon_logger_stats *stats);
int mon_logger_close(struct mon_logger *logger);

/* Deterministic JSON-line formatters (excluding trailing newline or including it as documented).
 * Return byte count needed (excluding NUL), or -1 on error (snprintf-like semantics). */
int mon_format_event_json(char *buf, size_t buf_size, const struct mon_enriched_event *event);
int mon_format_alert_json(char *buf, size_t buf_size, const struct mon_alert *alert);

#endif /* MON_LOGGER_H */
