#include "logger_adapter.h"

#include "alert_logger.h"
#include "event_logger.h"

#include <errno.h>
#include <stdlib.h>

struct mon_logger_sink {
    struct mon_jsonl *file;
    bool flush_on_append;
};

struct mon_logger {
    uint64_t run_id;
    struct mon_logger_sink events;
    struct mon_logger_sink alerts;
    struct mon_logger_stats stats;
};

struct mon_logger_config mon_logger_config_defaults(void)
{
    return (struct mon_logger_config){
        .events_path = MON_LOG_DIRECTORY "/events.jsonl",
        .alerts_path = MON_LOG_DIRECTORY "/alerts.jsonl",
        .max_file_bytes = 16u * 1024u * 1024u,
        .file_mode = 0600,
    };
}

int mon_logger_open_for_run(struct mon_logger **out, const struct mon_logger_config *config, uint64_t run_id)
{
    if (!out || *out || !config || !run_id || !config->max_file_bytes || config->max_file_bytes > INT64_MAX)
        return -EINVAL;
    if (config->max_rotated_files || config->file_mode != 0600)
        return -ENOTSUP;
    struct mon_logger *logger = calloc(1, sizeof(*logger));
    if (!logger)
        return -ENOMEM;
    logger->run_id = run_id;
    logger->events.flush_on_append = config->flush_per_event;
    logger->alerts.flush_on_append = config->flush_per_alert;
    int result = 0;
    if (config->events_path)
        result = mon_jsonl_open_private(&logger->events.file, config->events_path, config->max_file_bytes);
    if (!result && config->alerts_path)
        result = mon_jsonl_open_private(&logger->alerts.file, config->alerts_path, config->max_file_bytes);
    if (result) {
        mon_logger_close(logger);
        return result;
    }
    *out = logger;
    return 0;
}

static int append(struct mon_logger_stats *stats, const struct mon_logger_sink *sink, mon_u64 *counter,
                  struct mon_json_record *record, int result)
{
    size_t bytes = 0;
    if (!result)
        result = mon_jsonl_append_counted(sink->file, record, &bytes);
    mon_json_record_destroy(record);
    if (result) {
        ++stats->dropped_records;
    } else {
        ++*counter;
        stats->bytes_written += bytes;
        if (sink->flush_on_append)
            result = mon_jsonl_flush(sink->file);
    }
    if (result)
        ++stats->write_errors;
    return result;
}

int mon_logger_log_event(struct mon_logger *logger, const struct mon_enriched_event *event)
{
    if (!logger || !event)
        return -EINVAL;
    if (!logger->events.file)
        return 0;
    struct mon_json_record *record = NULL;
    int result = mon_event_to_json(&record, logger->run_id, event);
    return append(&logger->stats, &logger->events, &logger->stats.events_written, record, result);
}

int mon_logger_log_dispatched_alert(struct mon_logger *logger, const struct mon_dispatched_alert *alert)
{
    if (!logger || !alert || alert->id.run_id != logger->run_id)
        return -EINVAL;
    if (!logger->alerts.file)
        return 0;
    struct mon_json_record *record = NULL;
    int result = mon_alert_to_json(&record, alert);
    return append(&logger->stats, &logger->alerts, &logger->stats.alerts_written, record, result);
}

int mon_logger_flush(struct mon_logger *logger)
{
    if (!logger)
        return -EINVAL;
    int events = logger->events.file ? mon_jsonl_flush(logger->events.file) : 0;
    int alerts = logger->alerts.file ? mon_jsonl_flush(logger->alerts.file) : 0;
    logger->stats.write_errors += (events != 0) + (alerts != 0);
    return events ? events : alerts;
}

void mon_logger_get_stats(const struct mon_logger *logger, struct mon_logger_stats *stats)
{
    if (logger && stats)
        *stats = logger->stats;
}

int mon_logger_close(struct mon_logger *logger)
{
    if (!logger)
        return 0;
    int events = mon_jsonl_close(&logger->events.file);
    int alerts = mon_jsonl_close(&logger->alerts.file);
    free(logger);
    return events ? events : alerts;
}
