#define _POSIX_C_SOURCE 200809L

#include "monitor/monitor.h"

#include "alert_formatter.h"
#include "alert_manager.h"
#include "finding_adapter.h"
#include "logger_adapter.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static const struct mon_rule *lookup_rule(const struct mon_rule_set *rules, const char *id)
{
    return !strcmp(rules->rules[0].id, id) ? rules->rules : NULL;
}

static bool lookup_expired(const void *context, mon_event_id id, enum mon_alert_observation *value)
{
    const mon_event_id *expired = context;
    if (id != *expired)
        return false;
    *value = MON_ALERT_ATTEMPT;
    return true;
}

static int append_events(struct mon_event_processor *processor, struct mon_logger *logger, mon_event_id ids[3])
{
    struct mon_process_exec_attempt_event attempt = {
        .hdr = {.schema_version = MON_SCHEMA_VERSION, .event_type = MON_EVENT_PROCESS_EXEC_ATTEMPT,
                .event_size = sizeof(attempt), .timestamp_ns = 10, .pid = 31, .tid = 31},
    };
    struct mon_process_exec_event exec = {
        .hdr = {.schema_version = MON_SCHEMA_VERSION, .event_type = MON_EVENT_PROCESS_EXEC,
                .event_size = sizeof(exec), .timestamp_ns = 12, .pid = 31, .tid = 31}, .old_pid = 31,
    };
    struct mon_decoded_event decoded;
    struct mon_enriched_event snapshot;
    for (size_t i = 0; i < 2; ++i) {
        CHECK(mon_decode_event(&attempt, sizeof(attempt), &decoded) == MON_DECODE_OK);
        ids[i] = mon_event_processor_record(processor, &decoded, &snapshot);
        CHECK(ids[i] && mon_logger_log_event(logger, &snapshot) == 0);
        ++attempt.hdr.timestamp_ns;
    }
    CHECK(mon_decode_event(&exec, sizeof(exec), &decoded) == MON_DECODE_OK);
    ids[2] = mon_event_processor_record(processor, &decoded, &snapshot);
    CHECK(ids[2] && mon_logger_log_event(logger, &snapshot) == 0);
    CHECK(!mon_event_processor_get(processor, ids[0], &snapshot));
    return 0;
}

static int check_sinks(const char *events_path, const char *alerts_path, mon_u64 bytes_written)
{
    struct stat events, alerts;
    CHECK(stat(events_path, &events) == 0 && stat(alerts_path, &alerts) == 0);
    CHECK((events.st_mode & 0777) == 0600 && (alerts.st_mode & 0777) == 0600);
    CHECK(bytes_written == (mon_u64)events.st_size + (mon_u64)alerts.st_size);
    FILE *stream = fopen(alerts_path, "r");
    CHECK(stream);
    char line[2048];
    CHECK(fgets(line, sizeof(line), stream));
    CHECK(strstr(line, "\"run_id\":\"000000000000beef\""));
    CHECK(strstr(line, "\"alert_id\":\"000000000000beef:1\""));
    CHECK(strstr(line, "\"event_id\":1,\"phase\":\"attempt\",\"outcome\":\"unknown\""));
    CHECK(strstr(line, "\"event_id\":2,\"phase\":\"unknown\",\"outcome\":\"unknown\""));
    CHECK(strstr(line, "\"event_id\":3,\"phase\":\"outcome\",\"outcome\":\"success\""));
    CHECK(fgetc(stream) == EOF && !ferror(stream) && fclose(stream) == 0);
    return 0;
}

static int exercise(const char *directory, const char *events, const char *alerts)
{
    const uint64_t run_id = 0xbeef;
    struct mon_logger *logger = NULL;
    struct mon_logger_config config = mon_logger_config_defaults();
    config.events_path = events;
    config.alerts_path = alerts;
    config.flush_per_event = true;
    config.flush_per_alert = true;
    CHECK(mon_logger_open_for_run(&logger, &config, 0) == -EINVAL && !logger);
    config.max_rotated_files = 1;
    CHECK(mon_logger_open_for_run(&logger, &config, run_id) == -ENOTSUP && !logger);
    config.max_rotated_files = 0;
    CHECK(chmod(directory, 0755) == 0);
    CHECK(mon_logger_open_for_run(&logger, &config, run_id) == -EPERM && !logger);
    CHECK(chmod(directory, 0700) == 0);
    CHECK(mon_logger_open_for_run(&logger, &config, run_id) == 0);
    struct mon_event_processor *processor = mon_event_processor_create((struct mon_event_processor_config){
        .tracker = {.capacity = 4, .idle_ttl_ns = 100, .reorder_window_ns = 10}, .history_capacity = 1,
    });
    CHECK(processor);
    mon_event_id ids[3];
    CHECK(append_events(processor, logger, ids) == 0);
    struct mon_rule rule = {.id = "RULE_1", .description = "Synthetic rule description"};
    memset(rule.name, 'x', sizeof(rule.name) - 1);
    const struct mon_rule_set rules = {.rules = &rule, .count = 1, .capacity = 1};
    const struct mon_finding_sources sources = {
        .processor = processor, .rules = &rules, .find_rule = lookup_rule,
        .get_observation = lookup_expired, .observation_context = &ids[0],
    };
    struct mon_alert finding = {
        .alert_id = 100, .timestamp_ns = 12, .severity = MON_SEVERITY_HIGH, .risk_score = 75,
        .process = {
            .id = {31, 0}, .parent = {10, 0}, .parent_tgid = 10, .parent_observed = true,
            .comm = "fixture", .comm_valid = true, .image = "x\xff", .image_len = 2, .image_valid = true,
        },
        .trigger_event_id = ids[2], .evidence_ids = {ids[0], ids[1], ids[0]}, .evidence_count = 3,
        .assessment = {.factor_count = 2, .factors = {{.rule_id = "RULE_1"}, {.rule_id = "RULE_1"}},
                       .summary = "Synthetic high-risk finding"},
    };
    struct mon_alert_details details;
    CHECK(mon_finding_to_alert_details(&details, &finding, &sources) == 0);
    CHECK(details.severity == MON_ALERT_HIGH && details.score == 75 && details.rule_count == 1);
    CHECK(strcmp(details.rules[0].name, rule.name) == 0);
    CHECK(strcmp(details.rules[0].description, rule.description) == 0);
    CHECK(strcmp(details.explanation, finding.assessment.summary) == 0);
    CHECK(details.process.tgid == 31 && details.process.start_ns == 0 && details.process.generation_known);
    CHECK(details.process.parent_tgid == 10 && details.process.parent_generation_known);
    CHECK(strcmp(details.process.executable, "x\xff") == 0);
    CHECK(details.evidence_count == 3 && details.evidence[2].event_id == ids[2]);
    finding.evidence_ids[1] = 0;
    CHECK(mon_finding_to_alert_details(&details, &finding, &sources) == -EINVAL);
    CHECK(details.evidence[1].event_id == ids[1]);

    struct mon_alert_manager *manager = NULL;
    struct mon_alert_manager_config alert_config = {.run_id = run_id, .window_ns = 100, .capacity = 2};
    CHECK(mon_alert_manager_create(&manager, alert_config) == 0);
    struct mon_dispatched_alert alert;
    CHECK(mon_alert_manager_submit(manager, &details, 20, &alert) == MON_ALERT_EMITTED);
    CHECK(alert.id.run_id == run_id && alert.id.sequence == 1);
    CHECK(mon_alert_print(stdout, &alert) == 0);
    CHECK(mon_logger_log_dispatched_alert(logger, &alert) == 0);
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_SUPPRESSED_DUPLICATE);
    --alert.id.run_id;
    CHECK(mon_logger_log_dispatched_alert(logger, &alert) == -EINVAL);
    CHECK(mon_logger_flush(logger) == 0);
    struct mon_logger_stats stats;
    mon_logger_get_stats(logger, &stats);
    CHECK(stats.events_written == 3 && stats.alerts_written == 1);
    CHECK(!stats.dropped_records && !stats.write_errors && !stats.rotations);
    CHECK(mon_logger_close(logger) == 0);
    mon_alert_manager_destroy(&manager);
    mon_event_processor_destroy(processor);
    return check_sinks(events, alerts, stats.bytes_written);
}

int main(void)
{
    char directory[] = "/tmp/monitor-interface-adapters.XXXXXX";
    CHECK(mkdtemp(directory));
    char events[sizeof(directory) + sizeof("/events.jsonl")];
    char alerts[sizeof(directory) + sizeof("/alerts.jsonl")];
    snprintf(events, sizeof(events), "%s/events.jsonl", directory);
    snprintf(alerts, sizeof(alerts), "%s/alerts.jsonl", directory);
    int result = exercise(directory, events, alerts);
    if (unlink(events) < 0 && errno != ENOENT)
        result = 1;
    if (unlink(alerts) < 0 && errno != ENOENT)
        result = 1;
    if (rmdir(directory) < 0)
        result = 1;
    return result;
}
