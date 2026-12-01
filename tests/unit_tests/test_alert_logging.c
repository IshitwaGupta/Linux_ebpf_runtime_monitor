#define _POSIX_C_SOURCE 200809L

#include "alert_formatter.h"
#include "alert_logger.h"
#include "alert_manager.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static const struct mon_alert_details fixture = {
    .severity = MON_ALERT_HIGH,
    .score = 75,
    .wall_time_known = true,
    .wall_time_unix_ns = UINT64_C(1000000002),
    .process = {
        .tgid = 31, .generation_known = true, .start_ns = 0,
        .parent_tgid = 10, .parent_generation_known = true, .parent_start_ns = 4,
        .comm = "test\033tool", .executable = "/fixture/\xff",
    },
    .rule_count = 2,
    .rules = {{.id = "RULE_1", .name = "Rule \"one\"", .description = "Test\\fixture"}, {.id = "RULE_2"}},
    .evidence_count = 4,
    .evidence = {
        {11, MON_ALERT_ATTEMPT}, {12, MON_ALERT_SUCCEEDED},
        {13, MON_ALERT_FAILED}, {UINT64_MAX, MON_ALERT_OBSERVATION_UNKNOWN},
    },
    .explanation = "Two observations\n\tmatched",
};

static int submit(struct mon_alert_manager *manager, struct mon_log_outputs *outputs, FILE *terminal,
                  const struct mon_alert_details *details, uint64_t now)
{
    struct mon_dispatched_alert alert;
    int result = mon_alert_manager_submit(manager, details, now, &alert);
    if (result == MON_ALERT_EMITTED) {
        result = mon_alert_print(terminal, &alert);
        if (!result)
            result = mon_log_structured_alert(outputs, &alert);
    }
    return result;
}

static int verify_file(const char *path)
{
    FILE *stream = fopen(path, "r");
    CHECK(stream);
    char line[2048];
    CHECK(fgets(line, sizeof(line), stream));
    CHECK(strcmp(line,
        "{\"schema_version\":1,\"alert_id\":\"0000000000001234:1\",\"run_id\":\"0000000000001234\","
        "\"emitted_monotonic_ns\":1,\"wall_time_unix_ns\":1000000002,\"severity\":\"HIGH\",\"score\":75,"
        "\"rules\":[{\"id\":\"RULE_1\",\"name\":\"Rule \\\"one\\\"\",\"description\":\"Test\\\\fixture\"},{\"id\":\"RULE_2\"}],"
        "\"explanation\":\"Two observations\\n\\tmatched\",\"process\":{\"tgid\":31,\"start_ns\":0,"
        "\"comm\":\"test\\u001btool\",\"executable_hex\":\"2f666978747572652fff\",\"parent\":{\"tgid\":10,\"start_ns\":4}},"
        "\"evidence\":[{\"event_id\":11,\"phase\":\"attempt\",\"outcome\":\"unknown\"},"
        "{\"event_id\":12,\"phase\":\"outcome\",\"outcome\":\"success\"},"
        "{\"event_id\":13,\"phase\":\"outcome\",\"outcome\":\"failure\"},"
        "{\"event_id\":18446744073709551615,\"phase\":\"unknown\",\"outcome\":\"unknown\"}]}\n") == 0);
    CHECK(fgets(line, sizeof(line), stream));
    CHECK(strcmp(line,
        "{\"schema_version\":1,\"alert_id\":\"0000000000001234:2\",\"run_id\":\"0000000000001234\","
        "\"emitted_monotonic_ns\":11,\"wall_time_unix_ns\":null,\"severity\":\"HIGH\",\"score\":75,"
        "\"rules\":[{\"id\":\"RULE_1\",\"name\":\"Rule \\\"one\\\"\",\"description\":\"Test\\\\fixture\"}],"
        "\"explanation_hex\":\"ff\",\"process\":null,"
        "\"evidence\":[{\"event_id\":11,\"phase\":\"attempt\",\"outcome\":\"unknown\"}]}\n") == 0);
    CHECK(fgetc(stream) == EOF && !ferror(stream) && fclose(stream) == 0);
    return 0;
}

static int pipeline(const char *directory, const char *events, const char *alerts)
{
    struct mon_alert_manager *manager = NULL;
    struct mon_log_outputs *outputs = NULL;
    struct mon_alert_manager_config config = {.run_id = 0x1234, .window_ns = 10, .capacity = 1};
    FILE *terminal = tmpfile();
    CHECK(terminal);
    CHECK(mon_alert_manager_create(&manager, config) == 0);
    CHECK(mon_log_outputs_open(&outputs, directory, 4096) == 0);
    CHECK(submit(manager, outputs, terminal, &fixture, 1) == MON_ALERT_EMITTED);
    for (uint64_t now = 2; now < 11; ++now)
        CHECK(submit(manager, outputs, terminal, &fixture, now) == MON_ALERT_SUPPRESSED_DUPLICATE);

    struct mon_alert_details next = fixture;
    next.process = (struct mon_alert_process){0};
    next.wall_time_known = false;
    next.rule_count = 1;
    next.evidence_count = 1;
    strcpy(next.explanation, "\xff");
    CHECK(submit(manager, outputs, terminal, &next, 10) == MON_ALERT_THROTTLED_CAPACITY);
    CHECK(submit(manager, outputs, terminal, &next, 11) == MON_ALERT_EMITTED);
    CHECK(mon_log_outputs_flush(outputs) == 0);
    CHECK(mon_log_outputs_close(&outputs) == 0 && !outputs);
    mon_alert_manager_destroy(&manager);

    CHECK(fflush(terminal) == 0 && fseek(terminal, 0, SEEK_SET) == 0);
    char line[2048];
    CHECK(fgets(line, sizeof(line), terminal) && strstr(line, "id=0000000000001234:1"));
    CHECK(strstr(line, "11:attempt/outcome=unknown,12:outcome=success,13:outcome=failure"));
    CHECK(fgets(line, sizeof(line), terminal) && strstr(line, "id=0000000000001234:2"));
    CHECK(strstr(line, "process=unknown"));
    CHECK(fgetc(terminal) == EOF && !ferror(terminal) && fclose(terminal) == 0);
    FILE *events_stream = fopen(events, "r");
    CHECK(events_stream);
    CHECK(fgetc(events_stream) == EOF && !ferror(events_stream) && fclose(events_stream) == 0);
    return verify_file(alerts);
}

static int serialization_errors(const char *directory)
{
    struct mon_json_record *record = NULL;
    struct mon_dispatched_alert alert = {.details = fixture};
    CHECK(mon_alert_to_json(&record, &alert) == -EINVAL && !record);
    CHECK(mon_alert_to_json(&record, NULL) == -EINVAL && !record);
    alert.id = (struct mon_alert_id){UINT64_MAX, UINT64_MAX};
    CHECK(mon_alert_to_json(&record, &alert) == 0 && record);
    const char *text;
    size_t size;
    CHECK(mon_json_serialize(record, &text, &size) == 0);
    CHECK(strstr(text, "\"alert_id\":\"ffffffffffffffff:18446744073709551615\""));
    CHECK(mon_alert_to_json(&record, &alert) == -EINVAL);
    mon_json_record_destroy(record);
    struct mon_log_outputs *outputs = NULL;
    CHECK(mon_log_outputs_open(&outputs, directory, 1) == 0);
    CHECK(mon_log_structured_alert(outputs, &alert) == -EFBIG);
    CHECK(mon_log_outputs_close(&outputs) == 0);
    return 0;
}

int main(void)
{
    char directory[] = "/tmp/monitor-alerts.XXXXXX";
    CHECK(mkdtemp(directory));
    char events[sizeof(directory) + sizeof("/events.jsonl")];
    char alerts[sizeof(directory) + sizeof("/alerts.jsonl")];
    snprintf(events, sizeof(events), "%s/events.jsonl", directory);
    snprintf(alerts, sizeof(alerts), "%s/alerts.jsonl", directory);
    int result = serialization_errors(directory) || pipeline(directory, events, alerts);
    if (unlink(events) < 0 && errno != ENOENT)
        result = 1;
    if (unlink(alerts) < 0 && errno != ENOENT)
        result = 1;
    if (rmdir(directory) < 0)
        result = 1;
    return result;
}
