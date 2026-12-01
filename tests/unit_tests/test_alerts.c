#include "alert_formatter.h"
#include "alert_manager.h"

#include <errno.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static const struct mon_alert_manager_config config = {
    .run_id = UINT64_C(0x1234), .window_ns = 10, .capacity = 16,
};

static const struct mon_alert_details fixture = {
    .severity = MON_ALERT_MEDIUM,
    .score = 42,
    .wall_time_known = true,
    .wall_time_unix_ns = UINT64_C(1000000002),
    .process = {
        .tgid = 31, .generation_known = true, .start_ns = 21,
        .parent_tgid = 10, .parent_generation_known = true, .parent_start_ns = 4,
        .comm = "test\033tool", .executable = "/fixture/\xff",
    },
    .rule_count = 2,
    .rules = {
        { .id = "RULE_1", .name = "Rule \"one\"", .description = "Test condition\\fixture" },
        { .id = "RULE_2" },
    },
    .evidence_count = 2,
    .evidence = { { 11, MON_ALERT_ATTEMPT }, { 12, MON_ALERT_SUCCEEDED } },
    .explanation = "Two observations\n\tmatched",
};

static int creation(void)
{
    struct mon_alert_manager *manager = NULL;
    struct mon_dispatched_alert alert;
    struct mon_alert_details details = fixture;
    static const char *const names[] = {"LOW", "MEDIUM", "HIGH", "CRITICAL"};
    CHECK(mon_alert_manager_create(&manager, config) == 0);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        details.severity = (enum mon_alert_severity)i;
        CHECK(strcmp(mon_alert_severity_name(details.severity), names[i]) == 0);
        CHECK(mon_alert_manager_submit(manager, &details, 30, &alert) == MON_ALERT_EMITTED);
        CHECK(alert.id.run_id == config.run_id && alert.id.sequence == i + 1);
        CHECK(alert.emitted_monotonic_ns == 30 && alert.details.severity == details.severity);
        CHECK(alert.details.score == 42 && alert.details.wall_time_unix_ns == UINT64_C(1000000002));
        CHECK(alert.details.process.start_ns == 21 && alert.details.process.parent_start_ns == 4);
        CHECK(alert.details.evidence[0].event_id == 11 && alert.details.rule_count == 2);
    }
    mon_alert_manager_destroy(&manager);
    CHECK(!manager);
    mon_alert_manager_destroy(&manager);
    mon_alert_manager_destroy(NULL);
    details.explanation[0] = '\0';
    CHECK(strcmp(alert.details.explanation, fixture.explanation) == 0);
    CHECK(strcmp(alert.details.rules[0].id, "RULE_1") == 0);
    struct mon_alert_manager_config next_run = config;
    ++next_run.run_id;
    CHECK(mon_alert_manager_create(&manager, next_run) == 0);
    CHECK(mon_alert_manager_submit(manager, &fixture, 31, &alert) == MON_ALERT_EMITTED);
    CHECK(alert.id.run_id == next_run.run_id && alert.id.sequence == 1);
    mon_alert_manager_destroy(&manager);
    return 0;
}

static int duplicate_expiry(void)
{
    struct mon_alert_manager *manager = NULL;
    struct mon_dispatched_alert alert = {0};
    struct mon_alert_details reordered = fixture;
    reordered.rules[0] = fixture.rules[1];
    reordered.rules[1] = fixture.rules[0];
    reordered.evidence[0] = fixture.evidence[1];
    reordered.evidence[1] = fixture.evidence[0];
    CHECK(mon_alert_manager_create(&manager, config) == 0);
    CHECK(mon_alert_manager_submit(manager, &fixture, 0, &alert) == MON_ALERT_EMITTED);
    CHECK(mon_alert_manager_submit(manager, &reordered, 0, &alert) == MON_ALERT_SUPPRESSED_DUPLICATE);
    CHECK(mon_alert_manager_submit(manager, &reordered, 9, &alert) == MON_ALERT_SUPPRESSED_DUPLICATE);
    CHECK(alert.id.sequence == 1 && alert.emitted_monotonic_ns == 0);
    CHECK(mon_alert_manager_submit(manager, &reordered, 8, &alert) == -EINVAL);
    CHECK(mon_alert_manager_submit(manager, &reordered, 10, &alert) == MON_ALERT_EMITTED);
    CHECK(alert.id.sequence == 2 && alert.emitted_monotonic_ns == 10);
    reordered.evidence[0].observation = MON_ALERT_ATTEMPT;
    reordered.evidence[1].observation = MON_ALERT_SUCCEEDED;
    CHECK(mon_alert_manager_submit(manager, &reordered, 10, &alert) == MON_ALERT_EMITTED);
    CHECK(alert.id.sequence == 3);
    mon_alert_manager_destroy(&manager);
    return 0;
}

static int distinct_findings(void)
{
    struct mon_alert_manager *manager = NULL;
    struct mon_dispatched_alert alert;
    struct mon_alert_details details = fixture;
    strcpy(details.finding_key, "test-subject-A");
    CHECK(mon_alert_manager_create(&manager, config) == 0);
    CHECK(mon_alert_manager_submit(manager, &details, 20, &alert) == MON_ALERT_EMITTED);
    details.evidence[0].event_id = 99;
    ++details.score;
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_SUPPRESSED_DUPLICATE);
    details.evidence[0].observation = MON_ALERT_FAILED;
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_EMITTED);
    strcpy(details.finding_key, "test-subject-B");
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_EMITTED);
    ++details.process.start_ns;
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_EMITTED);
    strcpy(details.rules[0].id, "RULE_3");
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_EMITTED);
    details.process = (struct mon_alert_process){0};
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_EMITTED);
    CHECK(alert.details.process.tgid == 0);
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_SUPPRESSED_DUPLICATE);
    ++details.evidence[0].event_id;
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_EMITTED);
    details.process.tgid = 31;
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_EMITTED);
    ++details.evidence[0].event_id;
    CHECK(mon_alert_manager_submit(manager, &details, 21, &alert) == MON_ALERT_EMITTED);
    CHECK(alert.id.sequence == 9);
    mon_alert_manager_destroy(&manager);
    return 0;
}

static int bounded_capacity(void)
{
    struct mon_alert_manager *manager = NULL;
    struct mon_dispatched_alert alert;
    struct mon_alert_manager_config small = config;
    small.capacity = 2;
    CHECK(mon_alert_manager_create(&manager, small) == 0);
    CHECK(mon_alert_manager_submit(manager, &fixture, 10, &alert) == MON_ALERT_EMITTED);
    struct mon_alert_details details = fixture;
    details.evidence[0].event_id = 13;
    CHECK(mon_alert_manager_submit(manager, &details, 11, &alert) == MON_ALERT_EMITTED);
    for (uint64_t id = 14; id < 10014; ++id) {
        details.evidence[0].event_id = id;
        CHECK(mon_alert_manager_submit(manager, &details, 19, &alert) == MON_ALERT_THROTTLED_CAPACITY);
    }
    CHECK(alert.id.sequence == 2 && alert.details.evidence[0].event_id == 13);
    CHECK(mon_alert_manager_submit(manager, &fixture, 19, &alert) == MON_ALERT_SUPPRESSED_DUPLICATE);
    CHECK(mon_alert_manager_submit(manager, &details, 20, &alert) == MON_ALERT_EMITTED);
    CHECK(mon_alert_manager_submit(manager, &fixture, 20, &alert) == MON_ALERT_THROTTLED_CAPACITY);
    CHECK(mon_alert_manager_submit(manager, &fixture, 21, &alert) == MON_ALERT_EMITTED);
    CHECK(alert.id.sequence == 4);
    mon_alert_manager_destroy(&manager);
    return 0;
}

static int invalid_inputs(void)
{
    struct mon_alert_manager *manager = NULL;
    struct mon_dispatched_alert alert = {0};
    CHECK(mon_alert_manager_create(NULL, config) == -EINVAL);
    CHECK(mon_alert_manager_create(&manager, (struct mon_alert_manager_config){0, 1, 1}) == -EINVAL);
    CHECK(mon_alert_manager_create(&manager, (struct mon_alert_manager_config){1, 0, 1}) == -EINVAL);
    CHECK(mon_alert_manager_create(&manager, (struct mon_alert_manager_config){1, 1, 0}) == -EINVAL);
    CHECK(mon_alert_manager_create(&manager, (struct mon_alert_manager_config){
              1, 1, MON_ALERT_MAX_CAPACITY + 1}) == -EINVAL);
    CHECK(mon_alert_manager_submit(NULL, &fixture, 30, &alert) == -EINVAL);
    CHECK(mon_alert_manager_create(&manager, config) == 0);
    CHECK(mon_alert_manager_create(&manager, config) == -EINVAL);
    CHECK(mon_alert_manager_submit(manager, &fixture, 30, NULL) == -EINVAL);
    CHECK(mon_alert_manager_submit(manager, NULL, 30, &alert) == -EINVAL);
    struct mon_alert_details details = fixture;
    details.rule_count = 0;
    CHECK(mon_alert_manager_submit(manager, &details, 30, &alert) == -EINVAL);
    details.rule_count = MON_ALERT_MAX_RULES + 1;
    CHECK(!mon_alert_details_valid(&details));
    details = fixture;
    details.rules[0].id[0] = '\0';
    CHECK(!mon_alert_details_valid(&details));
    details.rules[0] = details.rules[1];
    CHECK(!mon_alert_details_valid(&details));
    details = fixture;
    details.evidence_count = 0;
    CHECK(!mon_alert_details_valid(&details));
    details.evidence_count = MON_DISPATCH_MAX_EVIDENCE + 1;
    CHECK(!mon_alert_details_valid(&details));
    details = fixture;
    details.evidence[0].event_id = 0;
    CHECK(!mon_alert_details_valid(&details));
    details.evidence[0] = details.evidence[1];
    CHECK(!mon_alert_details_valid(&details));
    details = fixture;
    details.evidence[0].observation = (enum mon_alert_observation)99;
    CHECK(!mon_alert_details_valid(&details));
    details = fixture;
    details.severity = (enum mon_alert_severity)99;
    CHECK(!mon_alert_details_valid(&details));
    details = fixture;
    details.explanation[0] = '\0';
    CHECK(!mon_alert_details_valid(&details));
    memset(details.explanation, 'x', sizeof(details.explanation));
    CHECK(!mon_alert_details_valid(&details));
    details = fixture;
    memset(details.finding_key, 'x', sizeof(details.finding_key));
    CHECK(!mon_alert_details_valid(&details));
    details = fixture;
    details.process.parent_tgid = details.process.tgid;
    CHECK(!mon_alert_details_valid(&details));
    details.process.parent_tgid = 0;
    CHECK(!mon_alert_details_valid(&details));
    details.process.tgid = 0;
    CHECK(!mon_alert_details_valid(&details));
    CHECK(alert.id.sequence == 0);
    CHECK(mon_alert_manager_submit(manager, &fixture, 29, &alert) == MON_ALERT_EMITTED);
    CHECK(alert.id.sequence == 1);
    mon_alert_manager_destroy(&manager);
    return 0;
}

static int formatting(void)
{
    struct mon_dispatched_alert alert = { .id = { 0x1234, 7 }, .emitted_monotonic_ns = 40, .details = fixture };
    char line[1024];
    FILE *stream = tmpfile();
    CHECK(stream);
    CHECK(mon_alert_print(stream, NULL) == -EINVAL);
    CHECK(mon_alert_print(NULL, &alert) == -EINVAL);
    CHECK(mon_alert_print(stream, &alert) == 0);
    alert.details.process = (struct mon_alert_process){0};
    alert.details.wall_time_known = false;
    alert.details.evidence[0].observation = MON_ALERT_OBSERVATION_UNKNOWN;
    alert.details.evidence[1].observation = MON_ALERT_FAILED;
    CHECK(mon_alert_print(stream, &alert) == 0);
    CHECK(fflush(stream) == 0 && fseek(stream, 0, SEEK_SET) == 0);
    CHECK(fgets(line, sizeof(line), stream));
    CHECK(strcmp(line, "ALERT severity=MEDIUM id=0000000000001234:7 score=42 emitted_monotonic_ns=40"
                       " wall_time=1970-01-01T00:00:01.000000002Z tgid=31 start_ns=21 parent_tgid=10"
                       " parent_start_ns=4 comm=\"test\\x1btool\" executable=\"/fixture/\\xff\""
                       " rule=\"RULE_1\" name=\"Rule \\\"one\\\"\" description=\"Test condition\\\\fixture\""
                       " rule=\"RULE_2\" evidence=[11:attempt/outcome=unknown,12:outcome=success]"
                       " explanation=\"Two observations\\x0a\\x09matched\"\n") == 0);
    CHECK(fgets(line, sizeof(line), stream));
    CHECK(strstr(line, "wall_time=unknown process=unknown"));
    CHECK(strstr(line, "evidence=[11:unknown,12:outcome=failure]"));
    CHECK(fgetc(stream) == EOF && !ferror(stream) && fclose(stream) == 0);
    stream = fopen("/dev/null", "r");
    CHECK(stream);
    CHECK(mon_alert_print(stream, &alert) == -EIO);
    CHECK(fclose(stream) == 0);
    return 0;
}

int main(void)
{
    return creation() || duplicate_expiry() || distinct_findings() || bounded_capacity() ||
           invalid_inputs() || formatting();
}
