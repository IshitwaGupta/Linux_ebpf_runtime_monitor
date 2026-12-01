#define _POSIX_C_SOURCE 200809L

#include "monitor/monitor.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SEC UINT64_C(1000000000)

struct fixture {
    struct mon_event_processor *processor;
    struct mon_detector *detector;
    struct mon_alert alerts[8];
    size_t count;
};

static void start(struct fixture *fixture, const struct mon_rule_set *rules,
                  const struct mon_daemon_config *config)
{
    fixture->processor = mon_event_processor_create(config->processor);
    assert(fixture->processor);
    fixture->detector = mon_detector_create(rules, fixture->processor, config->detector);
    assert(fixture->detector);
}

static void stop(struct fixture *fixture)
{
    mon_detector_destroy(fixture->detector);
    mon_event_processor_destroy(fixture->processor);
}

static struct mon_event_header header(enum mon_event_type type, size_t size,
                                     unsigned pid, mon_u64 generation, mon_u64 time)
{
    return (struct mon_event_header){
        .schema_version = MON_SCHEMA_VERSION, .event_type = type, .event_size = (mon_u32)size,
        .pid = pid, .tid = pid, .timestamp_ns = time, .start_time_ns = generation,
        .flags = generation ? MON_FLAG_START_TIME_VALID : 0,
    };
}

static void feed(struct fixture *fixture, const void *wire, size_t size)
{
    struct mon_decoded_event event;
    struct mon_enriched_event snapshot;
    assert(mon_decode_event(wire, size, &event) == MON_DECODE_OK);
    assert(mon_event_processor_record(fixture->processor, &event, &snapshot));
    assert(mon_detector_evaluate(fixture->detector, &snapshot, fixture->alerts, 8, &fixture->count) == 0);
}

static void execute_as(struct fixture *fixture, unsigned pid, mon_u64 generation, mon_u64 time,
                       const char *path, const char *comm)
{
    struct mon_process_exec_event wire = {
        .hdr = header(MON_EVENT_PROCESS_EXEC, sizeof(wire), pid, generation, time),
        .old_pid = pid,
    };
    wire.hdr.flags |= MON_FLAG_PATH_VALID | MON_FLAG_COMM_VALID;
    strcpy(wire.hdr.comm, comm);
    strcpy(wire.filename, path);
    wire.filename_len = (mon_u16)strlen(path);
    feed(fixture, &wire, sizeof(wire));
}

static void execute(struct fixture *fixture, unsigned pid, mon_u64 generation, mon_u64 time,
                    const char *path)
{
    execute_as(fixture, pid, generation, time, path, "bash");
}

static void attempt_exec(struct fixture *fixture, unsigned pid, mon_u64 generation, mon_u64 time)
{
    struct mon_process_exec_attempt_event wire = {
        .hdr = header(MON_EVENT_PROCESS_EXEC_ATTEMPT, sizeof(wire), pid, generation, time),
        .path = "/tmp/fixture",
    };
    wire.hdr.flags |= MON_FLAG_PATH_VALID;
    wire.path_len = (mon_u16)strlen(wire.path);
    feed(fixture, &wire, sizeof(wire));
}

static void file_open(struct fixture *fixture, unsigned pid, mon_u64 generation, mon_u64 time)
{
    struct mon_file_open_event wire = {
        .hdr = header(MON_EVENT_FILE_OPEN, sizeof(wire), pid, generation, time),
        .syscall_kind = MON_FILE_SYSCALL_OPENAT,
        .path = "/tmp/fixture",
    };
    wire.hdr.flags |= MON_FLAG_PATH_VALID;
    wire.path_len = (mon_u16)strlen(wire.path);
    feed(fixture, &wire, sizeof(wire));
}

static void connect_attempt(struct fixture *fixture, unsigned pid, mon_u64 generation, mon_u64 time,
                            unsigned parent)
{
    struct mon_net_connect_event wire = {
        .hdr = header(MON_EVENT_NET_CONNECT, sizeof(wire), pid, generation, time),
        .family = MON_AF_INET, .dst_port = 4444, .addr_len = 16,
        .semantics = MON_NET_SEM_CONNECT_ATTEMPT, .dst_addr = {127, 0, 0, 1},
    };
    wire.hdr.flags |= MON_FLAG_ENDPOINT_VALID;
    if (parent) {
        wire.hdr.ppid = parent;
        wire.hdr.flags |= MON_FLAG_PPID_VALID;
    }
    feed(fixture, &wire, sizeof(wire));
}

static void fork_child(struct fixture *fixture, unsigned parent, mon_u64 generation,
                       unsigned child, mon_u64 start)
{
    struct mon_process_fork_event wire = {
        .hdr = header(MON_EVENT_PROCESS_FORK, sizeof(wire), parent, generation, start + 1),
        .creator_tgid = parent, .creator_tid = parent,
        .child_tgid = child, .child_tid = child, .child_start_time_ns = start, .child_ppid = parent,
    };
    wire.hdr.flags |= MON_FLAG_CHILD_ID_VALID | MON_FLAG_CHILD_PPID_VALID;
    feed(fixture, &wire, sizeof(wire));
}

static const struct mon_alert *correlated(const struct fixture *fixture)
{
    for (size_t i = 0; i < fixture->count; ++i)
        if (fixture->alerts[i].correlation != MON_CORR_NONE)
            return &fixture->alerts[i];
    return NULL;
}

static void write_yaml(const char *path, const char *text)
{
    FILE *file = fopen(path, "w");
    assert(file && fputs(text, file) >= 0 && fclose(file) == 0);
}

static void check_configuration(struct mon_daemon_config *config)
{
    char path[] = "/tmp/monitor-detector-config.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && close(fd) == 0);
    struct mon_rule_error error;
    char message[128];
    assert(mon_daemon_config_validate(config, message, sizeof(message)) && !message[0]);
    config->demo_root = "/tmp/fixture";
    assert(!mon_daemon_config_validate(config, message, sizeof(message)) && message[0]);
    config->demo_root = NULL;

    write_yaml(path, "detector:\n  threshold_low: 60\n  threshold_medium: 70\n"
                     "  threshold_high: 85\n  threshold_critical: 100\n  per_rule_cap: 50\n"
                     "  correlation_window_ns: 9000000000\n  alert_cooldown_ns: 0\n");
    assert(mon_detector_config_load_file(&config->detector, path, &error) == 0);
    assert(mon_severity_for_score(&config->detector, 69) == MON_SEVERITY_LOW);
    assert(mon_severity_for_score(&config->detector, 70) == MON_SEVERITY_MEDIUM);
    assert(mon_severity_for_score(&config->detector, 85) == MON_SEVERITY_HIGH);
    assert(mon_severity_for_score(&config->detector, 100) == MON_SEVERITY_CRITICAL);

    write_yaml(path, "detector:\n  threshold_low: 90\n");
    assert(mon_detector_config_load_file(&config->detector, path, &error) < 0 && error.line);
    assert(config->detector.threshold_low == 60);
    write_yaml(path, "detector: {}\n---\ndetector: {}\n");
    assert(mon_detector_config_load_file(&config->detector, path, &error) < 0);
    write_yaml(path, "detector:\n  threshold_low: 90\n  threshold_low: 60\n");
    assert(mon_detector_config_load_file(&config->detector, path, &error) < 0);
    assert(unlink(path) == 0);
}

static void check_scoring(struct mon_rule_set *rules, struct mon_daemon_config config)
{
    check_configuration(&config);
    struct fixture fixture;
    start(&fixture, rules, &config);
    execute(&fixture, 51, 1, SEC, "/tmp/fixture");
    assert(fixture.count == 0);
    file_open(&fixture, 51, 1, 2 * SEC);
    assert(fixture.count == 0);
    connect_attempt(&fixture, 51, 1, 3 * SEC, 0);
    const struct mon_alert *alert = correlated(&fixture);
    assert(fixture.count == 1 && alert && alert->risk_score == 85 && alert->severity == MON_SEVERITY_HIGH);
    assert(alert->correlation == MON_CORR_PROCESS_BURST && alert->trigger_event_id == 3);
    assert(alert->evidence_count == 3 && alert->evidence_ids[0] == 1 && alert->evidence_ids[2] == 3);
    assert(alert->assessment.factor_count == 3 && alert->assessment.factors[0].capped);
    struct mon_risk_assessment score;
    assert(mon_detector_process_score(fixture.detector, (struct mon_process_id){51, 1}, &score));
    assert(score.total_score == 85 && score.factor_count == 3);
    connect_attempt(&fixture, 51, 1, 4 * SEC, 0);
    assert(mon_detector_process_score(fixture.detector, (struct mon_process_id){51, 1}, &score));
    assert(score.total_score == 85);
    mon_detector_advance(fixture.detector, 20 * SEC);
    assert(!mon_detector_process_score(fixture.detector, (struct mon_process_id){51, 1}, &score));
    stop(&fixture);
}

static void check_sequences(const struct mon_rule_set *rules, const struct mon_daemon_config *config)
{
    struct fixture fixture;
    start(&fixture, rules, config);
    /* Late delivery is accepted when capture timestamps prove the ordering. */
    execute(&fixture, 60, 1, SEC, "/tmp/fixture");
    connect_attempt(&fixture, 60, 1, 3 * SEC, 0);
    assert(!correlated(&fixture));
    file_open(&fixture, 60, 1, 2 * SEC);
    assert(correlated(&fixture) && correlated(&fixture)->evidence_ids[1] == 3);
    connect_attempt(&fixture, 60, 1, 4 * SEC, 0);
    assert(!correlated(&fixture)); /* Same severity is in cooldown. */
    file_open(&fixture, 60, 5 * SEC, 6 * SEC);
    connect_attempt(&fixture, 60, 5 * SEC, 7 * SEC, 0);
    assert(!correlated(&fixture)); /* Reused PID. */
    connect_attempt(&fixture, 60, 0, 8 * SEC, 0);
    assert(!correlated(&fixture) && fixture.alerts[0].process_generation_unknown);

    execute(&fixture, 61, 2, 9 * SEC, "/usr/bin/bash");
    file_open(&fixture, 61, 2, 10 * SEC);
    connect_attempt(&fixture, 61, 2, 11 * SEC, 0);
    assert(!correlated(&fixture)); /* Weak signals alone. */
    execute(&fixture, 62, 3, 12 * SEC, "/tmp/fixture");
    file_open(&fixture, 62, 3, 13 * SEC);
    connect_attempt(&fixture, 63, 4, 14 * SEC, 0);
    assert(!correlated(&fixture)); /* Unrelated PID. */
    connect_attempt(&fixture, 62, 3, 14 * SEC + 1, 0);
    connect_attempt(&fixture, 65, 13 * SEC + 1, 14 * SEC + 1, 62);
    assert(!correlated(&fixture)); /* Observed PPID is weaker than a proven fork edge. */
    fork_child(&fixture, 62, 3, 64, 15 * SEC);
    connect_attempt(&fixture, 64, 15 * SEC, 16 * SEC, 62);
    const struct mon_alert *alert = correlated(&fixture);
    assert(alert && alert->correlation == MON_CORR_ANCESTRY_CHAIN && alert->ancestor.tgid == 62);
    assert(alert->process.id.tgid == 64 && alert->risk_score == 100);
    assert(alert->assessment.factors[3].points == 15 && !alert->assessment.factors[3].rule_id[0]);
    connect_attempt(&fixture, 62, 3, 60 * SEC, 0);
    assert(!correlated(&fixture)); /* Expired sequence. */
    struct mon_detector_stats stats;
    mon_detector_get_stats(fixture.detector, &stats);
    assert(stats.ancestry_correlations == 1 && stats.alerts_suppressed > 0);
    stop(&fixture);
}

static void check_exec_pair(const struct mon_rule_set *rules, const struct mon_daemon_config *config)
{
    struct fixture fixture;
    start(&fixture, rules, config);
    attempt_exec(&fixture, 70, 1, SEC);
    file_open(&fixture, 70, 1, SEC + 1);
    connect_attempt(&fixture, 70, 1, SEC + 2, 0);
    assert(!correlated(&fixture)); /* An attempt cannot stand in for an executed image. */
    execute(&fixture, 70, 1, SEC + 3, "/tmp/fixture");
    struct mon_risk_assessment score;
    assert(!correlated(&fixture)); /* The exec timestamp follows the file and connection. */
    assert(mon_detector_process_score(fixture.detector, (struct mon_process_id){70, 1}, &score));
    assert(score.total_score == 110 && score.factor_count == 3);
    struct mon_detector_stats stats;
    mon_detector_get_stats(fixture.detector, &stats);
    assert(stats.exec_pairs_deduplicated == 1);
    stop(&fixture);
}

static void check_tagged_sequences(const struct mon_rule_set *rules,
                                   const struct mon_daemon_config *config)
{
    struct fixture fixture;
    start(&fixture, rules, config);
    execute(&fixture, 101, 1, 2 * SEC, "/tmp/fixture");
    assert(!correlated(&fixture)); /* Two tags on one record cannot fill two stages. */
    execute(&fixture, 103, 1, 3 * SEC, "/usr/bin/bash");
    assert(!correlated(&fixture)); /* Another process cannot supply the second stage. */
    execute(&fixture, 101, 0, 4 * SEC, "/usr/bin/bash");
    assert(!correlated(&fixture)); /* Missing generation. */
    execute(&fixture, 101, 5 * SEC, 6 * SEC, "/usr/bin/bash");
    assert(!correlated(&fixture)); /* Reused process ID. */
    execute(&fixture, 102, 1, 8 * SEC, "/usr/bin/bash");
    assert(!correlated(&fixture));
    execute(&fixture, 102, 1, 7 * SEC, "/tmp/fixture");
    const struct mon_alert *alert = correlated(&fixture);
    assert(alert && !strcmp(alert->correlation_pattern, "CORR_002"));
    assert(alert->evidence_count == 2 && alert->evidence_ids[0] == 6 && alert->evidence_ids[1] == 5);
    execute_as(&fixture, 102, 1, 7 * SEC + 1, "/tmp/fixture", "fixture");
    assert(!correlated(&fixture)); /* The terminal observation already produced a finding. */
    execute(&fixture, 102, 1, 40 * SEC, "/usr/bin/bash");
    assert(!correlated(&fixture)); /* The effective window is thirty seconds. */
    stop(&fixture);
}

int main(void)
{
    struct mon_daemon_config config = mon_daemon_config_defaults("test-object");
    struct mon_rule_set *rules = mon_rule_set_create();
    struct mon_rule_error error;
    assert(rules && mon_rule_set_load_dir(rules, MON_TEST_RULES_DIR, &error) == 0);
    char path[] = "/tmp/monitor-detector-rule.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0 && close(fd) == 0);
    write_yaml(path, "rules:\n  - id: ATTEMPT_TEST\n    name: Test attempt\n    description: Exec attempt\n"
                     "    event_type: PROCESS_EXEC_ATTEMPT\n    severity: HIGH\n    enabled: true\n"
                     "    weight: 60\n    correlation_window_ns: 3000000000\n"
                     "    conditions:\n      path_prefix: /tmp/\n");
    assert(mon_rule_set_load_file(rules, path, &error) == 0 && unlink(path) == 0);
    const struct mon_rule *attempt = mon_rule_find_by_id(rules, "ATTEMPT_TEST");
    assert(attempt && attempt->weight == 60 && attempt->correlation_window_ns == 3 * SEC);
    /* Give the successful exec a weight above the custom cap. */
    for (size_t i = 0; i < rules->count; ++i)
        if (!strcmp(rules->rules[i].id, "PROCESS_001"))
            rules->rules[i].weight = 75;
    check_scoring(rules, config);
    for (size_t i = 0; i < rules->count; ++i)
        if (!strcmp(rules->rules[i].id, "PROCESS_001"))
            rules->rules[i].weight = 0;
    check_sequences(rules, &config);
    check_tagged_sequences(rules, &config);
    /* The same-event shell match is deliberately not credited a second time. */
    for (size_t i = 0; i < rules->count; ++i)
        if (!strcmp(rules->rules[i].id, "PROCESS_001"))
            rules->rules[i].weight = 75;
    check_exec_pair(rules, &config);
    mon_rule_set_destroy(rules);
    puts("Detector scoring, thresholds, ancestry, timing and duplicate suppression passed");
    return 0;
}
