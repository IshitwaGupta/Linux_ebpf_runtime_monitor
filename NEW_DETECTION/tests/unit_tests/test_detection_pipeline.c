#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "detection/detection.h"

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "line %d: %s failed\n", __LINE__, #c); return 1; } } while (0)

#ifndef MON_TEST_RULES_DIR
#define MON_TEST_RULES_DIR "rules"
#endif

static struct mon_process_id parent_of_table[8];

static bool parent_lookup(void *ctx, struct mon_process_id child, struct mon_process_id *parent)
{
    (void)ctx;
    for (int i = 0; i < 8; i += 2) {
        if (parent_of_table[i].tgid == child.tgid) {
            *parent = parent_of_table[i + 1];
            return true;
        }
    }
    return false;
}

static mon_u64 clock_fixed(void *ctx) { (void)ctx; return UINT64_C(1800000000000000000); }

static struct mon_enriched_event base(mon_u16 type, mon_u32 pid, mon_u64 start, mon_u64 ts, const char *comm)
{
    struct mon_enriched_event e;
    memset(&e, 0, sizeof(e));
    e.event.header = (struct mon_event_header){
        .schema_version = MON_SCHEMA_VERSION, .event_type = type, .timestamp_ns = ts, .pid = pid, .tid = pid,
        .uid = 1000, .start_time_ns = start,
        .flags = MON_FLAG_START_TIME_VALID | MON_FLAG_COMM_VALID,
    };
    snprintf(e.event.header.comm, sizeof(e.event.header.comm), "%s", comm);
    e.process.subject.id = (struct mon_process_id){pid, start};
    e.process.subject.status = MON_PROCESS_TRACKED;
    return e;
}

static size_t exec_event(struct mon_detection *d, mon_event_id id, mon_u32 pid, mon_u64 ts, const char *comm, const char *path)
{
    struct mon_enriched_event e = base(MON_EVENT_PROCESS_EXEC, pid, 100 + pid, ts, comm);
    e.id = id;
    e.event.header.flags |= MON_FLAG_PATH_VALID;
    snprintf(e.event.wire.exec.filename, MON_MAX_PATH_LEN, "%s", path);
    e.event.wire.exec.filename_len = (mon_u16)strlen(path);
    return mon_detection_process(d, &e);
}

static size_t file_event(struct mon_detection *d, mon_event_id id, mon_u32 pid, mon_u64 ts, const char *path)
{
    struct mon_enriched_event e = base(MON_EVENT_FILE_OPEN, pid, 100 + pid, ts, "x");
    e.id = id;
    e.event.header.flags |= MON_FLAG_PATH_VALID;
    e.event.wire.file.syscall_kind = MON_FILE_SYSCALL_OPENAT;
    snprintf(e.event.wire.file.path, MON_MAX_PATH_LEN, "%s", path);
    e.event.wire.file.path_len = (mon_u16)strlen(path);
    return mon_detection_process(d, &e);
}

static size_t net_event(struct mon_detection *d, mon_event_id id, mon_u32 pid, mon_u64 ts, mon_u16 port)
{
    struct mon_enriched_event e = base(MON_EVENT_NET_CONNECT, pid, 100 + pid, ts, "x");
    e.id = id;
    e.event.header.flags |= MON_FLAG_ENDPOINT_VALID;
    e.event.wire.net = (struct mon_net_connect_event){
        .family = MON_AF_INET, .dst_port = port, .semantics = MON_NET_SEM_CONNECT_ATTEMPT, .addr_len = 16,
        .dst_addr = {127, 0, 0, 1},
    };
    return mon_detection_process(d, &e);
}

int main(void)
{
    char error[256];
    struct mon_detection_config cfg;
    mon_detection_config_default(&cfg);
    cfg.rules_path = MON_TEST_RULES_DIR;
    cfg.alerts.wall_clock_ns = clock_fixed;
    struct mon_detection *d = mon_detection_create(&cfg, error, sizeof(error));
    if (!d) { fprintf(stderr, "create: %s\n", error); return 1; }
    CHECK(mon_detection_enabled_rule_count(d) == 7);
    parent_of_table[0] = (struct mon_process_id){20, 120};
    parent_of_table[1] = (struct mon_process_id){10, 110};
    mon_detection_set_ancestry(d, parent_lookup, NULL);

    FILE *json = tmpfile();
    CHECK(json && mon_alert_manager_add_jsonl_sink(mon_detection_alerts(d), json, MON_SEVERITY_LOW) == 0);

    /* Benign: an ordinary command opening a normal file raises nothing. */
    CHECK(file_event(d, 1, 99, 1000, "/home/user/notes.txt") == 0);
    CHECK(net_event(d, 2, 99, 1100, 8080) == 1); /* local-connection LOW only */

    /* Attack chain: pid 10 execs from /tmp, reads shadow; child pid 20 (a shell) connects to :4444. */
    CHECK(exec_event(d, 3, 10, 2000000000, "dropper", "/tmp/dropper") == 1);
    CHECK(file_event(d, 4, 10, 3000000000, "/etc/shadow") == 1);
    CHECK(exec_event(d, 5, 20, 4000000000, "bash", "/usr/bin/bash") == 2); /* PROCESS_002 + CORR_002 */
    CHECK(net_event(d, 6, 20, 5000000000, 4444) >= 2); /* NETWORK_001/002 + CORR_001 */

    struct mon_alert_manager *m = mon_detection_alerts(d);
    bool corr001 = false, corr002 = false, corr004 = false;
    for (mon_u64 id = 1; id <= mon_alert_manager_total(m); ++id) {
        const struct mon_alert *a = mon_alert_manager_peek(m, id);
        corr001 = corr001 || strcmp(a->rule_id, "CORR_001") == 0;
        corr002 = corr002 || strcmp(a->rule_id, "CORR_002") == 0;
        corr004 = corr004 || strcmp(a->rule_id, "CORR_004") == 0;
        if (strcmp(a->rule_id, "CORR_001") == 0) {
            CHECK(a->severity == MON_SEVERITY_CRITICAL && a->score == 100);
            CHECK(a->evidence_count >= 4 && a->origin.tgid == 10);
        }
    }
    CHECK(corr001 && corr002 && !corr004); /* CORR_004 suppressed by CORR_001 */

    /* Repeats are merged, not re-alerted. */
    mon_u64 before = mon_alert_manager_total(m);
    CHECK(file_event(d, 7, 10, 6000000000, "/etc/shadow") == 0);
    CHECK(mon_alert_manager_total(m) == before);
    mon_detection_flush(d);

    rewind(json);
    char line[8192]; int lines = 0, saw_corr = 0;
    while (fgets(line, sizeof(line), json)) {
        ++lines;
        saw_corr += strstr(line, "\"rule_id\":\"CORR_001\"") != NULL;
        CHECK(line[0] == '{' && strstr(line, "\"schema\":\"mon.alert.v1\""));
    }
    CHECK(lines >= 8 && saw_corr == 1);
    fclose(json);

    /* Broken YAML is rejected with a located message. */
    struct mon_rule_engine *e = mon_rule_engine_create();
    const char *bad = "rules:\n  - id: X\n    event_type: FILE_OPEN\n    severity: HIGH\n    conditions:\n      bogus_op: [a]\n";
    CHECK(mon_rule_engine_load_buffer(e, "bad.yaml", bad, strlen(bad), error, sizeof(error)) == -1);
    CHECK(strstr(error, "bad.yaml:6") && strstr(error, "unknown condition"));
    mon_rule_engine_destroy(e);

    mon_detection_report(d, stdout);
    mon_detection_destroy(d);
    puts("test_detection_pipeline: OK");
    return 0;
}
