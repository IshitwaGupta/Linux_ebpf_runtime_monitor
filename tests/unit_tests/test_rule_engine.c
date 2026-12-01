#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "monitor/monitor.h"

#ifndef MON_TEST_RULES_DIR
#define MON_TEST_RULES_DIR "rules"
#endif

static void make_connect(struct mon_net_connect_event *event, mon_u64 timestamp, mon_u16 port)
{
    memset(event, 0, sizeof(*event));
    event->hdr.schema_version = MON_SCHEMA_VERSION;
    event->hdr.event_type = MON_EVENT_NET_CONNECT;
    event->hdr.event_size = sizeof(*event);
    event->hdr.timestamp_ns = timestamp;
    event->hdr.start_time_ns = 1;
    event->hdr.pid = event->hdr.tid = 4242;
    event->hdr.flags = MON_FLAG_ENDPOINT_VALID | MON_FLAG_COMM_VALID | MON_FLAG_START_TIME_VALID;
    strcpy(event->hdr.comm, "curl");
    event->family = MON_AF_INET;
    event->protocol = MON_PROTO_UNKNOWN;
    event->dst_port = port;
    event->semantics = MON_NET_SEM_CONNECT_ATTEMPT;
    event->addr_len = 16;
    event->dst_addr[0] = 127;
    event->dst_addr[3] = 1;
}

static size_t evaluate_wire(struct mon_rule_engine *engine, struct mon_event_processor *processor,
                            const void *wire, size_t size, const struct mon_rule **matches)
{
    struct mon_decoded_event decoded;
    struct mon_enriched_event snapshot;
    assert(mon_decode_event(wire, size, &decoded) == MON_DECODE_OK);
    assert(mon_event_processor_record(processor, &decoded, &snapshot) != 0);
    size_t count = 0;
    assert(mon_rule_engine_evaluate(engine, &snapshot, matches, 16, &count) == 0);
    return count;
}

static bool contains_rule(const struct mon_rule **matches, size_t count, const char *id)
{
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(matches[i]->id, id)) return true;
    return false;
}

int main(void)
{
    struct mon_rule_set *rules = mon_rule_set_create();
    struct mon_rule_error error;
    assert(rules && mon_rule_set_load_dir(rules, MON_TEST_RULES_DIR, &error) == 0);
    assert(rules->count == 10);
    assert(mon_rule_set_validate(rules, &error) == 0);
    const struct mon_rule *rate_rule = mon_rule_find_by_id(rules, "NETWORK_004");
    assert(rate_rule && rate_rule->conditions.connection_attempt_limit == 8);
    assert(rate_rule->conditions.connection_exclude_loopback);
    assert(!mon_rule_find_by_id(rules, "NETWORK_002")->enabled);
    assert(!mon_rule_find_by_id(rules, "NETWORK_005")->enabled);

    char invalid_path[] = "/tmp/monitor-invalid-rule.XXXXXX";
    int fd = mkstemp(invalid_path);
    assert(fd >= 0);
    FILE *invalid = fdopen(fd, "w");
    assert(invalid);
    fputs("rules:\n  - id: INVALID_001\n    name: invalid\n    description: invalid\n"
          "    event_type: NETWORK_CONNECT\n    severity: HIGH\n    enabled: true\n"
          "    conditions:\n      unknown_operator: value\n", invalid);
    assert(fclose(invalid) == 0);
    size_t original_count = rules->count;
    assert(mon_rule_set_load_file(rules, invalid_path, &error) < 0);
    assert(rules->count == original_count && error.path[0] && error.message[0]);
    invalid = fopen(invalid_path, "w");
    assert(invalid);
    fputs("rules:\n  - id: EXACT_TEST\n    name: exact path\n    description: exact path\n"
          "    event_type: FILE_OPEN\n    severity: HIGH\n    enabled: true\n"
          "    conditions:\n      path_exact: [/etc/shadow, /etc/shadow-]\n", invalid);
    assert(fclose(invalid) == 0);
    assert(mon_rule_set_load_file(rules, invalid_path, &error) == 0);
    assert(unlink(invalid_path) == 0);

    struct mon_event_processor_config processor_config = {
        .tracker = {.capacity = 32, .idle_ttl_ns = 1000000000, .reorder_window_ns = 1000000},
        .history_capacity = 64,
    };
    struct mon_event_processor *processor = mon_event_processor_create(processor_config);
    struct mon_rule_engine *engine = mon_rule_engine_create(rules, processor, 32);
    assert(processor && engine);
    bool rate_alert = false, restricted_match = false;
    for (mon_u64 i = 1; i <= 8; ++i) {
        struct mon_net_connect_event wire;
        make_connect(&wire, i * 1000000000, i == 1 ? 23 : 4444);
        memset(wire.dst_addr, 0, sizeof(wire.dst_addr));
        wire.dst_addr[0] = 198;
        wire.dst_addr[1] = 18;
        struct mon_decoded_event decoded;
        assert(mon_decode_event(&wire, sizeof(wire), &decoded) == MON_DECODE_OK);
        struct mon_enriched_event snapshot;
        assert(mon_event_processor_record(processor, &decoded, &snapshot) == i);
        const struct mon_rule *matches[16];
        size_t count = 0;
        assert(mon_rule_engine_evaluate(engine, &snapshot, matches, 16, &count) == 0);
        for (size_t m = 0; m < count; ++m) {
            if (!strcmp(matches[m]->id, "NETWORK_004")) rate_alert = (i == 8);
            if (!strcmp(matches[m]->id, "NETWORK_003") && i == 1) restricted_match = true;
        }
        assert((i == 8) == rate_alert || i != 8);
    }
    assert(rate_alert && restricted_match);
    struct mon_net_connect_event destination;
    make_connect(&destination, UINT64_C(9000000000), 443);
    destination.dst_addr[0] = 198;
    destination.dst_addr[1] = 51;
    destination.dst_addr[2] = 100;
    destination.dst_addr[3] = 77;
    struct mon_decoded_event decoded;
    struct mon_enriched_event snapshot;
    assert(mon_decode_event(&destination, sizeof(destination), &decoded) == MON_DECODE_OK);
    assert(mon_event_processor_record(processor, &decoded, &snapshot) == 9);
    const struct mon_rule *matches[16];
    size_t count = 0;
    assert(mon_rule_engine_evaluate(engine, &snapshot, matches, 16, &count) == 0);
    bool destination_match = false;
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(matches[i]->id, "NETWORK_005")) destination_match = true;
    assert(!destination_match);
    for (size_t i = 0; i < rules->count; ++i)
        if (!strcmp(rules->rules[i].id, "NETWORK_005"))
            rules->rules[i].enabled = true;
    assert(mon_rule_matches_event(mon_rule_find_by_id(rules, "NETWORK_005"), &snapshot, NULL));

    struct mon_process_exec_event exec = {
        .hdr = {.schema_version = MON_SCHEMA_VERSION, .event_type = MON_EVENT_PROCESS_EXEC,
                .event_size = sizeof(exec), .timestamp_ns = UINT64_C(11000000000),
                .pid = 100, .tid = 100, .flags = MON_FLAG_PATH_VALID | MON_FLAG_COMM_VALID},
        .old_pid = 100,
    };
    strcpy(exec.hdr.comm, "bash");
    strcpy(exec.filename, "/tmp/suspicious");
    exec.filename_len = (mon_u16)strlen(exec.filename);
    count = evaluate_wire(engine, processor, &exec, sizeof(exec), matches);
    assert(contains_rule(matches, count, "PROCESS_001"));
    assert(contains_rule(matches, count, "PROCESS_002"));

    struct mon_file_open_event file = {
        .hdr = {.schema_version = MON_SCHEMA_VERSION, .event_type = MON_EVENT_FILE_OPEN,
                .event_size = sizeof(file), .timestamp_ns = UINT64_C(12000000000),
                .pid = 101, .tid = 101, .flags = MON_FLAG_PATH_VALID},
        .syscall_kind = MON_FILE_SYSCALL_OPENAT,
    };
    strcpy(file.path, "/etc/shadow");
    file.path_len = (mon_u16)strlen(file.path);
    count = evaluate_wire(engine, processor, &file, sizeof(file), matches);
    assert(contains_rule(matches, count, "FILE_001"));
    assert(contains_rule(matches, count, "EXACT_TEST"));

    struct mon_cred_change_event credential = {
        .hdr = {.schema_version = MON_SCHEMA_VERSION, .event_type = MON_EVENT_CRED_CHANGE,
                .event_size = sizeof(credential), .timestamp_ns = UINT64_C(13000000000),
                .pid = 102, .tid = 102},
        .operation = MON_CRED_OP_SETUID, .nargs = 1, .requested = {1000},
    };
    count = evaluate_wire(engine, processor, &credential, sizeof(credential), matches);
    assert(contains_rule(matches, count, "PRIVILEGE_001"));
    destination.family = MON_AF_INET6;
    destination.addr_len = 24;
    memset(destination.dst_addr, 0, sizeof(destination.dst_addr));
    destination.dst_addr[0] = 0x20;
    destination.dst_addr[1] = 0x01;
    destination.dst_addr[2] = 0x0d;
    destination.dst_addr[3] = 0xb8;
    destination.dst_addr[5] = 0x42;
    destination.dst_addr[15] = 1;
    destination.hdr.timestamp_ns = UINT64_C(14000000000);
    assert(mon_decode_event(&destination, sizeof(destination), &decoded) == MON_DECODE_OK);
    assert(mon_event_processor_record(processor, &decoded, &snapshot) == 13);
    count = 0;
    assert(mon_rule_engine_evaluate(engine, &snapshot, matches, 16, &count) == 0);
    destination_match = false;
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(matches[i]->id, "NETWORK_005")) destination_match = true;
    assert(destination_match);
    for (mon_u64 i = 0; i < 12; ++i) {
        struct mon_net_connect_event loopback;
        make_connect(&loopback, UINT64_C(15000000000) + i, 443);
        if (i % 3) {
            loopback.family = MON_AF_INET6;
            loopback.addr_len = 24;
            memset(loopback.dst_addr, 0, sizeof(loopback.dst_addr));
            loopback.dst_addr[15] = 1;
            if (i % 3 == 2) {
                loopback.dst_addr[10] = loopback.dst_addr[11] = 0xff;
                loopback.dst_addr[12] = 127;
            }
        }
        count = evaluate_wire(engine, processor, &loopback, sizeof(loopback), matches);
        assert(!contains_rule(matches, count, "NETWORK_002"));
        assert(!contains_rule(matches, count, "NETWORK_004"));
    }
    file.hdr.timestamp_ns = UINT64_C(16000000000);
    strcpy(file.path, "/etc/shadow/index");
    file.path_len = (mon_u16)strlen(file.path);
    count = evaluate_wire(engine, processor, &file, sizeof(file), matches);
    assert(contains_rule(matches, count, "FILE_001") && !contains_rule(matches, count, "EXACT_TEST"));
    ++file.hdr.timestamp_ns;
    strcpy(file.path, "/etc/shadow-");
    file.path_len = (mon_u16)strlen(file.path);
    count = evaluate_wire(engine, processor, &file, sizeof(file), matches);
    assert(!contains_rule(matches, count, "FILE_001") && contains_rule(matches, count, "EXACT_TEST"));
    ++file.hdr.timestamp_ns;
    file.path_len = 0;
    file.path[0] = '\0';
    file.hdr.flags &= ~MON_FLAG_PATH_VALID;
    count = evaluate_wire(engine, processor, &file, sizeof(file), matches);
    assert(!contains_rule(matches, count, "EXACT_TEST"));
    mon_rule_engine_destroy(&engine);
    mon_event_processor_destroy(processor);
    mon_rule_set_destroy(rules);
    puts("YAML rules matched process, file, privilege, IPv4/IPv6 network and rate fixtures");
    return 0;
}
