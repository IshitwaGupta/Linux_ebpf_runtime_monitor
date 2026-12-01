#include "alert_logger.h"
#include "alert_manager.h"
#include "event_logger.h"
#include "monitor/event_processor.h"

#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static int log_wire(struct mon_event_processor *processor, struct mon_log_outputs *outputs,
                    uint64_t run_id, const void *wire, size_t size, mon_event_id *id)
{
    struct mon_decoded_event decoded;
    struct mon_enriched_event snapshot;
    CHECK(mon_decode_event(wire, size, &decoded) == MON_DECODE_OK);
    *id = mon_event_processor_record(processor, &decoded, &snapshot);
    CHECK(*id && snapshot.id == *id);
    CHECK(mon_log_structured_event(outputs, run_id, &snapshot) == 0);
    return 0;
}

static int generate_run(struct mon_log_outputs *outputs, uint64_t run_id)
{
    struct mon_event_processor_config config = {
        .tracker = {.capacity = 8, .idle_ttl_ns = 100, .reorder_window_ns = 10},
        .history_capacity = 4,
    };
    struct mon_event_processor *processor = mon_event_processor_create(config);
    CHECK(processor);
    const struct mon_event_header subject = {
        .schema_version = MON_SCHEMA_VERSION, .timestamp_ns = 10, .start_time_ns = 5,
        .pid = 31, .tid = 31, .uid = 1000, .gid = 1000,
        .flags = MON_FLAG_START_TIME_VALID | MON_FLAG_COMM_VALID, .comm = "fixture\n",
    };
    struct mon_process_exec_attempt_event attempt = {.hdr = subject, .path_len = 1, .path = "\xff"};
    attempt.hdr.event_size = sizeof(attempt);
    attempt.hdr.event_type = MON_EVENT_PROCESS_EXEC_ATTEMPT;
    attempt.hdr.flags |= MON_FLAG_PATH_VALID;
    mon_event_id attempt_id;
    CHECK(log_wire(processor, outputs, run_id, &attempt, sizeof(attempt), &attempt_id) == 0);

    struct mon_process_exec_event exec = {.hdr = subject, .old_pid = 31, .filename_len = 3, .filename = "x\"y"};
    exec.hdr.event_size = sizeof(exec);
    exec.hdr.event_type = MON_EVENT_PROCESS_EXEC;
    exec.hdr.timestamp_ns = 11;
    exec.hdr.flags |= MON_FLAG_PATH_VALID;
    mon_event_id exec_id;
    CHECK(log_wire(processor, outputs, run_id, &exec, sizeof(exec), &exec_id) == 0);

    struct mon_process_fork_event fork = {
        .hdr = subject, .creator_tgid = 31, .creator_tid = 31, .child_tgid = 45,
        .child_tid = 45, .child_start_time_ns = 18, .child_ppid = 31,
    };
    fork.hdr.event_size = sizeof(fork);
    fork.hdr.event_type = MON_EVENT_PROCESS_FORK;
    fork.hdr.timestamp_ns = 20;
    fork.hdr.flags |= MON_FLAG_CHILD_ID_VALID | MON_FLAG_CHILD_PPID_VALID;
    mon_event_id id;
    CHECK(log_wire(processor, outputs, run_id, &fork, sizeof(fork), &id) == 0);

    struct mon_event_header child = subject;
    child.pid = child.tid = 45;
    child.start_time_ns = 18;
    child.ppid = 31;
    child.flags |= MON_FLAG_PPID_VALID;
    struct mon_file_open_event file = {
        .hdr = child, .syscall_kind = MON_FILE_SYSCALL_OPENAT2, .dfd = -100, .open_flags = UINT64_MAX,
        .mode = 0, .resolve = 8, .path_len = 3, .path = "a\nb",
    };
    file.hdr.event_size = sizeof(file);
    file.hdr.event_type = MON_EVENT_FILE_OPEN;
    file.hdr.timestamp_ns = 21;
    file.hdr.flags |= MON_FLAG_OPEN_FLAGS_VALID | MON_FLAG_OPEN_MODE_VALID | MON_FLAG_RESOLVE_VALID | MON_FLAG_PATH_VALID;
    mon_event_id file_id;
    CHECK(log_wire(processor, outputs, run_id, &file, sizeof(file), &file_id) == 0);

    struct mon_net_connect_event net = {
        .hdr = child, .semantics = MON_NET_SEM_CONNECT_ATTEMPT, .family = MON_AF_INET, .fd = 0,
        .dst_port = 4444, .dst_addr = {127, 0, 0, 1}, .addr_len = 16,
    };
    net.hdr.event_size = sizeof(net);
    net.hdr.event_type = MON_EVENT_NET_CONNECT;
    net.hdr.timestamp_ns = 22;
    net.hdr.flags |= MON_FLAG_ENDPOINT_VALID;
    mon_event_id network_id;
    CHECK(log_wire(processor, outputs, run_id, &net, sizeof(net), &network_id) == 0);
    net.family = MON_AF_INET6;
    net.addr_len = 24;
    memset(net.dst_addr, 0, sizeof(net.dst_addr));
    net.dst_addr[15] = 1;
    ++net.hdr.timestamp_ns;
    CHECK(log_wire(processor, outputs, run_id, &net, sizeof(net), &id) == 0);

    net.hdr.flags = MON_FLAG_READ_FAILED;
    net.addr_len = 2;
    ++net.hdr.timestamp_ns;
    CHECK(log_wire(processor, outputs, run_id, &net, sizeof(net), &id) == 0);

    struct mon_cred_change_event cred = {
        .hdr = child, .operation = MON_CRED_OP_SETRESUID, .nargs = 3,
        .requested = {UINT32_MAX, 1000, UINT32_MAX}, .old_euid = 1000, .old_egid = 0,
    };
    cred.hdr.event_size = sizeof(cred);
    cred.hdr.event_type = MON_EVENT_CRED_CHANGE;
    cred.hdr.timestamp_ns = 25;
    cred.hdr.flags |= MON_FLAG_OLD_IDS_VALID;
    mon_event_id cred_id;
    CHECK(log_wire(processor, outputs, run_id, &cred, sizeof(cred), &cred_id) == 0);

    struct mon_process_exit_event exit_event = {.hdr = child, .exit_code = 256};
    exit_event.hdr.event_size = sizeof(exit_event);
    exit_event.hdr.event_type = MON_EVENT_PROCESS_EXIT;
    exit_event.hdr.timestamp_ns = 26;
    exit_event.hdr.flags |= MON_FLAG_EXIT_CODE_VALID;
    CHECK(log_wire(processor, outputs, run_id, &exit_event, sizeof(exit_event), &id) == 0);
    struct mon_enriched_event snapshot;
    CHECK(!mon_event_processor_get(processor, attempt_id, &snapshot));

    struct mon_alert_manager *manager = NULL;
    struct mon_alert_manager_config alert_config = {.run_id = run_id, .window_ns = 10, .capacity = 1};
    CHECK(mon_alert_manager_create(&manager, alert_config) == 0);
    const struct mon_alert_details details = {
        .severity = MON_ALERT_HIGH, .score = 75, .rule_count = 1, .rules = {{.id = "SYNTHETIC"}},
        .evidence_count = 5, .evidence = {
            {attempt_id, MON_ALERT_ATTEMPT}, {exec_id, MON_ALERT_SUCCEEDED},
            {file_id, MON_ALERT_ATTEMPT}, {network_id, MON_ALERT_ATTEMPT}, {cred_id, MON_ALERT_ATTEMPT},
        },
        .explanation = "Synthetic evidence references",
    };
    struct mon_dispatched_alert alert;
    CHECK(mon_alert_manager_submit(manager, &details, 30, &alert) == MON_ALERT_EMITTED);
    CHECK(mon_log_structured_alert(outputs, &alert) == 0);
    CHECK(mon_alert_manager_submit(manager, &details, 31, &alert) == MON_ALERT_SUPPRESSED_DUPLICATE);
    mon_alert_manager_destroy(&manager);
    mon_event_processor_destroy(processor);
    return 0;
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    CHECK(mon_event_to_json(NULL, 1, NULL) != 0);
    struct mon_log_outputs *outputs = NULL;
    CHECK(mon_log_outputs_open(&outputs, argv[1], 64u * 1024u) == 0);
    int result = generate_run(outputs, UINT64_C(0x1234)) || generate_run(outputs, UINT64_MAX);
    int close_result = mon_log_outputs_close(&outputs);
    return result || close_result;
}
