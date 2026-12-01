#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dashboard_policy.h"
#include "monitor/collector.h"
#include "monitor/event_processor.h"
#include "prototype_output.h"

#ifndef MON_TEST_RULES_DIR
#define MON_TEST_RULES_DIR "rules"
#endif

static const char boot_id[] = "12345678-1234-1234-1234-123456789abc";
static bool prove_fixture_identity;

int __real_mon_containment_host_context(char boot[MON_BOOT_ID_BYTES]);

int __wrap_mon_containment_host_context(char boot[MON_BOOT_ID_BYTES])
{
    if (!prove_fixture_identity)
        return __real_mon_containment_host_context(boot);
    memcpy(boot, boot_id, sizeof(boot_id));
    return 0;
}

static void feed_correlated(struct mon_collector *collector)
{
    struct timespec now, delay = {.tv_nsec = 100000000};
    assert(nanosleep(&delay, NULL) == 0 && clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    mon_u64 timestamp = (mon_u64)now.tv_sec * UINT64_C(1000000000) + (mon_u64)now.tv_nsec;
    mon_u32 pid = (mon_u32)getpid();
    struct mon_event_header hdr = {
        .schema_version = MON_SCHEMA_VERSION, .pid = pid, .tid = pid,
        .start_time_ns = 1, .flags = MON_FLAG_START_TIME_VALID,
    };
    struct mon_process_exec_event exec = {.hdr = hdr, .old_pid = pid, .filename = "/tmp/fixture"};
    exec.hdr.event_type = MON_EVENT_PROCESS_EXEC;
    exec.hdr.event_size = sizeof(exec);
    exec.hdr.flags |= MON_FLAG_PATH_VALID;
    exec.hdr.timestamp_ns = timestamp - 2;
    exec.filename_len = (mon_u16)strlen(exec.filename);
    assert(mon_collector_record(collector, &exec, sizeof(exec)) == 0);
    struct mon_file_open_event file = {.hdr = hdr, .syscall_kind = MON_FILE_SYSCALL_OPENAT,
                                       .path = "/tmp/fixture"};
    file.hdr.event_type = MON_EVENT_FILE_OPEN;
    file.hdr.event_size = sizeof(file);
    file.hdr.flags |= MON_FLAG_PATH_VALID;
    file.hdr.timestamp_ns = timestamp - 1;
    file.path_len = (mon_u16)strlen(file.path);
    assert(mon_collector_record(collector, &file, sizeof(file)) == 0);
    struct mon_net_connect_event net = {
        .hdr = hdr, .family = MON_AF_INET, .dst_port = 4444, .addr_len = 16,
        .semantics = MON_NET_SEM_CONNECT_ATTEMPT, .dst_addr = {127, 0, 0, 1},
    };
    net.hdr.event_type = MON_EVENT_NET_CONNECT;
    net.hdr.event_size = sizeof(net);
    net.hdr.flags |= MON_FLAG_ENDPOINT_VALID;
    net.hdr.timestamp_ns = timestamp;
    assert(mon_collector_record(collector, &net, sizeof(net)) == 0);
    assert(mon_network_activity_count(collector->network_activity) == 1);
}

int main(int argc, char **argv)
{
    assert(argc == 2 || (argc == 3 && !strcmp(argv[2], "--correlated")));
    prove_fixture_identity = argc == 3;
    struct mon_event_processor_config config = {
        .tracker = {.capacity = 32, .idle_ttl_ns = UINT64_C(60000000000), .reorder_window_ns = UINT64_C(1000000)},
        .history_capacity = prove_fixture_identity ? 1 : 32,
    };
    struct mon_event_processor *processor = mon_event_processor_create(config);
    assert(processor);
    struct mon_prototype_output output = {0};
    assert(mon_prototype_output_open_config(&output, argv[1], NULL, MON_TEST_RULES_DIR, processor) == 0);
    struct mon_detector_config policy = mon_detector_config_defaults();
    mon_dashboard_policy_publish(output.rules, &policy, output.run_id);
    struct mon_collector collector = {
        .processor = processor, .output = stdout,
        .on_event = mon_prototype_output_event, .event_context = &output,
        .network_activity = output.network_activity, .network_run_id = output.run_id,
    };
    if (prove_fixture_identity) {
        feed_correlated(&collector);
        assert(mon_prototype_output_close(&output) == 0);
        mon_event_processor_destroy(processor);
        return 0;
    }
    for (mon_u64 i = 1; i <= 8; ++i) {
        struct mon_net_connect_event event = {
            .hdr = {.schema_version = MON_SCHEMA_VERSION, .event_type = MON_EVENT_NET_CONNECT,
                    .event_size = sizeof(event), .timestamp_ns = i * UINT64_C(1000000000),
                    .start_time_ns = 1, .pid = 8181, .tid = 8181,
                    .flags = MON_FLAG_ENDPOINT_VALID | MON_FLAG_COMM_VALID | MON_FLAG_START_TIME_VALID},
            .family = MON_AF_INET, .protocol = MON_PROTO_UNKNOWN,
            .dst_port = i == 1 ? 23 : 4444,
            .semantics = MON_NET_SEM_CONNECT_ATTEMPT, .addr_len = 16,
            .dst_addr = {198, 18, 0, 1},
        };
        strcpy(event.hdr.comm, "curl");
        assert(mon_collector_record(&collector, &event, sizeof(event)) == 0);
    }
    assert(collector.accepted[MON_EVENT_NET_CONNECT] == 8);
    assert(mon_network_activity_count(output.network_activity) == 8);
    assert(mon_prototype_output_close(&output) == 0);
    mon_event_processor_destroy(processor);
    puts("Live YAML rule dispatch persisted network alerts and evidence");
    return 0;
}
