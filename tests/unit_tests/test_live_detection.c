#define _POSIX_C_SOURCE 200809L

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "dashboard_policy.h"
#include "live_risk.h"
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

static void feed_exec(struct mon_collector *collector, struct mon_event_header hdr,
                      const char *path, const char *comm)
{
    struct mon_process_exec_event exec = {.hdr = hdr, .old_pid = hdr.pid};
    exec.hdr.event_type = MON_EVENT_PROCESS_EXEC;
    exec.hdr.event_size = sizeof(exec);
    exec.hdr.flags |= MON_FLAG_PATH_VALID | MON_FLAG_COMM_VALID;
    strcpy(exec.filename, path);
    strcpy(exec.hdr.comm, comm);
    exec.filename_len = (mon_u16)strlen(exec.filename);
    assert(mon_collector_record(collector, &exec, sizeof(exec)) == 0);
}

static void feed_file(struct mon_collector *collector, struct mon_event_header hdr, const char *path)
{
    struct mon_file_open_event file = {.hdr = hdr, .syscall_kind = MON_FILE_SYSCALL_OPENAT};
    file.hdr.event_type = MON_EVENT_FILE_OPEN;
    file.hdr.event_size = sizeof(file);
    file.hdr.flags |= MON_FLAG_PATH_VALID;
    strcpy(file.path, path);
    file.path_len = (mon_u16)strlen(file.path);
    assert(mon_collector_record(collector, &file, sizeof(file)) == 0);
}

static void feed_net(struct mon_collector *collector, struct mon_event_header hdr, mon_u16 port)
{
    struct mon_net_connect_event net = {
        .hdr = hdr, .family = MON_AF_INET, .dst_port = port, .addr_len = 16,
        .semantics = MON_NET_SEM_CONNECT_ATTEMPT, .dst_addr = {127, 0, 0, 1},
    };
    net.hdr.event_type = MON_EVENT_NET_CONNECT;
    net.hdr.event_size = sizeof(net);
    net.hdr.flags |= MON_FLAG_ENDPOINT_VALID;
    assert(mon_collector_record(collector, &net, sizeof(net)) == 0);
}

static void feed_correlated(struct mon_collector *collector)
{
    struct timespec now, delay = {.tv_nsec = 100000000};
    assert(nanosleep(&delay, NULL) == 0 && clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    mon_u64 timestamp = (mon_u64)now.tv_sec * UINT64_C(1000000000) + (mon_u64)now.tv_nsec;
    mon_u32 pid = (mon_u32)getpid();
    struct mon_event_header hdr = {
        .schema_version = MON_SCHEMA_VERSION, .pid = pid, .tid = pid,
        .start_time_ns = 1, .flags = MON_FLAG_START_TIME_VALID, .timestamp_ns = timestamp - 2,
    };
    feed_exec(collector, hdr, "/tmp/fixture", "fixture");
    ++hdr.timestamp_ns;
    feed_file(collector, hdr, "/tmp/fixture");
    ++hdr.timestamp_ns;
    feed_net(collector, hdr, 4444);
    assert(mon_network_activity_count(collector->network_activity) == 1);
}

static void feed_patterns(struct mon_collector *collector)
{
    /* All observations are synthetic wire records. */
    struct mon_event_header hdr = {
        .schema_version = MON_SCHEMA_VERSION, .pid = 44001, .tid = 44001,
        .start_time_ns = 1, .flags = MON_FLAG_START_TIME_VALID,
        .timestamp_ns = UINT64_C(1000000000),
    };
    feed_file(collector, hdr, "/home/fixture/notes.txt");
    ++hdr.timestamp_ns;
    feed_net(collector, hdr, 8080);

    ++hdr.timestamp_ns;
    feed_exec(collector, hdr, "/tmp/fixture", "bash"); /* Also matches shell on this event. */
    ++hdr.timestamp_ns;
    feed_file(collector, hdr, "/etc/shadow");
    ++hdr.timestamp_ns;
    struct mon_process_fork_event fork = {
        .hdr = hdr, .creator_tgid = hdr.pid, .creator_tid = hdr.tid,
        .child_tgid = 44002, .child_tid = 44002, .child_start_time_ns = hdr.timestamp_ns,
        .child_ppid = hdr.pid,
    };
    fork.hdr.event_type = MON_EVENT_PROCESS_FORK;
    fork.hdr.event_size = sizeof(fork);
    fork.hdr.flags |= MON_FLAG_CHILD_ID_VALID | MON_FLAG_CHILD_PPID_VALID;
    assert(mon_collector_record(collector, &fork, sizeof(fork)) == 0);

    struct mon_event_header child = hdr;
    child.pid = child.tid = fork.child_tgid;
    child.start_time_ns = fork.child_start_time_ns;
    child.ppid = hdr.pid;
    child.flags |= MON_FLAG_PPID_VALID;
    ++child.timestamp_ns;
    feed_exec(collector, child, "/usr/bin/bash", "bash");
    ++child.timestamp_ns;
    feed_net(collector, child, 4444);
    ++child.timestamp_ns;
    feed_net(collector, child, 4444);
    hdr.timestamp_ns = child.timestamp_ns + 1;
    feed_file(collector, hdr, "/etc/shadow");

    hdr.pid = hdr.tid = 44003;
    hdr.start_time_ns = ++hdr.timestamp_ns;
    ++hdr.timestamp_ns;
    feed_file(collector, hdr, "/etc/ssh/fixture");
    ++hdr.timestamp_ns;
    struct mon_cred_change_event cred = {
        .hdr = hdr, .operation = MON_CRED_OP_SETUID, .nargs = 1, .requested = {1000},
    };
    cred.hdr.event_type = MON_EVENT_CRED_CHANGE;
    cred.hdr.event_size = sizeof(cred);
    assert(mon_collector_record(collector, &cred, sizeof(cred)) == 0);
    ++hdr.timestamp_ns;
    feed_net(collector, hdr, 4444);
    assert(mon_network_activity_count(collector->network_activity) == 4);
}

static void rank_snapshot(const struct mon_prototype_output *output)
{
    struct timespec now;
    assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    mon_u64 timestamp = (mon_u64)now.tv_sec * UINT64_C(1000000000) + (mon_u64)now.tv_nsec;
    int fd = mon_live_risk_descriptor();
    assert(fd >= 0 && mon_live_risk_publish(fd, output, timestamp) == 0);
    puts("SNAPSHOT");
    assert(fflush(stdout) == 0 && getchar() == '\n');
}

static void feed_ranking(struct mon_collector *collector, struct mon_prototype_output *output,
                         const char *root)
{
    struct timespec now;
    assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
    mon_u64 timestamp = (mon_u64)now.tv_sec * UINT64_C(1000000000) + (mon_u64)now.tv_nsec;
    struct mon_event_header hdr = {
        .schema_version = MON_SCHEMA_VERSION, .pid = 44002, .tid = 44002,
        .start_time_ns = timestamp - 100, .timestamp_ns = timestamp - 10, .flags = MON_FLAG_START_TIME_VALID,
    };
    char path[MON_MAX_PATH_LEN];
    feed_exec(collector, hdr, "/tmp/another-score", "another");
    hdr.pid = hdr.tid = 44001;
    ++hdr.timestamp_ns;
    assert(snprintf(path, sizeof(path), "%s/staged", root) < (int)sizeof(path));
    feed_exec(collector, hdr, path, "staged");
    rank_snapshot(output);
    ++hdr.timestamp_ns;
    assert(snprintf(path, sizeof(path), "%s/sensitive", root) < (int)sizeof(path));
    feed_file(collector, hdr, path);
    rank_snapshot(output);
    ++hdr.timestamp_ns;
    feed_net(collector, hdr, 45000);
    rank_snapshot(output);
    mon_detector_advance(output->detector, hdr.timestamp_ns + UINT64_C(31000000000));
    rank_snapshot(output);
}

int main(int argc, char **argv)
{
    bool ranking = argc == 5 && !strcmp(argv[2], "--ranking");
    bool patterns = argc == 3 && !strcmp(argv[2], "--patterns");
    prove_fixture_identity = argc == 3 && !strcmp(argv[2], "--correlated");
    assert(argc == 2 || ranking || patterns || prove_fixture_identity);
    struct mon_event_processor_config config = {
        .tracker = {.capacity = 32, .idle_ttl_ns = UINT64_C(60000000000), .reorder_window_ns = UINT64_C(1000000)},
        .history_capacity = prove_fixture_identity ? 1 : 32,
    };
    struct mon_event_processor *processor = mon_event_processor_create(config);
    assert(processor);
    struct mon_prototype_output output = {0};
    assert(mon_prototype_output_open_config(&output, argv[1], NULL, ranking ? argv[3] : MON_TEST_RULES_DIR, processor) == 0);
    struct mon_detector_config policy = mon_detector_config_defaults();
    mon_dashboard_policy_publish(output.rules, &policy, output.run_id);
    struct mon_collector collector = {
        .processor = processor, .output = stdout,
        .on_event = mon_prototype_output_event, .event_context = &output,
        .network_activity = output.network_activity, .network_run_id = output.run_id,
    };
    if (ranking || patterns || prove_fixture_identity) {
        if (ranking)
            feed_ranking(&collector, &output, argv[4]);
        else if (patterns)
            feed_patterns(&collector);
        else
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
