#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "monitor/collector.h"
#include "monitor/event_processor.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static struct mon_event_processor *new_processor(size_t history_capacity)
{
    return mon_event_processor_create((struct mon_event_processor_config){
        .tracker = {.capacity = 4, .idle_ttl_ns = 100, .reorder_window_ns = 20},
        .history_capacity = history_capacity,
    });
}

static struct mon_event_header header(mon_u16 type, size_t size, mon_u64 time_ns)
{
    return (struct mon_event_header){
        .schema_version = MON_SCHEMA_VERSION, .event_type = type, .event_size = (mon_u32)size,
        .pid = 41, .tid = 41, .timestamp_ns = time_ns, .start_time_ns = 5,
        .flags = MON_FLAG_START_TIME_VALID,
    };
}

static int history_owns_snapshots(void)
{
    CHECK(!new_processor(0));
    struct mon_event_processor *processor = new_processor(2);
    struct mon_enriched_event stored;
    struct mon_process_snapshot tracked;
    mon_event_id first, last;
    CHECK(processor && !mon_event_processor_history_bounds(processor, &first, &last));

    struct mon_process_exec_event exec = {
        .hdr = header(MON_EVENT_PROCESS_EXEC, sizeof(exec), 20),
        .filename = "/old", .filename_len = 4,
    };
    exec.hdr.flags |= MON_FLAG_PATH_VALID;
    struct mon_decoded_event decoded;
    CHECK(mon_decode_event(&exec, sizeof(exec), &decoded) == MON_DECODE_OK);
    CHECK(mon_event_processor_record(processor, &decoded, &stored) == 1);
    CHECK(stored.id == 1 && strcmp(stored.process.subject.image, "/old") == 0);
    CHECK(mon_event_processor_history_bounds(processor, &first, &last) && first == 1 && last == 1);

    memcpy(exec.filename, "/new", 5);
    exec.hdr.timestamp_ns = 23;
    CHECK(mon_decode_event(&exec, sizeof(exec), &decoded) == MON_DECODE_OK);
    CHECK(mon_event_processor_record(processor, &decoded, NULL) == 2);
    memset(&decoded, 0, sizeof(decoded));
    CHECK(mon_event_processor_get(processor, 1, &stored));
    CHECK(strcmp(stored.event.wire.exec.filename, "/old") == 0);
    CHECK(strcmp(stored.process.subject.image, "/old") == 0);

    struct mon_file_open_event open = {
        .hdr = header(MON_EVENT_FILE_OPEN, sizeof(open), 22),
        .syscall_kind = MON_FILE_SYSCALL_OPENAT,
    };
    CHECK(mon_decode_event(&open, sizeof(open), &decoded) == MON_DECODE_OK);
    CHECK(mon_event_processor_record(processor, &decoded, &stored) == 3);
    CHECK(stored.process.subject.status == MON_PROCESS_TRACKED && !stored.process.subject.image_valid);
    CHECK(!mon_event_processor_get(processor, 1, &stored));
    CHECK(mon_event_processor_history_bounds(processor, &first, &last) && first == 2 && last == 3);
    CHECK(mon_event_processor_get(processor, 2, &stored));
    CHECK(strcmp(stored.process.subject.image, "/new") == 0);
    CHECK(mon_event_processor_process_lookup(processor, (struct mon_process_id){41, 5}, &tracked));

    mon_event_processor_advance(processor, 123);
    CHECK(!mon_event_processor_process_lookup(processor, (struct mon_process_id){41, 5}, &tracked));
    CHECK(mon_event_processor_get(processor, 2, &stored) && stored.process.subject.image_valid);

    open.hdr.flags = 0;
    CHECK(mon_decode_event(&open, sizeof(open), &decoded) == MON_DECODE_OK);
    for (mon_event_id id = 4; id <= 200; ++id)
        CHECK(mon_event_processor_record(processor, &decoded, NULL) == id);
    CHECK(mon_event_processor_history_bounds(processor, &first, &last) && first == 199 && last == 200);
    CHECK(!mon_event_processor_get(processor, 0, &stored));
    CHECK(!mon_event_processor_get(processor, 198, &stored));
    CHECK(!mon_event_processor_get(processor, 201, &stored));
    CHECK(mon_event_processor_get(processor, 200, &stored));
    CHECK(stored.process.subject.status == MON_PROCESS_UNIDENTIFIED);

    mon_event_processor_destroy(processor);
    return 0;
}

static int collector_processes_before_display_filter(void)
{
    struct mon_event_processor *processor = new_processor(4);
    FILE *output = tmpfile();
    FILE *process_output = tmpfile();
    struct mon_enriched_event stored;
    struct mon_process_id children[1];
    mon_event_id first, last;
    CHECK(processor && output && process_output);
    struct mon_collector collector = {
        .processor = processor, .output = output, .process_output = process_output, .pid_filter = 42,
    };
    struct mon_process_fork_event fork_event = {
        .hdr = header(MON_EVENT_PROCESS_FORK, sizeof(fork_event), 16),
        .creator_tgid = 41, .creator_tid = 41,
        .child_tgid = 42, .child_tid = 42, .child_start_time_ns = 15, .child_ppid = 41,
    };
    fork_event.hdr.flags |= MON_FLAG_CHILD_ID_VALID | MON_FLAG_CHILD_PPID_VALID;
    CHECK(mon_collector_record(&collector, &fork_event, sizeof(fork_event) - 1) == 0);
    fork_event.creator_tid = 40;
    CHECK(mon_collector_record(&collector, &fork_event, sizeof(fork_event)) == 0);
    CHECK(!mon_event_processor_history_bounds(processor, &first, &last));
    struct mon_process_snapshot child;
    CHECK(!mon_event_processor_process_lookup(processor, (struct mon_process_id){42, 15}, &child));
    fork_event.creator_tid = 41;
    CHECK(mon_collector_record(&collector, &fork_event, sizeof(fork_event)) == 0);

    struct mon_process_exit_event exit_event = {.hdr = header(MON_EVENT_PROCESS_EXIT, sizeof(exit_event), 18)};
    exit_event.hdr.pid = 42;
    exit_event.hdr.tid = 42;
    exit_event.hdr.start_time_ns = 15;
    CHECK(mon_collector_record(&collector, &exit_event, sizeof(exit_event)) == 0);
    CHECK(collector.records == 4 && collector.emitted == 1 && collector.filtered == 1 &&
          collector.malformed == 2 && collector.rejected[MON_DECODE_PAYLOAD] == 1 &&
          collector.rejected[MON_DECODE_SIZE] == 1);
    CHECK(mon_event_processor_get(processor, 1, &stored));
    CHECK(stored.process.child.id.tgid == 42 && stored.process.child.parent.tgid == 41);
    CHECK(mon_event_processor_get(processor, 2, &stored));
    CHECK(stored.process.subject.lifecycle == MON_PROCESS_LEADER_EXITED);
    CHECK(stored.process.subject.parent.tgid == 41 && stored.process.subject.parent.start_ns == 5);
    CHECK(mon_event_processor_children(processor, (struct mon_process_id){41, 5}, children, 1) == 1);
    CHECK(children[0].tgid == 42 && children[0].start_ns == 15);

    char line[256];
    CHECK(fseek(output, 0, SEEK_SET) == 0);
    CHECK(fgets(line, sizeof(line), output) != NULL && strstr(line, "PROCESS_EXIT pid=42"));
    CHECK(fgetc(output) == EOF && fclose(output) == 0);
    CHECK(fseek(process_output, 0, SEEK_SET) == 0);
    CHECK(fgets(line, sizeof(line), process_output) != NULL);
    CHECK(strstr(line, "Tracker id=2 type=PROCESS_EXIT pid=42 time_ns=18"));
    CHECK(strstr(line, "status=tracked lifecycle=leader-exited start_ns=15 parent_pid=41 parent_start_ns=5"));
    CHECK(fgetc(process_output) == EOF && fclose(process_output) == 0);
    mon_event_processor_destroy(processor);
    return 0;
}

static int history_keeps_inherited_images(void)
{
    struct mon_event_processor *processor = new_processor(8);
    struct mon_decoded_event decoded;
    struct mon_enriched_event stored;
    struct mon_process_snapshot child;
    CHECK(processor);

    struct mon_process_exec_event exec = {
        .hdr = header(MON_EVENT_PROCESS_EXEC, sizeof(exec), 10),
        .filename = "/creator", .filename_len = 8,
    };
    exec.hdr.flags |= MON_FLAG_PATH_VALID;
    CHECK(mon_decode_event(&exec, sizeof(exec), &decoded) == MON_DECODE_OK);
    CHECK(mon_event_processor_record(processor, &decoded, NULL) == 1);

    struct mon_process_fork_event fork_event = {
        .hdr = header(MON_EVENT_PROCESS_FORK, sizeof(fork_event), 16),
        .creator_tgid = 41, .creator_tid = 41,
        .child_tgid = 42, .child_tid = 42, .child_start_time_ns = 15, .child_ppid = 41,
    };
    fork_event.hdr.flags |= MON_FLAG_CHILD_ID_VALID | MON_FLAG_CHILD_PPID_VALID;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_OK);
    CHECK(mon_event_processor_record(processor, &decoded, &stored) == 2);
    CHECK(stored.process.child.image_valid && strcmp(stored.process.child.image, "/creator") == 0);

    struct mon_file_open_event open = {
        .hdr = header(MON_EVENT_FILE_OPEN, sizeof(open), 17),
        .syscall_kind = MON_FILE_SYSCALL_OPENAT,
    };
    open.hdr.pid = open.hdr.tid = 42;
    open.hdr.start_time_ns = 15;
    CHECK(mon_decode_event(&open, sizeof(open), &decoded) == MON_DECODE_OK);
    CHECK(mon_event_processor_record(processor, &decoded, NULL) == 3);

    struct mon_net_connect_event connect = {
        .hdr = open.hdr, .family = MON_AF_INET,
        .semantics = MON_NET_SEM_CONNECT_ATTEMPT, .addr_len = 16,
    };
    connect.hdr.event_type = MON_EVENT_NET_CONNECT;
    connect.hdr.event_size = sizeof(connect);
    connect.hdr.timestamp_ns = 18;
    CHECK(mon_decode_event(&connect, sizeof(connect), &decoded) == MON_DECODE_OK);
    CHECK(mon_event_processor_record(processor, &decoded, NULL) == 4);

    memcpy(exec.filename, "/changed", 9);
    exec.hdr.timestamp_ns = 19;
    CHECK(mon_decode_event(&exec, sizeof(exec), &decoded) == MON_DECODE_OK);
    CHECK(mon_event_processor_record(processor, &decoded, NULL) == 5);
    CHECK(mon_event_processor_process_lookup(processor, (struct mon_process_id){42, 15}, &child));
    CHECK(child.image_valid && strcmp(child.image, "/creator") == 0);

    memcpy(exec.filename, "/child", 7);
    exec.filename_len = 6;
    exec.hdr.pid = exec.hdr.tid = 42;
    exec.hdr.start_time_ns = 15;
    exec.hdr.timestamp_ns = 20;
    CHECK(mon_decode_event(&exec, sizeof(exec), &decoded) == MON_DECODE_OK);
    CHECK(mon_event_processor_record(processor, &decoded, &stored) == 6);
    CHECK(stored.process.subject.image_valid && strcmp(stored.process.subject.image, "/child") == 0);

    CHECK(mon_event_processor_get(processor, 2, &stored));
    CHECK(stored.event.header.event_type == MON_EVENT_PROCESS_FORK);
    CHECK(stored.process.child.image_valid && strcmp(stored.process.child.image, "/creator") == 0);
    CHECK(mon_event_processor_get(processor, 3, &stored));
    CHECK(stored.event.header.event_type == MON_EVENT_FILE_OPEN);
    CHECK(stored.process.subject.image_valid && strcmp(stored.process.subject.image, "/creator") == 0);
    CHECK(mon_event_processor_get(processor, 4, &stored));
    CHECK(stored.event.header.event_type == MON_EVENT_NET_CONNECT);
    CHECK(stored.process.subject.image_valid && strcmp(stored.process.subject.image, "/creator") == 0);
    mon_event_processor_destroy(processor);
    return 0;
}

static int context_write_error_keeps_history(void)
{
    struct mon_event_processor *processor = new_processor(4);
    FILE *output = tmpfile();
    FILE *process_output = fopen("/dev/full", "w");
    CHECK(processor && output && process_output);
    CHECK(setvbuf(process_output, NULL, _IONBF, 0) == 0);
    struct mon_collector collector = {
        .processor = processor, .output = output, .process_output = process_output,
    };
    struct mon_process_exit_event event = {.hdr = header(MON_EVENT_PROCESS_EXIT, sizeof(event), 10)};
    CHECK(mon_collector_record(&collector, &event, sizeof(event)) == -EIO);
    CHECK(collector.records == 1 && collector.output_errors == 1);
    CHECK(collector.emitted == 0 && collector.processing_errors == 0);
    CHECK(collector.accepted[MON_EVENT_PROCESS_EXIT] == 1);
    struct mon_enriched_event stored;
    CHECK(mon_event_processor_get(processor, 1, &stored));
    CHECK(stored.process.subject.lifecycle == MON_PROCESS_LEADER_EXITED);
    char line[256];
    CHECK(fseek(output, 0, SEEK_SET) == 0);
    CHECK(fgets(line, sizeof(line), output) && strstr(line, "PROCESS_EXIT pid=41"));
    CHECK(fclose(output) == 0 && fclose(process_output) == 0);
    mon_event_processor_destroy(processor);
    return 0;
}

int main(void)
{
    return history_owns_snapshots() || collector_processes_before_display_filter() ||
           history_keeps_inherited_images() || context_write_error_keeps_history();
}
