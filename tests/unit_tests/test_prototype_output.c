#include "prototype_output.h"

#include <stdio.h>
#include <string.h>

#include "monitor/collector.h"
#include "monitor/event_processor.h"

int main(int argc, char **argv)
{
    if (argc != 2)
        return 1;
    struct mon_prototype_output output = {0};
    if (mon_prototype_output_open(&output, argv[1], argv[1]) != 0)
        return 1;
    struct mon_event_processor_config config = {.tracker = {8, 100, 10}, .history_capacity = 8};
    struct mon_collector collector = {
        .processor = mon_event_processor_create(config), .pid_filter = 99,
        .on_event = mon_prototype_output_event, .event_context = &output,
    };
    const struct mon_event_header header = {
        .schema_version = MON_SCHEMA_VERSION, .pid = 5, .tid = 5, .timestamp_ns = 10,
    };
    struct mon_process_exec_event exec = {.hdr = header, .old_pid = 5};
    exec.hdr.event_type = MON_EVENT_PROCESS_EXEC;
    exec.hdr.event_size = sizeof(exec);
    exec.hdr.flags = MON_FLAG_PATH_VALID;
    strcpy(exec.filename, output.exec_path);
    exec.filename_len = (mon_u16)strlen(exec.filename);

    struct mon_file_open_event file = {.hdr = header, .syscall_kind = MON_FILE_SYSCALL_OPENAT};
    file.hdr.event_type = MON_EVENT_FILE_OPEN;
    file.hdr.event_size = sizeof(file);
    file.hdr.flags = MON_FLAG_PATH_VALID;
    strcpy(file.path, output.file_path);
    file.path_len = (mon_u16)strlen(file.path);

    struct mon_net_connect_event net = {
        .hdr = header, .family = MON_AF_INET, .addr_len = 16, .semantics = MON_NET_SEM_CONNECT_ATTEMPT,
        .dst_port = 4444, .dst_addr = {127, 0, 0, 1},
    };
    net.hdr.event_type = MON_EVENT_NET_CONNECT;
    net.hdr.event_size = sizeof(net);
    net.hdr.flags = MON_FLAG_ENDPOINT_VALID;

    int failed = !collector.processor || mon_collector_record(&collector, &exec, sizeof(exec)) ||
                 mon_collector_record(&collector, &file, sizeof(file)) ||
                 mon_collector_record(&collector, &net, sizeof(net));
    net.dst_port = 1;
    if (!failed)
        failed = mon_collector_record(&collector, &net, sizeof(net)) || collector.filtered != 4;
    mon_event_processor_destroy(collector.processor);
    int closed = mon_prototype_output_close(&output);
    return failed || closed;
}
