#include <stdio.h>
#include <string.h>

#include "collector.h"
#include "event_decoder.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static struct mon_event_header make_header(mon_u16 type, size_t size)
{
    return (struct mon_event_header){
        .schema_version = MON_SCHEMA_VERSION,
        .event_type = type,
        .event_size = (mon_u32)size,
        .pid = 41,
        .tid = 42,
    };
}

static int valid_records(void)
{
    struct mon_decoded_event decoded;
    struct mon_process_exec_event exec = {
        .hdr = make_header(MON_EVENT_PROCESS_EXEC, sizeof(exec)),
        .old_pid = 42, .filename_len = 9, .filename = "/bin/true",
    };
    exec.hdr.flags = MON_FLAG_PATH_VALID;
    CHECK(mon_decode_event(&exec, sizeof(exec), &decoded) == MON_DECODE_OK);
    CHECK(decoded.header.event_type == MON_EVENT_PROCESS_EXEC);
    CHECK(strcmp(decoded.wire.exec.filename, "/bin/true") == 0);

    struct mon_process_exec_attempt_event attempt = {
        .hdr = make_header(MON_EVENT_PROCESS_EXEC_ATTEMPT, sizeof(attempt)),
        .path_len = 8, .path = "/missing",
    };
    attempt.hdr.flags = MON_FLAG_PATH_VALID;
    _Alignas(struct mon_event_header) unsigned char raw[sizeof(attempt) + 1];
    memcpy(raw + 1, &attempt, sizeof(attempt));
    CHECK(mon_decode_event(raw + 1, sizeof(attempt), &decoded) == MON_DECODE_OK);
    memset(raw, 0, sizeof(raw));
    CHECK(decoded.header.event_type == MON_EVENT_PROCESS_EXEC_ATTEMPT);
    CHECK(strcmp(decoded.wire.exec_attempt.path, "/missing") == 0);

    struct mon_process_fork_event fork_event = {
        .hdr = make_header(MON_EVENT_PROCESS_FORK, sizeof(fork_event)),
        .child_tgid = 43, .child_tid = 43, .child_ppid = 41,
        .child_start_time_ns = 5000000000ULL,
    };
    fork_event.hdr.flags = MON_FLAG_CHILD_ID_VALID | MON_FLAG_CHILD_PPID_VALID;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_OK);
    CHECK(decoded.wire.fork.child_tgid == 43 && decoded.wire.fork.child_start_time_ns == 5000000000ULL);

    struct mon_process_exit_event exit_event = {
        .hdr = make_header(MON_EVENT_PROCESS_EXIT, sizeof(exit_event)),
        .exit_code = 256,
    };
    exit_event.hdr.flags = MON_FLAG_EXIT_CODE_VALID;
    CHECK(mon_decode_event(&exit_event, sizeof(exit_event), &decoded) == MON_DECODE_OK);
    CHECK(decoded.wire.exit.exit_code == 256);

    struct mon_file_open_event file = {
        .hdr = make_header(MON_EVENT_FILE_OPEN, sizeof(file)),
        .dfd = -100, .syscall_kind = MON_FILE_SYSCALL_OPENAT2,
        .open_flags = 0x100000001ULL, .resolve = 2,
    };
    file.hdr.flags = MON_FLAG_READ_FAILED | MON_FLAG_OPEN_FLAGS_VALID | MON_FLAG_RESOLVE_VALID;
    CHECK(mon_decode_event(&file, sizeof(file), &decoded) == MON_DECODE_OK);
    CHECK(decoded.wire.file.open_flags == 0x100000001ULL && decoded.wire.file.resolve == 2);

    struct mon_net_connect_event net = {
        .hdr = make_header(MON_EVENT_NET_CONNECT, sizeof(net)),
        .family = MON_AF_INET, .semantics = MON_NET_SEM_CONNECT_ATTEMPT,
        .addr_len = 16, .dst_port = 12345, .dst_addr = {127, 0, 0, 1},
    };
    net.hdr.flags = MON_FLAG_ENDPOINT_VALID;
    CHECK(mon_decode_event(&net, sizeof(net), &decoded) == MON_DECODE_OK);
    CHECK(decoded.wire.net.dst_addr[0] == 127 && decoded.wire.net.dst_port == 12345);
    net.family = MON_AF_INET6;
    net.addr_len = 24;
    CHECK(mon_decode_event(&net, sizeof(net), &decoded) == MON_DECODE_OK);
    net.addr_len = 2;
    net.hdr.flags = MON_FLAG_READ_FAILED;
    CHECK(mon_decode_event(&net, sizeof(net), &decoded) == MON_DECODE_OK);

    struct mon_cred_change_event cred = {
        .hdr = make_header(MON_EVENT_CRED_CHANGE, sizeof(cred)),
        .operation = MON_CRED_OP_SETRESUID, .nargs = 3,
        .requested = {0xffffffffU, 1000, 0xffffffffU},
    };
    CHECK(mon_decode_event(&cred, sizeof(cred), &decoded) == MON_DECODE_OK);
    CHECK(decoded.wire.credential.requested[0] == 0xffffffffU);
    return 0;
}

static int malformed_headers(void)
{
    struct mon_decoded_event decoded;
    struct mon_process_exit_event event = {
        .hdr = make_header(MON_EVENT_PROCESS_EXIT, sizeof(event)),
    };
    unsigned char large[MON_MAX_EVENT_SIZE + 1] = {0};
    CHECK(mon_decode_event(NULL, 0, &decoded) == MON_DECODE_SIZE);
    CHECK(mon_decode_event(&event, sizeof(event.hdr) - 1, &decoded) == MON_DECODE_SIZE);
    CHECK(mon_decode_event(large, sizeof(large), &decoded) == MON_DECODE_SIZE);
    CHECK(mon_decode_event(&event, sizeof(event) - 1, &decoded) == MON_DECODE_SIZE);
    event.hdr.event_size = sizeof(event) - 1;
    CHECK(mon_decode_event(&event, sizeof(event) - 1, &decoded) == MON_DECODE_SIZE);
    event.hdr.event_size = sizeof(event);
    event.hdr.schema_version = MON_SCHEMA_VERSION + 1;
    CHECK(mon_decode_event(&event, sizeof(event), &decoded) == MON_DECODE_VERSION);
    event.hdr.schema_version = MON_SCHEMA_VERSION;
    event.hdr.event_type = 9;
    CHECK(mon_decode_event(&event, sizeof(event), &decoded) == MON_DECODE_TYPE);
    event.hdr.event_type = 65535;
    CHECK(mon_decode_event(&event, sizeof(event), &decoded) == MON_DECODE_TYPE);
    event.hdr.event_type = MON_EVENT_PROCESS_EXIT;
    event.hdr.flags = MON_FLAG_COMM_VALID;
    memset(event.hdr.comm, 'a', sizeof(event.hdr.comm));
    CHECK(mon_decode_event(&event, sizeof(event), &decoded) == MON_DECODE_PAYLOAD);
    return 0;
}

static int malformed_payloads(void)
{
    struct mon_decoded_event decoded;
    struct mon_process_exec_attempt_event event = {
        .hdr = make_header(MON_EVENT_PROCESS_EXEC_ATTEMPT, sizeof(event)),
        .path_len = MON_MAX_PATH_LEN,
    };
    event.hdr.flags = MON_FLAG_PATH_VALID;
    CHECK(mon_decode_event(&event, sizeof(event), &decoded) == MON_DECODE_PAYLOAD);
    event.path_len = 2;
    CHECK(mon_decode_event(&event, sizeof(event), &decoded) == MON_DECODE_PAYLOAD);
    memset(event.path, 'x', sizeof(event.path));
    CHECK(mon_decode_event(&event, sizeof(event), &decoded) == MON_DECODE_PAYLOAD);
    event.path[2] = '\0';
    event.hdr.flags |= MON_FLAG_PATH_TRUNCATED;
    CHECK(mon_decode_event(&event, sizeof(event), &decoded) == MON_DECODE_PAYLOAD);
    event.path_len = MON_MAX_PATH_LEN - 1;
    event.path[2] = 'x';
    event.path[event.path_len] = '\0';
    CHECK(mon_decode_event(&event, sizeof(event), &decoded) == MON_DECODE_OK);

    struct mon_file_open_event file = {
        .hdr = make_header(MON_EVENT_FILE_OPEN, sizeof(file)),
        .syscall_kind = MON_FILE_SYSCALL_OPENAT,
    };
    file.hdr.flags = MON_FLAG_RESOLVE_VALID;
    CHECK(mon_decode_event(&file, sizeof(file), &decoded) == MON_DECODE_PAYLOAD);
    file.hdr.flags = 0;
    file.syscall_kind = 0;
    CHECK(mon_decode_event(&file, sizeof(file), &decoded) == MON_DECODE_PAYLOAD);

    struct mon_net_connect_event net = {
        .hdr = make_header(MON_EVENT_NET_CONNECT, sizeof(net)),
        .family = MON_AF_INET6, .semantics = MON_NET_SEM_CONNECT_ATTEMPT, .addr_len = 16,
    };
    net.hdr.flags = MON_FLAG_ENDPOINT_VALID;
    CHECK(mon_decode_event(&net, sizeof(net), &decoded) == MON_DECODE_PAYLOAD);
    net.addr_len = 24;
    net.semantics = MON_NET_SEM_ESTABLISHED;
    CHECK(mon_decode_event(&net, sizeof(net), &decoded) == MON_DECODE_PAYLOAD);
    net.semantics = MON_NET_SEM_CONNECT_ATTEMPT;
    net.family = 0;
    CHECK(mon_decode_event(&net, sizeof(net), &decoded) == MON_DECODE_PAYLOAD);

    struct mon_cred_change_event cred = {
        .hdr = make_header(MON_EVENT_CRED_CHANGE, sizeof(cred)),
        .operation = MON_CRED_OP_SETUID, .nargs = 4,
    };
    CHECK(mon_decode_event(&cred, sizeof(cred), &decoded) == MON_DECODE_PAYLOAD);
    cred.nargs = 1;
    cred.operation = 99;
    CHECK(mon_decode_event(&cred, sizeof(cred), &decoded) == MON_DECODE_PAYLOAD);
    return 0;
}

static int collector_records(void)
{
    FILE *stream = tmpfile();
    CHECK(stream != NULL);
    struct mon_collector collector = {.output = stream, .pid_filter = 41};
    struct mon_process_exec_attempt_event attempt = {
        .hdr = make_header(MON_EVENT_PROCESS_EXEC_ATTEMPT, sizeof(attempt)),
        .path = "x\033\n", .path_len = 3,
    };
    attempt.hdr.flags = MON_FLAG_PATH_VALID;
    CHECK(mon_collector_record(&collector, &attempt, sizeof(attempt) - 1) == 0);
    CHECK(mon_collector_record(&collector, &attempt, sizeof(attempt)) == 0);
    attempt.hdr.pid = 43;
    CHECK(mon_collector_record(&collector, &attempt, sizeof(attempt)) == 0);

    char line[256] = {0};
    CHECK(fseek(stream, 0, SEEK_SET) == 0);
    CHECK(fgets(line, sizeof(line), stream) != NULL);
    CHECK(fgetc(stream) == EOF);
    CHECK(fclose(stream) == 0);
    CHECK(strstr(line, "PROCESS_EXEC_ATTEMPT pid=41") != NULL);
    CHECK(strstr(line, "outcome=unknown path=\"x\\x1b\\x0a\"") != NULL);
    CHECK(collector.records == 3 && collector.emitted == 1 && collector.filtered == 1);
    CHECK(collector.accepted[MON_EVENT_PROCESS_EXEC_ATTEMPT] == 2);
    CHECK(collector.malformed == 1 && collector.rejected[MON_DECODE_SIZE] == 1);
    return 0;
}

int main(void)
{
    return valid_records() || malformed_headers() || malformed_payloads() || collector_records();
}
