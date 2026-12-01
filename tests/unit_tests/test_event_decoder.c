#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "monitor/collector.h"
#include "monitor/event_decoder.h"
#include "monitor/terminal.h"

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
        .timestamp_ns = 6000000000ULL,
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
        .creator_tgid = 41, .creator_tid = 42,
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
    exit_event.hdr.tid = exit_event.hdr.pid;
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
    event.hdr.flags &= ~MON_FLAG_PATH_TRUNCATED;
    CHECK(mon_decode_event(&event, sizeof(event), &decoded) == MON_DECODE_PAYLOAD);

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

static int relationship_and_flag_validation(void)
{
    struct mon_decoded_event decoded;
    struct mon_process_fork_event fork_event = {
        .hdr = make_header(MON_EVENT_PROCESS_FORK, sizeof(fork_event)),
        .creator_tgid = 41, .creator_tid = 42, .child_tgid = 43,
        .child_tid = 43, .child_start_time_ns = 6000000000ULL, .child_ppid = 17,
    };
    fork_event.hdr.flags = MON_FLAG_CHILD_ID_VALID | MON_FLAG_CHILD_PPID_VALID |
                           MON_FLAG_START_TIME_VALID;
    fork_event.hdr.start_time_ns = 5000000000ULL;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_OK);
    fork_event.creator_tgid = 17;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_PAYLOAD);
    fork_event.creator_tgid = 41;
    fork_event.creator_tid = 41;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_PAYLOAD);
    fork_event.creator_tid = 42;
    fork_event.child_tid = 44;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_PAYLOAD);
    fork_event.child_tid = 43;
    fork_event.child_start_time_ns = fork_event.hdr.timestamp_ns + 1;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_PAYLOAD);
    fork_event.child_start_time_ns = fork_event.hdr.start_time_ns - 1;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_PAYLOAD);
    fork_event.hdr.flags = MON_FLAG_CHILD_PPID_VALID | MON_FLAG_READ_FAILED;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_OK);
    fork_event.child_ppid = 43;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_PAYLOAD);
    fork_event.hdr.flags = MON_FLAG_READ_FAILED;
    fork_event.child_tgid = 41;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_PAYLOAD);
    fork_event.child_tgid = 0;
    CHECK(mon_decode_event(&fork_event, sizeof(fork_event), &decoded) == MON_DECODE_PAYLOAD);

    struct mon_process_exit_event exit_event = {
        .hdr = make_header(MON_EVENT_PROCESS_EXIT, sizeof(exit_event)),
    };
    CHECK(mon_decode_event(&exit_event, sizeof(exit_event), &decoded) == MON_DECODE_PAYLOAD);
    exit_event.hdr.tid = exit_event.hdr.pid;
    exit_event.hdr.flags = MON_FLAG_START_TIME_VALID;
    exit_event.hdr.start_time_ns = exit_event.hdr.timestamp_ns + 1;
    CHECK(mon_decode_event(&exit_event, sizeof(exit_event), &decoded) == MON_DECODE_PAYLOAD);
    exit_event.hdr.flags = MON_FLAG_PPID_VALID;
    exit_event.hdr.ppid = exit_event.hdr.pid;
    CHECK(mon_decode_event(&exit_event, sizeof(exit_event), &decoded) == MON_DECODE_PAYLOAD);
    exit_event.hdr.ppid = 0;
    CHECK(mon_decode_event(&exit_event, sizeof(exit_event), &decoded) == MON_DECODE_OK);
    exit_event.hdr.pid = exit_event.hdr.tid = 0;
    CHECK(mon_decode_event(&exit_event, sizeof(exit_event), &decoded) == MON_DECODE_PAYLOAD);

    const mon_u32 invalid_flags[] = {
        MON_FLAG_PATH_VALID, MON_FLAG_OPEN_MODE_VALID, MON_FLAG_ENDPOINT_VALID,
        MON_FLAG_OLD_IDS_VALID, MON_FLAG_CHILD_ID_VALID, MON_FLAG_RESULT_VALID, UINT32_C(1) << 31,
    };
    exit_event.hdr.pid = exit_event.hdr.tid = 41;
    for (size_t i = 0; i < sizeof(invalid_flags) / sizeof(invalid_flags[0]); ++i) {
        exit_event.hdr.flags = invalid_flags[i];
        CHECK(mon_decode_event(&exit_event, sizeof(exit_event), &decoded) == MON_DECODE_PAYLOAD);
    }

    struct mon_net_connect_event net = {
        .hdr = make_header(MON_EVENT_NET_CONNECT, sizeof(net)),
        .family = MON_AF_INET, .semantics = MON_NET_SEM_CONNECT_ATTEMPT,
        .addr_len = 16,
    };
    net.hdr.flags = MON_FLAG_RESULT_VALID;
    CHECK(mon_decode_event(&net, sizeof(net), &decoded) == MON_DECODE_PAYLOAD);
    net.hdr.flags = MON_FLAG_ENDPOINT_VALID | MON_FLAG_READ_FAILED;
    CHECK(mon_decode_event(&net, sizeof(net), &decoded) == MON_DECODE_OK);

    struct mon_cred_change_event cred = {
        .hdr = make_header(MON_EVENT_CRED_CHANGE, sizeof(cred)),
        .operation = MON_CRED_OP_SETGID, .nargs = 1,
    };
    cred.hdr.flags = MON_FLAG_RESULT_VALID;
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

static int render_event(const void *record, size_t size, char *line, int capacity)
{
    struct mon_decoded_event decoded;
    CHECK(mon_decode_event(record, size, &decoded) == MON_DECODE_OK);
    FILE *stream = tmpfile();
    CHECK(stream != NULL);
    CHECK(mon_print_event(stream, &decoded) == 0);
    CHECK(fseek(stream, 0, SEEK_SET) == 0);
    CHECK(fgets(line, capacity, stream));
    CHECK(fgetc(stream) == EOF);
    CHECK(fclose(stream) == 0);
    return 0;
}

static int filesystem_and_exec_output(void)
{
    char line[1400];
    struct mon_file_open_event file = {
        .hdr = make_header(MON_EVENT_FILE_OPEN, sizeof(file)),
        .dfd = 7, .syscall_kind = MON_FILE_SYSCALL_OPENAT2,
        .open_flags = UINT64_C(0x100000001), .mode = 0644, .resolve = 2,
        .path = "../link/\nname", .path_len = 13,
    };
    file.hdr.flags = MON_FLAG_PATH_VALID | MON_FLAG_OPEN_FLAGS_VALID | MON_FLAG_RESOLVE_VALID |
                     MON_FLAG_READ_FAILED;
    CHECK(render_event(&file, sizeof(file), line, sizeof(line)) == 0);
    CHECK(strstr(line, "operation=openat2 outcome=unknown dirfd=7 open_flags=0x100000001"));
    CHECK(strstr(line, "resolve=0x2 path=\"../link/\\x0aname\""));
    CHECK(!strstr(line, "raw_mode="));

    file.hdr.flags = MON_FLAG_PATH_VALID | MON_FLAG_OPEN_MODE_VALID;
    file.path_len = 0;
    file.path[0] = '\0';
    CHECK(render_event(&file, sizeof(file), line, sizeof(line)) == 0);
    CHECK(strstr(line, "raw_mode=0644 path=\"\""));
    CHECK(!strstr(line, "open_flags=") && !strstr(line, "resolve="));
    file.hdr.flags = MON_FLAG_READ_FAILED;
    file.path[0] = 'x';
    CHECK(render_event(&file, sizeof(file), line, sizeof(line)) == 0);
    CHECK(strstr(line, "read_failed=yes") && strstr(line, "path=<unavailable>"));

    file.hdr.flags = MON_FLAG_PATH_VALID | MON_FLAG_PATH_TRUNCATED;
    file.path_len = MON_MAX_PATH_LEN - 1;
    memset(file.path, 'x', file.path_len);
    file.path[file.path_len] = '\0';
    CHECK(render_event(&file, sizeof(file), line, sizeof(line)) == 0);
    CHECK(strstr(line, "path_truncated=yes"));

    struct mon_process_exec_event exec = {
        .hdr = make_header(MON_EVENT_PROCESS_EXEC, sizeof(exec)),
        .old_pid = 42,
    };
    exec.hdr.tid = exec.hdr.pid;
    exec.hdr.flags = MON_FLAG_READ_FAILED;
    CHECK(render_event(&exec, sizeof(exec), line, sizeof(line)) == 0);
    CHECK(strstr(line, "image=replaced old_tid=42 path=<unavailable>"));
    CHECK(!strstr(line, "outcome=unknown"));
    return 0;
}

static int network_output(void)
{
    char line[512];
    struct mon_net_connect_event net = {
        .hdr = make_header(MON_EVENT_NET_CONNECT, sizeof(net)),
        .family = MON_AF_INET, .semantics = MON_NET_SEM_CONNECT_ATTEMPT,
        .addr_len = 16, .dst_port = 0x1234, .dst_addr = {192, 0, 2, 17},
    };
    net.hdr.flags = MON_FLAG_ENDPOINT_VALID;
    CHECK(render_event(&net, sizeof(net), line, sizeof(line)) == 0);
    CHECK(strstr(line, "operation=connect outcome=unknown family=IPv4 fd=0 destination=192.0.2.17:4660"));

    const mon_u8 ipv6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 3};
    memcpy(net.dst_addr, ipv6, sizeof(ipv6));
    net.family = MON_AF_INET6;
    net.addr_len = 24;
    net.dst_port = 65535;
    net.hdr.flags |= MON_FLAG_READ_FAILED;
    CHECK(render_event(&net, sizeof(net), line, sizeof(line)) == 0);
    CHECK(strstr(line, "outcome=unknown family=IPv6 fd=0 destination=[2001:db8::102:3]:65535"));
    net.addr_len = 23;
    net.hdr.flags = MON_FLAG_READ_FAILED;
    CHECK(render_event(&net, sizeof(net), line, sizeof(line)) == 0);
    CHECK(strstr(line, "destination=<unavailable>") && !strstr(line, "65535"));
    return 0;
}

static int credential_output(void)
{
    const struct {
        mon_u32 operation;
        mon_u32 nargs;
        const char *request;
    } cases[] = {
        {MON_CRED_OP_SETUID, 1, "operation=setuid outcome=unknown requested=4294967295"},
        {MON_CRED_OP_SETGID, 1, "operation=setgid outcome=unknown requested=4294967295"},
        {MON_CRED_OP_SETREUID, 2, "operation=setreuid outcome=unknown requested=unchanged,0"},
        {MON_CRED_OP_SETREGID, 2, "operation=setregid outcome=unknown requested=unchanged,0"},
        {MON_CRED_OP_SETRESUID, 3, "operation=setresuid outcome=unknown requested=unchanged,0,1000"},
        {MON_CRED_OP_SETRESGID, 3, "operation=setresgid outcome=unknown requested=unchanged,0,1000"},
    };
    char line[512];
    struct mon_decoded_event decoded;
    struct mon_cred_change_event cred = {
        .hdr = make_header(MON_EVENT_CRED_CHANGE, sizeof(cred)),
        .requested = {UINT32_MAX, 0, 1000}, .old_egid = 15,
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        cred.operation = cases[i].operation;
        cred.nargs = cases[i].nargs;
        cred.hdr.flags = MON_FLAG_OLD_IDS_VALID;
        CHECK(render_event(&cred, sizeof(cred), line, sizeof(line)) == 0);
        CHECK(strstr(line, cases[i].request));
        CHECK(strstr(line, "old_euid=0 old_egid=15"));
        cred.hdr.flags = MON_FLAG_READ_FAILED;
        CHECK(render_event(&cred, sizeof(cred), line, sizeof(line)) == 0);
        CHECK(!strstr(line, "old_euid=") && !strstr(line, "old_egid="));
        ++cred.nargs;
        CHECK(mon_decode_event(&cred, sizeof(cred), &decoded) == MON_DECODE_PAYLOAD);
    }
    return 0;
}

static int collector_errors(void)
{
    struct mon_process_exec_attempt_event attempt = {
        .hdr = make_header(MON_EVENT_PROCESS_EXEC_ATTEMPT, sizeof(attempt)),
    };
    FILE *full = fopen("/dev/full", "w");
    CHECK(full != NULL);
    CHECK(setvbuf(full, NULL, _IONBF, 0) == 0);
    struct mon_collector collector = {.output = full};
    CHECK(mon_collector_record(&collector, &attempt, sizeof(attempt)) == -EIO);
    CHECK(collector.output_errors == 1 && collector.processing_errors == 0);
    CHECK(collector.records == 1 && collector.accepted[MON_EVENT_PROCESS_EXEC_ATTEMPT] == 1);
    CHECK(collector.emitted == 0 && collector.filtered == 0 && collector.malformed == 0);
    CHECK(fclose(full) == 0);

    FILE *stream = tmpfile();
    CHECK(stream != NULL);
    collector = (struct mon_collector){.output = stream, .process_output = stream};
    CHECK(mon_collector_record(&collector, &attempt, sizeof(attempt)) == -EINVAL);
    CHECK(collector.processing_errors == 1 && collector.output_errors == 0);
    CHECK(collector.records == 1 && collector.accepted[MON_EVENT_PROCESS_EXEC_ATTEMPT] == 1);
    CHECK(collector.emitted == 0 && collector.filtered == 0 && collector.malformed == 0);
    CHECK(ftell(stream) == 0);
    CHECK(fclose(stream) == 0);
    return 0;
}

int main(void)
{
    return valid_records() || malformed_headers() || malformed_payloads() ||
           relationship_and_flag_validation() || filesystem_and_exec_output() ||
           network_output() || credential_output() || collector_records() || collector_errors();
}
