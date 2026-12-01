#include "monitor/terminal.h"

#include <arpa/inet.h>
#include <stdbool.h>
#include <inttypes.h>
#include <string.h>

#include "monitor/event_processor.h"

static void print_quoted(FILE *stream, const char *value, size_t length)
{
    fputc('"', stream);
    for (size_t i = 0; i < length; ++i) {
        unsigned int byte = (unsigned char)value[i];
        if (byte == '"' || byte == '\\')
            fprintf(stream, "\\%c", (int)byte);
        else if (byte < 32 || byte > 126)
            fprintf(stream, "\\x%02x", byte);
        else
            fputc((int)byte, stream);
    }
    fputc('"', stream);
}

static void print_path(FILE *stream, const char *path, mon_u16 length, mon_u32 flags)
{
    fputs(" path=", stream);
    if (flags & MON_FLAG_PATH_VALID)
        print_quoted(stream, path, length);
    else
        fputs("<unavailable>", stream);
    if (flags & MON_FLAG_PATH_TRUNCATED)
        fputs(" path_truncated=yes", stream);
}

static void print_file(FILE *stream, const struct mon_file_open_event *event, mon_u32 flags)
{
    fprintf(stream, " operation=%s outcome=unknown dirfd=%" PRId32,
            event->syscall_kind == MON_FILE_SYSCALL_OPENAT ? "openat" : "openat2", event->dfd);
    if (flags & MON_FLAG_OPEN_FLAGS_VALID)
        fprintf(stream, " open_flags=0x%" PRIx64, event->open_flags);
    if (flags & MON_FLAG_OPEN_MODE_VALID)
        fprintf(stream, " raw_mode=0%" PRIo64, event->mode);
    if (flags & MON_FLAG_RESOLVE_VALID)
        fprintf(stream, " resolve=0x%" PRIx64, event->resolve);
    print_path(stream, event->path, event->path_len, flags);
}

static void print_network(FILE *stream, const struct mon_net_connect_event *event, mon_u32 flags)
{
    const bool ipv6 = event->family == MON_AF_INET6;
    char address[INET6_ADDRSTRLEN];

    fprintf(stream, " operation=connect outcome=unknown family=%s fd=%" PRId32 " destination=",
            ipv6 ? "IPv6" : "IPv4", event->fd);
    if ((flags & MON_FLAG_ENDPOINT_VALID) &&
        inet_ntop(ipv6 ? AF_INET6 : AF_INET, event->dst_addr, address, sizeof(address))) {
        fprintf(stream, ipv6 ? "[%s]:%u" : "%s:%u", address, (unsigned int)event->dst_port);
    } else {
        fputs("<unavailable>", stream);
    }
}

static void print_credential(FILE *stream, const struct mon_cred_change_event *event, mon_u32 flags)
{
    fprintf(stream, " operation=%s outcome=unknown requested=",
            mon_credential_name(event->operation));
    for (mon_u32 i = 0; i < event->nargs; ++i) {
        if (i)
            fputc(',', stream);
        if (event->operation >= MON_CRED_OP_SETREUID && event->requested[i] == UINT32_MAX)
            fputs("unchanged", stream);
        else
            fprintf(stream, "%" PRIu32, event->requested[i]);
    }
    if (flags & MON_FLAG_OLD_IDS_VALID)
        fprintf(stream, " old_euid=%" PRIu32 " old_egid=%" PRIu32, event->old_euid, event->old_egid);
}

int mon_print_event(FILE *stream, const struct mon_decoded_event *event)
{
    const struct mon_event_header *header = &event->header;
    const mon_u32 flags = header->flags;

    fprintf(stream, "%s pid=%" PRIu32 " tid=%" PRIu32 " uid=%" PRIu32 " gid=%" PRIu32
            " time_ns=%" PRIu64, mon_event_name(header->event_type),
            header->pid, header->tid, header->uid, header->gid, header->timestamp_ns);
    if (flags & MON_FLAG_START_TIME_VALID)
        fprintf(stream, " start_ns=%" PRIu64, header->start_time_ns);
    if (flags & MON_FLAG_PPID_VALID)
        fprintf(stream, " ppid=%" PRIu32, header->ppid);
    if (flags & MON_FLAG_COMM_VALID) {
        fputs(" comm=", stream);
        print_quoted(stream, header->comm, strlen(header->comm));
    }
    if (flags & MON_FLAG_READ_FAILED)
        fputs(" read_failed=yes", stream);

    switch (header->event_type) {
    case MON_EVENT_PROCESS_EXEC:
        fprintf(stream, " image=replaced old_tid=%" PRIu32, event->wire.exec.old_pid);
        print_path(stream, event->wire.exec.filename, event->wire.exec.filename_len, flags);
        break;
    case MON_EVENT_PROCESS_EXEC_ATTEMPT:
        fputs(" operation=execve outcome=unknown", stream);
        print_path(stream, event->wire.exec_attempt.path, event->wire.exec_attempt.path_len, flags);
        break;
    case MON_EVENT_PROCESS_FORK:
        fprintf(stream, " child_pid=%" PRIu32, event->wire.fork.child_tgid);
        if (flags & MON_FLAG_CHILD_ID_VALID)
            fprintf(stream, " child_tid=%" PRIu32 " child_start_ns=%" PRIu64,
                    event->wire.fork.child_tid, event->wire.fork.child_start_time_ns);
        if (flags & MON_FLAG_CHILD_PPID_VALID)
            fprintf(stream, " child_ppid=%" PRIu32, event->wire.fork.child_ppid);
        break;
    case MON_EVENT_PROCESS_EXIT:
        fputs(" scope=group-leader", stream);
        if (flags & MON_FLAG_EXIT_CODE_VALID)
            fprintf(stream, " wait_status=%" PRId32, event->wire.exit.exit_code);
        break;
    case MON_EVENT_FILE_OPEN:
        print_file(stream, &event->wire.file, flags);
        break;
    case MON_EVENT_NET_CONNECT:
        print_network(stream, &event->wire.net, flags);
        break;
    case MON_EVENT_CRED_CHANGE:
        print_credential(stream, &event->wire.credential, flags);
        break;
    }

    return fputc('\n', stream) == EOF || ferror(stream) ? -1 : 0;
}

int mon_print_process_context(FILE *stream, const struct mon_enriched_event *event)
{
    const char *const status_names[] = {
        [MON_PROCESS_UNIDENTIFIED] = "unidentified",
        [MON_PROCESS_TRACKED] = "tracked",
        [MON_PROCESS_STALE] = "stale",
        [MON_PROCESS_UNAVAILABLE] = "unavailable",
    };
    const char *const lifecycle_names[] = {
        [MON_PROCESS_LIFECYCLE_UNKNOWN] = "unknown",
        [MON_PROCESS_ACTIVE] = "active",
        [MON_PROCESS_LEADER_EXITED] = "leader-exited",
    };
    const struct mon_process_snapshot *subject = &event->process.subject;
    const struct mon_process_snapshot *child = &event->process.child;
    const struct mon_event_header *header = &event->event.header;

    fprintf(stream, "Tracker id=%" PRIu64 " type=%s pid=%" PRIu32 " time_ns=%" PRIu64
            " status=%s lifecycle=%s", event->id, mon_event_name(header->event_type),
            header->pid, header->timestamp_ns, status_names[subject->status],
            lifecycle_names[subject->lifecycle]);
    if (subject->id.tgid)
        fprintf(stream, " start_ns=%" PRIu64, subject->id.start_ns);
    if (subject->parent.tgid)
        fprintf(stream, " parent_pid=%" PRIu32 " parent_start_ns=%" PRIu64,
                subject->parent.tgid, subject->parent.start_ns);
    if (child->id.tgid)
        fprintf(stream, " child_status=%s child_pid=%" PRIu32 " child_start_ns=%" PRIu64,
                status_names[child->status], child->id.tgid, child->id.start_ns);
    if (child->parent.tgid)
        fprintf(stream, " child_parent_pid=%" PRIu32 " child_parent_start_ns=%" PRIu64,
                child->parent.tgid, child->parent.start_ns);
    if (subject->image_valid) {
        fputs(" image=", stream);
        print_quoted(stream, subject->image, subject->image_len);
        if (subject->image_truncated)
            fputs(" image_truncated=yes", stream);
    }

    return fputc('\n', stream) == EOF || ferror(stream) ? -1 : 0;
}
