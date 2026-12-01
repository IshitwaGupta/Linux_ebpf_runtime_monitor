#include "monitor/event_decoder.h"

#include <stdbool.h>
#include <string.h>

enum {
    common_flags = MON_FLAG_READ_FAILED | MON_FLAG_START_TIME_VALID |
                   MON_FLAG_PPID_VALID | MON_FLAG_COMM_VALID,
    path_flags = MON_FLAG_PATH_VALID | MON_FLAG_PATH_TRUNCATED,
};

static const struct {
    size_t size;
    const char *name;
    mon_u32 flags;
} event_types[MON_EVENT_TYPE_MAX] = {
    [MON_EVENT_PROCESS_EXEC] = {
        sizeof(struct mon_process_exec_event), "PROCESS_EXEC", path_flags,
    },
    [MON_EVENT_PROCESS_EXEC_ATTEMPT] = {
        sizeof(struct mon_process_exec_attempt_event), "PROCESS_EXEC_ATTEMPT", path_flags,
    },
    [MON_EVENT_PROCESS_FORK] = {
        sizeof(struct mon_process_fork_event), "PROCESS_FORK",
        MON_FLAG_CHILD_ID_VALID | MON_FLAG_CHILD_PPID_VALID,
    },
    [MON_EVENT_PROCESS_EXIT] = {
        sizeof(struct mon_process_exit_event), "PROCESS_EXIT", MON_FLAG_EXIT_CODE_VALID,
    },
    [MON_EVENT_FILE_OPEN] = {
        sizeof(struct mon_file_open_event), "FILE_OPEN",
        path_flags | MON_FLAG_OPEN_FLAGS_VALID | MON_FLAG_OPEN_MODE_VALID | MON_FLAG_RESOLVE_VALID,
    },
    [MON_EVENT_NET_CONNECT] = {
        sizeof(struct mon_net_connect_event), "NETWORK_CONNECT", MON_FLAG_ENDPOINT_VALID,
    },
    [MON_EVENT_CRED_CHANGE] = {
        sizeof(struct mon_cred_change_event), "CREDENTIAL_CHANGE", MON_FLAG_OLD_IDS_VALID,
    },
};

static const struct {
    const char *name;
    mon_u32 nargs;
} credential_operations[] = {
    [MON_CRED_OP_SETUID] = {"setuid", 1},
    [MON_CRED_OP_SETGID] = {"setgid", 1},
    [MON_CRED_OP_SETREUID] = {"setreuid", 2},
    [MON_CRED_OP_SETREGID] = {"setregid", 2},
    [MON_CRED_OP_SETRESUID] = {"setresuid", 3},
    [MON_CRED_OP_SETRESGID] = {"setresgid", 3},
};

const char *mon_event_name(mon_u16 event_type)
{
    return event_type < MON_EVENT_TYPE_MAX ? event_types[event_type].name : NULL;
}

const char *mon_credential_name(mon_u32 operation)
{
    return operation < sizeof(credential_operations) / sizeof(credential_operations[0])
        ? credential_operations[operation].name : NULL;
}

const char *mon_decode_status_name(enum mon_decode_status status)
{
    switch (status) {
    case MON_DECODE_OK: return "ok";
    case MON_DECODE_SIZE: return "invalid-size";
    case MON_DECODE_VERSION: return "unsupported-schema";
    case MON_DECODE_TYPE: return "unknown-type";
    case MON_DECODE_PAYLOAD: return "invalid-payload";
    default: return "unknown-error";
    }
}

static bool valid_path(const char *path, mon_u16 length, mon_u32 flags)
{
    if (!(flags & MON_FLAG_PATH_VALID))
        return length == 0 && !(flags & MON_FLAG_PATH_TRUNCATED);
    if (length >= MON_MAX_PATH_LEN)
        return false;
    if (((flags & MON_FLAG_PATH_TRUNCATED) != 0) != (length == MON_MAX_PATH_LEN - 1))
        return false;
    return memchr(path, '\0', (size_t)length + 1) == path + length;
}

static bool valid_header(const struct mon_event_header *header)
{
    mon_u32 flags = header->flags;
    return !(flags & ~(common_flags | event_types[header->event_type].flags)) &&
           header->pid && header->tid &&
           (!(flags & MON_FLAG_START_TIME_VALID) || header->start_time_ns <= header->timestamp_ns) &&
           (!(flags & MON_FLAG_PPID_VALID) || header->ppid != header->pid) &&
           (!(flags & MON_FLAG_COMM_VALID) || memchr(header->comm, '\0', sizeof(header->comm)));
}

static bool valid_fork(const struct mon_process_fork_event *event)
{
    const struct mon_event_header *header = &event->hdr;
    if (event->creator_tgid != header->pid || event->creator_tid != header->tid ||
        !event->child_tgid || event->child_tgid == header->pid)
        return false;
    if ((header->flags & MON_FLAG_CHILD_PPID_VALID) && event->child_ppid == event->child_tgid)
        return false;
    if (!(header->flags & MON_FLAG_CHILD_ID_VALID))
        return true;
    return event->child_tid == event->child_tgid &&
           event->child_start_time_ns <= header->timestamp_ns &&
           (!(header->flags & MON_FLAG_START_TIME_VALID) ||
            event->child_start_time_ns >= header->start_time_ns);
}

static bool valid_payload(const struct mon_decoded_event *event)
{
    mon_u32 flags = event->header.flags;
    switch (event->header.event_type) {
    case MON_EVENT_PROCESS_EXEC:
        return valid_path(event->wire.exec.filename, event->wire.exec.filename_len, flags);
    case MON_EVENT_PROCESS_EXEC_ATTEMPT:
        return valid_path(event->wire.exec_attempt.path, event->wire.exec_attempt.path_len, flags);
    case MON_EVENT_PROCESS_FORK:
        return valid_fork(&event->wire.fork);
    case MON_EVENT_PROCESS_EXIT:
        return event->header.tid == event->header.pid;
    case MON_EVENT_FILE_OPEN: {
        const struct mon_file_open_event *file = &event->wire.file;
        return (file->syscall_kind == MON_FILE_SYSCALL_OPENAT2 ||
                (file->syscall_kind == MON_FILE_SYSCALL_OPENAT && !(flags & MON_FLAG_RESOLVE_VALID))) &&
               valid_path(file->path, file->path_len, flags);
    }
    case MON_EVENT_NET_CONNECT: {
        const struct mon_net_connect_event *net = &event->wire.net;
        if (net->semantics != MON_NET_SEM_CONNECT_ATTEMPT || net->protocol != MON_PROTO_UNKNOWN)
            return false;
        switch (net->family) {
        case MON_AF_INET: return net->addr_len >= ((flags & MON_FLAG_ENDPOINT_VALID) ? 16u : 2u);
        case MON_AF_INET6: return net->addr_len >= ((flags & MON_FLAG_ENDPOINT_VALID) ? 24u : 2u);
        default: return false;
        }
    }
    case MON_EVENT_CRED_CHANGE: {
        const struct mon_cred_change_event *cred = &event->wire.credential;
        return mon_credential_name(cred->operation) &&
               cred->nargs == credential_operations[cred->operation].nargs;
    }
    default:
        return false;
    }
}

enum mon_decode_status mon_decode_event(const void *data, size_t size,
                                        struct mon_decoded_event *event)
{
    struct mon_event_header header;

    if (!data || size < sizeof(header) || size > MON_MAX_EVENT_SIZE)
        return MON_DECODE_SIZE;
    memcpy(&header, data, sizeof(header));
    if (header.schema_version != MON_SCHEMA_VERSION)
        return MON_DECODE_VERSION;
    if (header.event_size != size)
        return MON_DECODE_SIZE;
    if (!mon_event_name(header.event_type))
        return MON_DECODE_TYPE;
    if (size != event_types[header.event_type].size)
        return MON_DECODE_SIZE;
    if (!valid_header(&header))
        return MON_DECODE_PAYLOAD;

    event->header = header;
    memcpy(&event->wire, data, size);
    memset((unsigned char *)&event->wire + size, 0, sizeof(event->wire) - size);
    return valid_payload(event) ? MON_DECODE_OK : MON_DECODE_PAYLOAD;
}
