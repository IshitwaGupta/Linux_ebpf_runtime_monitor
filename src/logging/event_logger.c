#include "event_logger.h"

#include "monitor/event_processor.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>

static int add_text(struct mon_json_record *record, const char *key, const char *text)
{
    return mon_json_add_text(record, key, text, strlen(text));
}

static int add_bounded_text(struct mon_json_record *record, const char *key, const char *hex_key,
                            const char *text, size_t capacity)
{
    const char *end = memchr(text, '\0', capacity);
    return end ? mon_json_add_text_or_hex(record, key, hex_key, text, (size_t)(end - text)) : -EINVAL;
}

static int add_parent(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_process_id *parent = context;
    int result = mon_json_add_uint(record, "tgid", parent->tgid);
    if (!result)
        result = mon_json_add_uint(record, "start_ns", parent->start_ns);
    return result;
}

static int add_snapshot(struct mon_json_record *record, const struct mon_process_snapshot *snapshot,
                        bool parent_valid, mon_u32 parent_tgid)
{
    int result = 0;
    if (parent_valid)
        result = mon_json_add_uint(record, "parent_tgid", parent_tgid);
    else if (snapshot->parent_observed)
        result = mon_json_add_uint(record, "parent_tgid", snapshot->parent_tgid);

    if (!result && snapshot->parent_observed && snapshot->parent.tgid &&
        snapshot->parent.tgid == (parent_valid ? parent_tgid : snapshot->parent_tgid))
        result = mon_json_add_object(record, "parent", add_parent, &snapshot->parent);
    if (!result && snapshot->image_valid) {
        if (snapshot->image_len >= sizeof(snapshot->image))
            return -EINVAL;
        result = mon_json_add_text_or_hex(record, "executable", "executable_hex",
                                          snapshot->image, snapshot->image_len);
        if (!result)
            result = mon_json_add_bool(record, "executable_truncated", snapshot->image_truncated);
    }
    return result;
}

static int add_process(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_enriched_event *event = context;
    const struct mon_event_header *header = &event->event.header;
    mon_u32 flags = header->flags;
    int result = mon_json_add_uint(record, "tgid", header->pid);
    if (!result)
        result = mon_json_add_uint(record, "tid", header->tid);
    if (!result)
        result = mon_json_add_uint(record, "uid", header->uid);
    if (!result)
        result = mon_json_add_uint(record, "gid", header->gid);
    if (!result && (flags & MON_FLAG_START_TIME_VALID))
        result = mon_json_add_uint(record, "start_ns", header->start_time_ns);
    if (!result && (flags & MON_FLAG_COMM_VALID))
        result = add_bounded_text(record, "comm", "comm_hex", header->comm, sizeof(header->comm));
    else if (!result && event->process.subject.comm_valid)
        result = add_bounded_text(record, "comm", "comm_hex", event->process.subject.comm,
                                  sizeof(event->process.subject.comm));
    if (!result)
        result = add_snapshot(record, &event->process.subject, flags & MON_FLAG_PPID_VALID, header->ppid);
    return result;
}

static int add_path(struct mon_json_record *record, const char *path, size_t size, mon_u32 flags)
{
    if (!(flags & MON_FLAG_PATH_VALID))
        return 0;
    if (size >= MON_MAX_PATH_LEN)
        return -EINVAL;
    int result = mon_json_add_text_or_hex(record, "path", "path_hex", path, size);
    if (!result)
        result = mon_json_add_bool(record, "path_truncated", flags & MON_FLAG_PATH_TRUNCATED);
    return result;
}

static int add_child(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_enriched_event *event = context;
    const struct mon_process_fork_event *fork = &event->event.wire.fork;
    mon_u32 flags = event->event.header.flags;
    int result = mon_json_add_uint(record, "tgid", fork->child_tgid);
    if (!result && (flags & MON_FLAG_CHILD_ID_VALID)) {
        result = mon_json_add_uint(record, "tid", fork->child_tid);
        if (!result)
            result = mon_json_add_uint(record, "start_ns", fork->child_start_time_ns);
    }
    if (!result)
        result = add_snapshot(record, &event->process.child, flags & MON_FLAG_CHILD_PPID_VALID, fork->child_ppid);
    return result;
}

static int add_file(struct mon_json_record *record, const struct mon_file_open_event *file, mon_u32 flags)
{
    int result = add_text(record, "operation", file->syscall_kind == MON_FILE_SYSCALL_OPENAT ? "openat" : "openat2");
    if (!result)
        result = mon_json_add_int(record, "dirfd", file->dfd);
    if (!result && (flags & MON_FLAG_OPEN_FLAGS_VALID))
        result = mon_json_add_uint(record, "open_flags", file->open_flags);
    if (!result && (flags & MON_FLAG_OPEN_MODE_VALID))
        result = mon_json_add_uint(record, "mode", file->mode);
    if (!result && (flags & MON_FLAG_RESOLVE_VALID))
        result = mon_json_add_uint(record, "resolve", file->resolve);
    if (!result)
        result = add_path(record, file->path, file->path_len, flags);
    return result;
}

static int add_network(struct mon_json_record *record, const struct mon_net_connect_event *net, mon_u32 flags)
{
    bool ipv6 = net->family == MON_AF_INET6;
    int result = add_text(record, "operation", "connect");
    if (!result)
        result = add_text(record, "family", ipv6 ? "IPv6" : "IPv4");
    if (!result)
        result = add_text(record, "address_family", ipv6 ? "IPv6" : "IPv4");
    if (!result)
        result = add_text(record, "connection_phase", "attempt");
    if (!result)
        result = add_text(record, "connection_outcome",
                          net->semantics == MON_NET_SEM_ESTABLISHED ? "success" : "unknown");
    if (!result)
        result = add_text(record, "protocol", "unknown");
    if (!result)
        result = mon_json_add_int(record, "fd", net->fd);
    if (!result)
        result = mon_json_add_uint(record, "addr_len", net->addr_len);
    if (!result && (flags & MON_FLAG_ENDPOINT_VALID)) {
        char address[INET6_ADDRSTRLEN];
        if (!inet_ntop(ipv6 ? AF_INET6 : AF_INET, net->dst_addr, address, sizeof(address)))
            return -errno;
        result = add_text(record, "destination_address", address);
        if (!result)
            result = mon_json_add_uint(record, "destination_port", net->dst_port);
    }
    return result;
}

static int add_requested_id(struct mon_json_record *record, size_t index, const void *context)
{
    const struct mon_cred_change_event *cred = context;
    mon_u32 value = cred->requested[index];
    int result = mon_json_add_uint(record, "value", value);
    if (!result)
        result = mon_json_add_bool(record, "unchanged", cred->operation >= MON_CRED_OP_SETREUID && value == UINT32_MAX);
    return result;
}

static int add_credential(struct mon_json_record *record, const struct mon_cred_change_event *cred, mon_u32 flags)
{
    const char *operation = mon_credential_name(cred->operation);
    if (!operation || !cred->nargs || cred->nargs > sizeof(cred->requested) / sizeof(cred->requested[0]))
        return -EINVAL;
    int result = add_text(record, "operation", operation);
    if (!result)
        result = mon_json_add_object_array(record, "requested", cred->nargs, add_requested_id, cred);
    if (!result && (flags & MON_FLAG_OLD_IDS_VALID)) {
        result = mon_json_add_uint(record, "old_euid", cred->old_euid);
        if (!result)
            result = mon_json_add_uint(record, "old_egid", cred->old_egid);
    }
    return result;
}

static int add_payload(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_enriched_event *event = context;
    const struct mon_decoded_event *decoded = &event->event;
    mon_u32 flags = decoded->header.flags;
    int result;
    switch (decoded->header.event_type) {
    case MON_EVENT_PROCESS_EXEC:
        result = mon_json_add_uint(record, "old_tid", decoded->wire.exec.old_pid);
        return result ? result : add_path(record, decoded->wire.exec.filename, decoded->wire.exec.filename_len, flags);
    case MON_EVENT_PROCESS_EXEC_ATTEMPT:
        result = add_text(record, "operation", "execve");
        return result ? result : add_path(record, decoded->wire.exec_attempt.path, decoded->wire.exec_attempt.path_len, flags);
    case MON_EVENT_PROCESS_FORK:
        result = mon_json_add_uint(record, "creator_tgid", decoded->wire.fork.creator_tgid);
        if (!result)
            result = mon_json_add_uint(record, "creator_tid", decoded->wire.fork.creator_tid);
        return result ? result : mon_json_add_object(record, "child", add_child, event);
    case MON_EVENT_PROCESS_EXIT:
        result = add_text(record, "scope", "group-leader");
        if (!result && (flags & MON_FLAG_EXIT_CODE_VALID))
            result = mon_json_add_int(record, "wait_status", decoded->wire.exit.exit_code);
        return result;
    case MON_EVENT_FILE_OPEN:
        return add_file(record, &decoded->wire.file, flags);
    case MON_EVENT_NET_CONNECT:
        return add_network(record, &decoded->wire.net, flags);
    case MON_EVENT_CRED_CHANGE:
        return add_credential(record, &decoded->wire.credential, flags);
    default:
        return -EINVAL;
    }
}

static int add_semantics(struct mon_json_record *record, mon_u16 type)
{
    const char *phase = "attempt";
    const char *outcome = "unknown";
    if (type == MON_EVENT_PROCESS_EXEC) {
        phase = "outcome";
        outcome = "success";
    } else if (type == MON_EVENT_PROCESS_FORK || type == MON_EVENT_PROCESS_EXIT) {
        phase = "observation";
    }
    int result = add_text(record, "phase", phase);
    return result ? result : add_text(record, "outcome", outcome);
}

int mon_event_to_json(struct mon_json_record **out, uint64_t run_id,
                      const struct mon_enriched_event *event)
{
    if (!out || *out || !run_id || !event || !event->id)
        return -EINVAL;
    const struct mon_event_header *header = &event->event.header;
    const char *name = mon_event_name(header->event_type);
    if (!name || header->schema_version != MON_SCHEMA_VERSION)
        return -EINVAL;
    struct mon_json_record *record = NULL;
    int result = mon_json_record_create(&record, MON_EVENT_JSON_SCHEMA_VERSION);
    if (!result)
        result = mon_log_add_run_id(record, run_id);
    if (!result)
        result = mon_json_add_uint(record, "event_id", event->id);
    if (!result)
        result = mon_json_add_uint(record, "timestamp_monotonic_ns", header->timestamp_ns);
    if (!result)
        result = add_text(record, "event_type", name);
    if (!result)
        result = mon_json_add_uint(record, "wire_schema_version", header->schema_version);
    if (!result)
        result = mon_json_add_uint(record, "wire_flags", header->flags);
    if (!result)
        result = mon_json_add_bool(record, "read_failed", header->flags & MON_FLAG_READ_FAILED);
    if (!result)
        result = add_semantics(record, header->event_type);
    if (!result)
        result = mon_json_add_object(record, "process", add_process, event);
    if (!result)
        result = mon_json_add_object(record, "payload", add_payload, event);
    if (result) {
        mon_json_record_destroy(record);
        return result;
    }
    *out = record;
    return 0;
}

int mon_log_structured_event(struct mon_log_outputs *outputs, uint64_t run_id,
                              const struct mon_enriched_event *event)
{
    if (!outputs)
        return -EINVAL;
    struct mon_json_record *record = NULL;
    int result = mon_event_to_json(&record, run_id, event);
    if (!result)
        result = mon_log_event(outputs, record);
    mon_json_record_destroy(record);
    return result;
}
