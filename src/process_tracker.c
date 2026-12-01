#include "monitor/process_tracker.h"

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define HASH_NONFATAL_OOM 1
#include <uthash.h>

struct process_entry {
    mon_u32 tgid; /* Key only the integer, avoiding struct padding in the hash. */
    struct mon_process_snapshot snapshot;
    mon_u64 last_seen_ns;
    mon_u64 touched_ns;
    mon_u64 parent_since_ns;
    mon_u64 parent_updated_ns;
    mon_u64 comm_ns;
    mon_u64 exec_ns;
    mon_u64 image_since_ns;
    bool exec_seen;
    struct process_entry *older;
    struct process_entry *newer;
    UT_hash_handle hh;
};

struct mon_process_tracker {
    struct mon_process_tracker_config config;
    struct process_entry *by_pid;
    struct process_entry *oldest;
    struct process_entry *newest;
    mon_u64 watermark_ns;
    mon_u64 admission_floor_ns;
    bool has_admission_floor;
};

static bool same_id(struct mon_process_id left, struct mon_process_id right)
{
    return left.tgid == right.tgid && left.start_ns == right.start_ns;
}

static struct process_entry *find_pid(struct mon_process_tracker *tracker, mon_u32 tgid)
{
    struct process_entry *entry;
    HASH_FIND(hh, tracker->by_pid, &tgid, sizeof(tgid), entry);
    return entry;
}

static void unlink_recent(struct mon_process_tracker *tracker, struct process_entry *entry)
{
    if (entry->older)
        entry->older->newer = entry->newer;
    else
        tracker->oldest = entry->newer;
    if (entry->newer)
        entry->newer->older = entry->older;
    else
        tracker->newest = entry->older;
}

static void touch(struct mon_process_tracker *tracker, struct process_entry *entry)
{
    if (entry != tracker->newest) {
        if (entry->older || entry->newer)
            unlink_recent(tracker, entry);

        entry->older = tracker->newest;
        entry->newer = NULL;
        if (tracker->newest)
            tracker->newest->newer = entry;
        else
            tracker->oldest = entry;
        tracker->newest = entry;
    }
    entry->touched_ns = tracker->watermark_ns;
}

static void remove_oldest(struct mon_process_tracker *tracker)
{
    struct process_entry *entry = tracker->oldest;

    /* Without this PID's tombstone, refuse an older event for an absent PID. */
    if (!tracker->has_admission_floor || entry->last_seen_ns > tracker->admission_floor_ns) {
        tracker->admission_floor_ns = entry->last_seen_ns;
        tracker->has_admission_floor = true;
    }
    unlink_recent(tracker, entry);
    HASH_DEL(tracker->by_pid, entry);
    free(entry);
}

struct mon_process_tracker *mon_process_tracker_create(struct mon_process_tracker_config config)
{
    if (!config.capacity || config.capacity >= UINT_MAX || !config.idle_ttl_ns ||
        config.reorder_window_ns > config.idle_ttl_ns)
        return NULL;

    struct mon_process_tracker *tracker = calloc(1, sizeof(*tracker));
    if (tracker)
        tracker->config = config;
    return tracker;
}

void mon_process_tracker_destroy(struct mon_process_tracker *tracker)
{
    if (!tracker)
        return;
    while (tracker->oldest)
        remove_oldest(tracker);
    free(tracker);
}

void mon_process_tracker_advance(struct mon_process_tracker *tracker, mon_u64 now_ns)
{
    if (now_ns > tracker->watermark_ns)
        tracker->watermark_ns = now_ns;
    while (tracker->oldest &&
           tracker->watermark_ns - tracker->oldest->touched_ns >= tracker->config.idle_ttl_ns)
        remove_oldest(tracker);
}

static void reset_entry(struct process_entry *entry, struct mon_process_id id)
{
    entry->snapshot = (struct mon_process_snapshot){.id = id, .status = MON_PROCESS_TRACKED};
    entry->last_seen_ns = 0;
    entry->parent_since_ns = 0;
    entry->parent_updated_ns = 0;
    entry->comm_ns = 0;
    entry->exec_ns = 0;
    entry->image_since_ns = 0;
    entry->exec_seen = false;
}

/* An identity rejected for mutation remains available on the enriched event. */
static struct process_entry *get_entry(struct mon_process_tracker *tracker, struct mon_process_id id,
                                       mon_u64 time_ns, struct mon_process_snapshot *result)
{
    if (!id.tgid || id.start_ns > time_ns)
        return NULL;
    result->id = id;
    result->status = MON_PROCESS_STALE;
    if (tracker->watermark_ns - time_ns > tracker->config.reorder_window_ns)
        return NULL;

    struct process_entry *entry = find_pid(tracker, id.tgid);
    if (entry) {
        if (entry->snapshot.id.start_ns > id.start_ns)
            return NULL;
        if (entry->snapshot.id.start_ns < id.start_ns)
            reset_entry(entry, id);
    } else {
        if (tracker->has_admission_floor && time_ns <= tracker->admission_floor_ns)
            return NULL;

        result->status = MON_PROCESS_UNAVAILABLE;
        entry = calloc(1, sizeof(*entry));
        if (!entry)
            return NULL;
        entry->tgid = id.tgid;
        HASH_ADD(hh, tracker->by_pid, tgid, sizeof(entry->tgid), entry);
        if (!entry->hh.tbl) {
            free(entry);
            return NULL;
        }
        if (HASH_COUNT(tracker->by_pid) > tracker->config.capacity)
            remove_oldest(tracker);
        reset_entry(entry, id);
    }
    touch(tracker, entry);
    return entry;
}

static void update_parent(struct process_entry *entry, mon_u32 parent, mon_u64 time_ns)
{
    struct mon_process_snapshot *snapshot = &entry->snapshot;
    if (parent == entry->tgid || (snapshot->parent_observed && time_ns <= entry->parent_updated_ns))
        return;
    if (!snapshot->parent_observed || snapshot->parent_tgid != parent) {
        snapshot->parent = (struct mon_process_id){0};
        snapshot->parent_from_fork = false;
        snapshot->parent_tgid = parent;
        snapshot->parent_observed = true;
        entry->parent_since_ns = time_ns;
    }
    entry->parent_updated_ns = time_ns;
}

static void resolve_parent(struct mon_process_tracker *tracker, struct process_entry *entry)
{
    struct mon_process_snapshot *child = &entry->snapshot;
    if (!child->parent_tgid || child->parent.tgid)
        return;
    struct process_entry *parent = find_pid(tracker, child->parent_tgid);
    /* Require an older generation with evidence that it existed at the
     * observation. A bare numeric PID may have been reused since last seen. */
    if (parent && parent->snapshot.id.start_ns < child->id.start_ns &&
        parent->last_seen_ns >= entry->parent_since_ns)
        child->parent = parent->snapshot.id;
}

static void snapshot_at(struct mon_process_tracker *tracker, struct process_entry *entry,
                        mon_u64 time_ns, struct mon_process_snapshot *result)
{
    resolve_parent(tracker, entry);
    *result = entry->snapshot;
    if (time_ns < entry->last_seen_ns)
        result->lifecycle = MON_PROCESS_LIFECYCLE_UNKNOWN;
    if (time_ns < entry->comm_ns) {
        result->comm_valid = false;
        memset(result->comm, 0, sizeof(result->comm));
    }
    if (time_ns < entry->image_since_ns) {
        result->image_valid = false;
        result->image_truncated = false;
        result->image_len = 0;
        memset(result->image, 0, sizeof(result->image));
    }
    if (time_ns < entry->parent_since_ns) {
        result->parent_observed = false;
        result->parent_from_fork = false;
        result->parent_tgid = 0;
        result->parent = (struct mon_process_id){0};
    }
}

static void update_lifecycle(struct process_entry *entry, bool leader_exit, mon_u64 time_ns)
{
    /* Leader exit is advisory: a later event can show that the TGID survived. */
    if (time_ns > entry->last_seen_ns ||
        (time_ns == entry->last_seen_ns &&
         (leader_exit || entry->snapshot.lifecycle == MON_PROCESS_LIFECYCLE_UNKNOWN))) {
        entry->last_seen_ns = time_ns;
        entry->snapshot.lifecycle = leader_exit ? MON_PROCESS_LEADER_EXITED : MON_PROCESS_ACTIVE;
    }
}

static struct process_entry *observe_subject(struct mon_process_tracker *tracker,
                                             const struct mon_decoded_event *event,
                                             struct mon_process_snapshot *result)
{
    const struct mon_event_header *header = &event->header;
    if (!(header->flags & MON_FLAG_START_TIME_VALID))
        return NULL;

    struct mon_process_id id = {header->pid, header->start_time_ns};
    mon_u64 time_ns = header->timestamp_ns;
    struct process_entry *entry = get_entry(tracker, id, time_ns, result);
    if (!entry)
        return NULL;
    update_lifecycle(entry, header->event_type == MON_EVENT_PROCESS_EXIT, time_ns);
    if (header->flags & MON_FLAG_PPID_VALID)
        update_parent(entry, header->ppid, time_ns);
    if ((header->flags & MON_FLAG_COMM_VALID) &&
        (!entry->exec_seen || time_ns >= entry->exec_ns) &&
        (time_ns > entry->comm_ns || (!entry->snapshot.comm_valid && time_ns == entry->comm_ns))) {
        memcpy(entry->snapshot.comm, header->comm, sizeof(entry->snapshot.comm));
        entry->snapshot.comm_valid = true;
        entry->comm_ns = time_ns;
    }
    if (header->event_type == MON_EVENT_PROCESS_EXEC && (!entry->exec_seen || time_ns > entry->exec_ns)) {
        struct mon_process_snapshot *snapshot = &entry->snapshot;
        entry->exec_seen = true;
        entry->exec_ns = time_ns;
        entry->image_since_ns = time_ns;
        if (!(header->flags & MON_FLAG_COMM_VALID) && time_ns > entry->comm_ns) {
            snapshot->comm_valid = false;
            memset(snapshot->comm, 0, sizeof(snapshot->comm));
            entry->comm_ns = time_ns;
        }
        snapshot->image_valid = (header->flags & MON_FLAG_PATH_VALID) != 0;
        snapshot->image_truncated = (header->flags & MON_FLAG_PATH_TRUNCATED) != 0;
        snapshot->image_len = snapshot->image_valid ? event->wire.exec.filename_len : 0;
        memset(snapshot->image, 0, sizeof(snapshot->image));
        if (snapshot->image_valid)
            memcpy(snapshot->image, event->wire.exec.filename, snapshot->image_len);
    }
    snapshot_at(tracker, entry, time_ns, result);
    return entry;
}

void mon_process_tracker_observe(struct mon_process_tracker *tracker,
                                 const struct mon_decoded_event *event,
                                 struct mon_process_context *context)
{
    *context = (struct mon_process_context){0};
    const struct mon_event_header *header = &event->header;
    mon_u64 time_ns = header->timestamp_ns;
    mon_process_tracker_advance(tracker, time_ns);
    const struct process_entry *creator_entry = observe_subject(tracker, event, &context->subject);
    if (header->event_type != MON_EVENT_PROCESS_FORK || !(header->flags & MON_FLAG_CHILD_ID_VALID))
        return;

    const struct mon_process_fork_event *fork_event = &event->wire.fork;
    if (fork_event->child_tgid == header->pid)
        return;
    struct mon_process_id id = {fork_event->child_tgid, fork_event->child_start_time_ns};
    const struct mon_process_snapshot *source = &context->subject;
    /* Capture eligibility before child insertion, which can evict the creator. */
    const bool inherit_image = creator_entry && source->image_valid &&
        fork_event->creator_tgid == source->id.tgid && fork_event->creator_tid == header->tid &&
        source->id.start_ns < id.start_ns && creator_entry->image_since_ns <= id.start_ns;
    struct process_entry *child = get_entry(tracker, id, time_ns, &context->child);
    if (!child)
        return;

    update_lifecycle(child, false, time_ns);
    if (inherit_image && !child->exec_seen && !child->snapshot.image_valid) {
        /* Inherited context leaves successful-exec state untouched. */
        memcpy(child->snapshot.image, source->image, sizeof(child->snapshot.image));
        child->snapshot.image_len = source->image_len;
        child->snapshot.image_valid = true;
        child->snapshot.image_truncated = source->image_truncated;
        child->image_since_ns = id.start_ns;
    }
    if (header->flags & MON_FLAG_CHILD_PPID_VALID) {
        update_parent(child, fork_event->child_ppid, time_ns);
        /* Fork can prove this edge even if inserting the child evicted its creator. */
        struct mon_process_id creator = context->subject.id;
        if (context->subject.status == MON_PROCESS_TRACKED && creator.start_ns < id.start_ns &&
            fork_event->creator_tgid == creator.tgid && fork_event->child_ppid == creator.tgid &&
            (!child->snapshot.parent.tgid || same_id(child->snapshot.parent, creator)) &&
            child->snapshot.parent_tgid == creator.tgid) {
            child->snapshot.parent = creator;
            child->snapshot.parent_from_fork = true;
            if (time_ns < child->parent_since_ns)
                child->parent_since_ns = time_ns;
        }
    }
    snapshot_at(tracker, child, time_ns, &context->child);
}

bool mon_process_tracker_lookup(struct mon_process_tracker *tracker, struct mon_process_id id,
                                 struct mon_process_snapshot *snapshot)
{
    struct process_entry *entry = find_pid(tracker, id.tgid);
    if (!entry || !same_id(entry->snapshot.id, id))
        return false;
    snapshot_at(tracker, entry, tracker->watermark_ns, snapshot);
    return true;
}

size_t mon_process_tracker_children(struct mon_process_tracker *tracker, struct mon_process_id parent,
                                    struct mon_process_id *children, size_t capacity)
{
    if (!parent.tgid)
        return 0;
    size_t count = 0;
    struct process_entry *entry, *next;
    HASH_ITER(hh, tracker->by_pid, entry, next) {
        if (entry->snapshot.parent_tgid != parent.tgid)
            continue;
        resolve_parent(tracker, entry);
        if (same_id(entry->snapshot.parent, parent)) {
            if (count < capacity)
                children[count] = entry->snapshot.id;
            ++count;
        }
    }
    return count;
}

size_t mon_process_tracker_count(const struct mon_process_tracker *tracker)
{
    return HASH_COUNT(tracker->by_pid);
}
