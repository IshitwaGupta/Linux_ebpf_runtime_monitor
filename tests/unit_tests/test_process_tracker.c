#include <stdio.h>
#include <string.h>

#include "monitor/process_tracker.h"

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "line %d: %s failed\n", __LINE__, #condition); \
        return 1; \
    } \
} while (0)

static struct mon_decoded_event make_event(mon_u16 type, mon_u32 tgid, mon_u64 start, mon_u64 time)
{
    return (struct mon_decoded_event){
        .header = {
            .event_type = type, .pid = tgid, .tid = tgid,
            .timestamp_ns = time, .start_time_ns = start, .flags = MON_FLAG_START_TIME_VALID,
        },
    };
}

static void set_parent(struct mon_decoded_event *event, mon_u32 ppid)
{
    event->header.ppid = ppid;
    event->header.flags |= MON_FLAG_PPID_VALID;
}

static void set_child(struct mon_decoded_event *event, mon_u32 pid, mon_u64 start, mon_u32 ppid)
{
    event->header.flags |= MON_FLAG_CHILD_ID_VALID | MON_FLAG_CHILD_PPID_VALID;
    event->wire.fork.creator_tgid = event->header.pid;
    event->wire.fork.creator_tid = event->header.tid;
    event->wire.fork.child_tgid = pid;
    event->wire.fork.child_tid = pid;
    event->wire.fork.child_start_time_ns = start;
    event->wire.fork.child_ppid = ppid;
}

static void set_image(struct mon_decoded_event *event, const char *image)
{
    event->header.flags |= MON_FLAG_PATH_VALID;
    event->wire.exec.filename_len = (mon_u16)strlen(image);
    memcpy(event->wire.exec.filename, image, event->wire.exec.filename_len + 1);
}

static void set_comm(struct mon_decoded_event *event, const char *comm)
{
    event->header.flags |= MON_FLAG_COMM_VALID;
    memcpy(event->header.comm, comm, strlen(comm) + 1);
}

static struct mon_process_tracker *new_tracker(size_t capacity)
{
    return mon_process_tracker_create((struct mon_process_tracker_config){
        .capacity = capacity, .idle_ttl_ns = 100, .reorder_window_ns = 25,
    });
}

static bool has_image(const struct mon_process_snapshot *snapshot, const char *image, bool truncated)
{
    return snapshot->image_valid && snapshot->image_len == strlen(image) &&
           snapshot->image_truncated == truncated && strcmp(snapshot->image, image) == 0;
}

static bool image_unknown(const struct mon_process_snapshot *snapshot)
{
    return !snapshot->image_valid && !snapshot->image_truncated && !snapshot->image_len &&
           snapshot->image[0] == '\0';
}

static int inherited_image_lifecycle(void)
{
    struct mon_process_tracker *tracker = new_tracker(8);
    struct mon_process_context context;
    struct mon_process_snapshot snapshot;
    char creator_image[MON_MAX_PATH_LEN];
    CHECK(tracker);
    memset(creator_image, 'x', sizeof(creator_image) - 1);
    creator_image[0] = '/';
    creator_image[sizeof(creator_image) - 1] = '\0';

    struct mon_decoded_event event = make_event(MON_EVENT_PROCESS_EXEC, 11, 5, 12);
    set_image(&event, creator_image);
    event.header.flags |= MON_FLAG_PATH_TRUNCATED;
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_PROCESS_EXEC, 12, 6, 22);
    set_image(&event, "/real-parent");
    mon_process_tracker_observe(tracker, &event, &context);

    event = make_event(MON_EVENT_PROCESS_FORK, 11, 5, 21);
    event.header.tid = 13;
    set_child(&event, 22, 20, 12);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.child.status == MON_PROCESS_TRACKED && context.child.id.start_ns == 20);
    CHECK(context.child.parent.tgid == 12 && context.child.parent.start_ns == 6);
    CHECK(has_image(&context.child, creator_image, true));

    event = make_event(MON_EVENT_FILE_OPEN, 22, 20, 23);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(has_image(&context.subject, creator_image, true));
    event = make_event(MON_EVENT_NET_CONNECT, 22, 20, 24);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(has_image(&context.subject, creator_image, true));

    event = make_event(MON_EVENT_PROCESS_EXEC_ATTEMPT, 22, 20, 25);
    event.header.flags |= MON_FLAG_PATH_VALID;
    event.wire.exec_attempt.path_len = 8;
    memcpy(event.wire.exec_attempt.path, "/missing", 9);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(has_image(&context.subject, creator_image, true));

    event = make_event(MON_EVENT_PROCESS_EXEC, 22, 20, 26);
    set_image(&event, "/child");
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(has_image(&context.subject, "/child", false));

    event = make_event(MON_EVENT_PROCESS_FORK, 11, 5, 21);
    set_child(&event, 22, 20, 12);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(image_unknown(&context.child));
    CHECK(mon_process_tracker_lookup(tracker, (struct mon_process_id){22, 20}, &snapshot));
    CHECK(has_image(&snapshot, "/child", false));

    event = make_event(MON_EVENT_PROCESS_EXEC, 22, 20, 27);
    event.header.flags |= MON_FLAG_READ_FAILED;
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(image_unknown(&context.subject));
    event = make_event(MON_EVENT_PROCESS_FORK, 11, 5, 21);
    set_child(&event, 22, 20, 12);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(mon_process_tracker_lookup(tracker, (struct mon_process_id){22, 20}, &snapshot));
    CHECK(image_unknown(&snapshot));
    mon_process_tracker_destroy(tracker);
    return 0;
}

static int unknown_or_stale_creator_image(void)
{
    struct mon_process_tracker *tracker = new_tracker(8);
    struct mon_process_context context;
    struct mon_process_snapshot snapshot;
    CHECK(tracker);

    struct mon_decoded_event event = make_event(MON_EVENT_PROCESS_FORK, 11, 5, 21);
    set_child(&event, 22, 20, 11);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.child.parent.tgid == 11 && image_unknown(&context.child));

    event = make_event(MON_EVENT_PROCESS_EXEC_ATTEMPT, 11, 5, 22);
    event.header.flags |= MON_FLAG_PATH_VALID;
    event.wire.exec_attempt.path_len = 8;
    memcpy(event.wire.exec_attempt.path, "/missing", 9);
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_PROCESS_FORK, 11, 5, 24);
    set_child(&event, 23, 23, 11);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(image_unknown(&context.child));

    event = make_event(MON_EVENT_PROCESS_EXEC, 11, 5, 25);
    set_image(&event, "/old");
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_PROCESS_EXEC, 11, 5, 29);
    event.header.flags |= MON_FLAG_READ_FAILED;
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_PROCESS_FORK, 11, 5, 31);
    set_child(&event, 24, 30, 11);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.child.parent.tgid == 11 && image_unknown(&context.child));

    event = make_event(MON_EVENT_PROCESS_EXEC, 11, 5, 35);
    set_image(&event, "/too-new");
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_PROCESS_FORK, 11, 5, 36);
    set_child(&event, 25, 34, 11);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(image_unknown(&context.child));

    event = make_event(MON_EVENT_PROCESS_EXEC, 11, 37, 38);
    set_image(&event, "/reused-creator");
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_PROCESS_FORK, 11, 5, 36);
    set_child(&event, 26, 35, 11);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.status == MON_PROCESS_STALE && image_unknown(&context.child));

    event = make_event(MON_EVENT_PROCESS_FORK, 11, 37, 40);
    set_child(&event, 22, 39, 11);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(has_image(&context.child, "/reused-creator", false));
    event = make_event(MON_EVENT_FILE_OPEN, 22, 41, 42);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.id.start_ns == 41 && image_unknown(&context.subject));
    event = make_event(MON_EVENT_PROCESS_FORK, 11, 37, 40);
    set_child(&event, 22, 39, 11);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.child.status == MON_PROCESS_STALE && image_unknown(&context.child));
    CHECK(mon_process_tracker_lookup(tracker, (struct mon_process_id){22, 41}, &snapshot));
    CHECK(image_unknown(&snapshot));
    mon_process_tracker_destroy(tracker);
    return 0;
}

static int lifecycle_and_reuse(void)
{
    struct mon_process_tracker *tracker = new_tracker(8);
    struct mon_process_context context;
    struct mon_process_snapshot snapshot;
    const struct mon_process_id parent = {11, 10}, child = {22, 20};
    struct mon_process_id children[1];
    CHECK(tracker);

    struct mon_decoded_event event = make_event(MON_EVENT_PROCESS_FORK, 11, 10, 21);
    event.header.tid = 13;
    set_child(&event, 22, 20, 11);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.id.tgid == 11 && context.subject.id.start_ns == 10);
    CHECK(context.child.status == MON_PROCESS_TRACKED && context.child.lifecycle == MON_PROCESS_ACTIVE);
    CHECK(context.child.parent.tgid == 11 && context.child.parent.start_ns == 10);
    CHECK(mon_process_tracker_children(tracker, parent, children, 1) == 1);
    CHECK(children[0].tgid == child.tgid && children[0].start_ns == child.start_ns);

    event = make_event(MON_EVENT_PROCESS_EXEC, 22, 20, 25);
    set_image(&event, "/first");
    set_comm(&event, "first");
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.image_valid && strcmp(context.subject.image, "/first") == 0);

    event = make_event(MON_EVENT_PROCESS_EXEC_ATTEMPT, 22, 20, 26);
    event.header.flags |= MON_FLAG_PATH_VALID;
    memcpy(event.wire.exec_attempt.path, "/missing", 9);
    event.wire.exec_attempt.path_len = 8;
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(strcmp(context.subject.image, "/first") == 0);

    event = make_event(MON_EVENT_PROCESS_EXIT, 22, 20, 27);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.lifecycle == MON_PROCESS_LEADER_EXITED);
    CHECK(mon_process_tracker_lookup(tracker, child, &snapshot));

    event = make_event(MON_EVENT_FILE_OPEN, 22, 20, 28);
    event.header.tid = 23;
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.lifecycle == MON_PROCESS_ACTIVE && context.subject.id.start_ns == 20);

    event = make_event(MON_EVENT_PROCESS_EXIT, 22, 20, 27);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(mon_process_tracker_lookup(tracker, child, &snapshot) && snapshot.lifecycle == MON_PROCESS_ACTIVE);

    event = make_event(MON_EVENT_PROCESS_EXEC, 22, 20, 29);
    event.wire.exec.old_pid = 23; /* A worker replaced the image and became leader. */
    set_image(&event, "/worker");
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.id.start_ns == 20 && strcmp(context.subject.image, "/worker") == 0);

    event = make_event(MON_EVENT_FILE_OPEN, 22, 30, 31);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.id.start_ns == 30 && context.subject.lifecycle == MON_PROCESS_ACTIVE);
    CHECK(!context.subject.image_valid && !context.subject.parent_observed);
    CHECK(!mon_process_tracker_lookup(tracker, child, &snapshot));
    CHECK(mon_process_tracker_children(tracker, parent, NULL, 0) == 0);

    event = make_event(MON_EVENT_PROCESS_EXEC, 22, 20, 29);
    set_image(&event, "/stale");
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.status == MON_PROCESS_STALE && context.subject.id.start_ns == 20);
    CHECK(!context.subject.image_valid);
    CHECK(mon_process_tracker_lookup(tracker, (struct mon_process_id){22, 30}, &snapshot));
    CHECK(!snapshot.image_valid && snapshot.lifecycle == MON_PROCESS_ACTIVE);
    mon_process_tracker_destroy(tracker);
    return 0;
}

static int missing_and_late_parents(void)
{
    struct mon_process_tracker *tracker = new_tracker(8);
    struct mon_process_context context;
    struct mon_process_snapshot snapshot;
    const struct mon_process_id child = {30, 20};
    CHECK(tracker);

    struct mon_decoded_event event = make_event(MON_EVENT_PROCESS_FORK, 8, 5, 25);
    set_child(&event, 30, 20, 9); /* Creator and real parent differ. */
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.child.parent_observed && context.child.parent_tgid == 9 && !context.child.parent.tgid);

    event = make_event(MON_EVENT_FILE_OPEN, 9, 10, 24);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(mon_process_tracker_lookup(tracker, child, &snapshot) && !snapshot.parent.tgid);

    event.header.timestamp_ns = 26;
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(mon_process_tracker_lookup(tracker, child, &snapshot));
    CHECK(snapshot.parent.tgid == 9 && snapshot.parent.start_ns == 10);

    event = make_event(MON_EVENT_FILE_OPEN, 9, 27, 28);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(mon_process_tracker_lookup(tracker, child, &snapshot) && snapshot.parent.start_ns == 10);
    CHECK(mon_process_tracker_children(tracker, (struct mon_process_id){9, 27}, NULL, 0) == 0);

    event = make_event(MON_EVENT_FILE_OPEN, 30, 20, 29);
    set_parent(&event, 8);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.parent_tgid == 8);
    event.header.timestamp_ns = 28;
    set_parent(&event, 9);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(!context.subject.parent_observed);
    CHECK(mon_process_tracker_lookup(tracker, child, &snapshot) && snapshot.parent_tgid == 8);

    event = make_event(MON_EVENT_FILE_OPEN, 31, 21, 30);
    set_parent(&event, 9);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.parent_observed && !context.subject.parent.tgid); /* Reused parent is younger. */
    struct mon_process_id children[1];
    CHECK(mon_process_tracker_children(tracker, (struct mon_process_id){9, 27}, children, 1) == 0);

    event = make_event(MON_EVENT_FILE_OPEN, 32, 22, 31);
    set_parent(&event, 8);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(!context.subject.parent.tgid);
    event = make_event(MON_EVENT_PROCESS_FORK, 8, 5, 24);
    set_child(&event, 32, 22, 8);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.child.parent.tgid == 8 && context.child.parent.start_ns == 5);

    event = make_event(MON_EVENT_FILE_OPEN, 33, 23, 32);
    set_parent(&event, 8);
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_PROCESS_FORK, 8, 5, 25);
    set_child(&event, 33, 23, 9);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(mon_process_tracker_lookup(tracker, (struct mon_process_id){33, 23}, &snapshot));
    CHECK(snapshot.parent_tgid == 8 && !snapshot.parent.tgid);

    mon_process_tracker_destroy(tracker);
    return 0;
}

static int incomplete_and_reordered_events(void)
{
    struct mon_process_tracker *tracker = new_tracker(8);
    struct mon_process_context context;
    struct mon_process_snapshot snapshot;
    const struct mon_process_id id = {50, 12};
    CHECK(tracker);

    struct mon_decoded_event event = make_event(MON_EVENT_FILE_OPEN, 50, 12, 35);
    event.header.flags = MON_FLAG_PPID_VALID;
    event.header.ppid = 8;
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.status == MON_PROCESS_UNIDENTIFIED && mon_process_tracker_count(tracker) == 0);
    event = make_event(MON_EVENT_FILE_OPEN, 50, 36, 35);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.status == MON_PROCESS_UNIDENTIFIED);

    event = make_event(MON_EVENT_PROCESS_EXEC, 50, 12, 40);
    set_image(&event, "/new");
    set_comm(&event, "new");
    mon_process_tracker_observe(tracker, &event, &context);

    event = make_event(MON_EVENT_PROCESS_EXEC, 50, 12, 38);
    set_image(&event, "/old");
    set_comm(&event, "old");
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.status == MON_PROCESS_TRACKED && !context.subject.image_valid);
    CHECK(!context.subject.comm_valid && context.subject.lifecycle == MON_PROCESS_LIFECYCLE_UNKNOWN);
    CHECK(mon_process_tracker_lookup(tracker, id, &snapshot));
    CHECK(strcmp(snapshot.image, "/new") == 0 && strcmp(snapshot.comm, "new") == 0);

    event = make_event(MON_EVENT_PROCESS_EXEC, 50, 12, 41);
    mon_process_tracker_observe(tracker, &event, &context); /* New image, unavailable name. */
    CHECK(!context.subject.image_valid && !context.subject.comm_valid);
    event = make_event(MON_EVENT_FILE_OPEN, 50, 12, 39);
    set_comm(&event, "old");
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(mon_process_tracker_lookup(tracker, id, &snapshot) && !snapshot.comm_valid);

    event = make_event(MON_EVENT_PROCESS_FORK, 51, 5, 42);
    set_child(&event, 52, 40, 51);
    event.header.flags &= ~MON_FLAG_START_TIME_VALID;
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.status == MON_PROCESS_UNIDENTIFIED);
    CHECK(context.child.status == MON_PROCESS_TRACKED && context.child.parent_tgid == 51);
    CHECK(!context.child.parent.tgid);
    event.header.timestamp_ns = 43;
    event.header.flags &= ~MON_FLAG_CHILD_ID_VALID;
    event.wire.fork.child_tgid = 53;
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.child.status == MON_PROCESS_UNIDENTIFIED);

    mon_process_tracker_advance(tracker, 70);
    event = make_event(MON_EVENT_FILE_OPEN, 50, 12, 42);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.status == MON_PROCESS_STALE);
    mon_process_tracker_destroy(tracker);
    return 0;
}

static int capacity_and_expiry(void)
{
    CHECK(!mon_process_tracker_create((struct mon_process_tracker_config){0}));
    struct mon_process_tracker *tracker = new_tracker(2);
    struct mon_process_context context;
    struct mon_process_snapshot snapshot;
    CHECK(tracker);

    struct mon_decoded_event event = make_event(MON_EVENT_PROCESS_EXIT, 1, 1, 10);
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_FILE_OPEN, 2, 2, 11);
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_FILE_OPEN, 3, 3, 12);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(mon_process_tracker_count(tracker) == 2);
    CHECK(!mon_process_tracker_lookup(tracker, (struct mon_process_id){1, 1}, &snapshot));

    event = make_event(MON_EVENT_FILE_OPEN, 1, 1, 9);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.status == MON_PROCESS_STALE && mon_process_tracker_count(tracker) == 2);

    event = make_event(MON_EVENT_FILE_OPEN, 2, 2, 13);
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_FILE_OPEN, 4, 4, 14);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(!mon_process_tracker_lookup(tracker, (struct mon_process_id){3, 3}, &snapshot));
    CHECK(mon_process_tracker_lookup(tracker, (struct mon_process_id){2, 2}, &snapshot));

    mon_process_tracker_advance(tracker, 113);
    CHECK(mon_process_tracker_count(tracker) == 1);
    mon_process_tracker_advance(tracker, 60); /* Clock watermark cannot go backward. */
    CHECK(mon_process_tracker_count(tracker) == 1);
    mon_process_tracker_advance(tracker, 114);
    CHECK(mon_process_tracker_count(tracker) == 0);
    mon_process_tracker_destroy(tracker);

    tracker = new_tracker(1);
    CHECK(tracker);
    event = make_event(MON_EVENT_PROCESS_EXEC, 11, 10, 15);
    set_image(&event, "/evicted-creator");
    mon_process_tracker_observe(tracker, &event, &context);
    event = make_event(MON_EVENT_PROCESS_FORK, 11, 10, 21);
    set_child(&event, 22, 20, 11);
    mon_process_tracker_observe(tracker, &event, &context);
    CHECK(context.subject.status == MON_PROCESS_TRACKED && context.child.parent.tgid == 11);
    CHECK(context.child.parent.start_ns == 10 && mon_process_tracker_count(tracker) == 1);
    CHECK(!mon_process_tracker_lookup(tracker, (struct mon_process_id){11, 10}, &snapshot));
    CHECK(has_image(&context.child, "/evicted-creator", false));
    CHECK(mon_process_tracker_lookup(tracker, (struct mon_process_id){22, 20}, &snapshot));
    CHECK(has_image(&snapshot, "/evicted-creator", false));
    mon_process_tracker_destroy(tracker);

    tracker = new_tracker(64);
    CHECK(tracker);
    for (mon_u32 pid = 1; pid <= 256; ++pid) {
        event = make_event(MON_EVENT_FILE_OPEN, pid, pid, 500 + pid);
        mon_process_tracker_observe(tracker, &event, &context);
        CHECK(context.subject.status == MON_PROCESS_TRACKED);
        CHECK(mon_process_tracker_count(tracker) == (pid <= 64 ? pid : 64));
    }
    CHECK(!mon_process_tracker_lookup(tracker, (struct mon_process_id){192, 192}, &snapshot));
    CHECK(mon_process_tracker_lookup(tracker, (struct mon_process_id){193, 193}, &snapshot));
    CHECK(mon_process_tracker_lookup(tracker, (struct mon_process_id){256, 256}, &snapshot));
    mon_process_tracker_destroy(tracker);
    return 0;
}

int main(void)
{
    return inherited_image_lifecycle() || unknown_or_stale_creator_image() ||
           lifecycle_and_reuse() || missing_and_late_parents() ||
           incomplete_and_reordered_events() || capacity_and_expiry();
}
