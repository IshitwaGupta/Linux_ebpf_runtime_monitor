#ifndef MON_PROCESS_TRACKER_H
#define MON_PROCESS_TRACKER_H

#include <stdbool.h>
#include <stddef.h>

#include "monitor/event_decoder.h"

struct mon_process_tracker;

/* Stable within a host boot. Zero TGID means that no identity was established. */
struct mon_process_id {
    mon_u32 tgid;
    mon_u64 start_ns;
};

enum mon_process_lifecycle {
    MON_PROCESS_LIFECYCLE_UNKNOWN,
    MON_PROCESS_ACTIVE,
    MON_PROCESS_LEADER_EXITED,
};

enum mon_process_status {
    MON_PROCESS_UNIDENTIFIED,
    MON_PROCESS_TRACKED,
    MON_PROCESS_STALE,
    MON_PROCESS_UNAVAILABLE,
};

struct mon_process_snapshot {
    struct mon_process_id id;
    struct mon_process_id parent;
    mon_u32 parent_tgid;
    bool parent_observed;
    bool parent_from_fork; /* A fork record proved the retained parent generation. */
    enum mon_process_status status;
    enum mon_process_lifecycle lifecycle;
    char comm[MON_TASK_COMM_LEN]; /* Latest observed task comm at snapshot time. */
    bool comm_valid;
    char image[MON_MAX_PATH_LEN]; /* Raw executable context observed at exec or inherited at fork. */
    mon_u16 image_len;
    bool image_valid;
    bool image_truncated;
};

struct mon_process_context {
    struct mon_process_snapshot subject;
    struct mon_process_snapshot child; /* Populated for fork records. */
};

struct mon_process_tracker_config {
    size_t capacity;
    mon_u64 idle_ttl_ns;
    mon_u64 reorder_window_ns;
};

struct mon_process_tracker *mon_process_tracker_create(struct mon_process_tracker_config config);
void mon_process_tracker_destroy(struct mon_process_tracker *tracker);
/* Both events and explicit advances use the kernel CLOCK_MONOTONIC time domain. */
void mon_process_tracker_advance(struct mon_process_tracker *tracker, mon_u64 now_ns);
void mon_process_tracker_observe(struct mon_process_tracker *tracker,
                                 const struct mon_decoded_event *event,
                                 struct mon_process_context *context);
/* Lookups and child lists are current retained state, copied to caller storage. */
bool mon_process_tracker_lookup(struct mon_process_tracker *tracker, struct mon_process_id id,
                                 struct mon_process_snapshot *snapshot);
/* Return the total retained direct children and copy up to capacity (zero for a count). */
size_t mon_process_tracker_children(struct mon_process_tracker *tracker, struct mon_process_id parent,
                                    struct mon_process_id *children, size_t capacity);
size_t mon_process_tracker_count(const struct mon_process_tracker *tracker);

#endif /* MON_PROCESS_TRACKER_H */
