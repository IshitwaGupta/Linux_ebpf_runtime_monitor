#ifndef MON_NETWORK_ACTIVITY_H
#define MON_NETWORK_ACTIVITY_H

#include <stdbool.h>
#include <stddef.h>
#include "shared/event.h"

enum mon_connection_outcome {
    MON_CONNECTION_OUTCOME_UNKNOWN = 0,
    MON_CONNECTION_ATTEMPTED,
    MON_CONNECTION_ESTABLISHED,
    MON_CONNECTION_FAILED,
};

/* Stable, owned userspace view; event_id is run-scoped and resolves in events.jsonl. */
struct mon_network_activity {
    mon_u64 run_id;
    mon_u64 event_id;
    mon_u64 timestamp_monotonic_ns;
    mon_u32 pid;
    mon_u64 process_start_ns;
    bool process_generation_known;
    char process_name[MON_TASK_COMM_LEN];
    char executable[MON_MAX_PATH_LEN];
    bool executable_known;
    mon_u16 address_family;
    char destination_ip[46];
    mon_u16 destination_port;
    enum mon_connection_outcome outcome;
};

struct mon_enriched_event;
struct mon_network_activity_store;

/* Bounded, single-threaded ring of the newest observations. `capacity` is required. */
struct mon_network_activity_store *mon_network_activity_store_create(size_t capacity);
void mon_network_activity_store_destroy(struct mon_network_activity_store **store);
int mon_network_activity_record(struct mon_network_activity_store *store, mon_u64 run_id,
                                const struct mon_enriched_event *event);
size_t mon_network_activity_count(const struct mon_network_activity_store *store);
/* offset 0 is newest. Returns false when offset is outside retained history. */
bool mon_network_activity_get_recent(const struct mon_network_activity_store *store,
                                     size_t offset, struct mon_network_activity *activity);

#endif
