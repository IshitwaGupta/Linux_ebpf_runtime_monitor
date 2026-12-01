#ifndef MON_EVENT_PROCESSOR_H
#define MON_EVENT_PROCESSOR_H

#include "process_tracker.h"

struct mon_event_processor;

typedef mon_u64 mon_event_id;

struct mon_enriched_event {
    mon_event_id id; /* Arrival-order reference, scoped to one processor lifetime. */
    struct mon_decoded_event event;
    struct mon_process_context process;
};

/* Called once per recorded event, after enrichment, with the stored snapshot. */
typedef void (*mon_event_consumer_fn)(void *context, const struct mon_enriched_event *event);

struct mon_event_processor_config {
    struct mon_process_tracker_config tracker;
    size_t history_capacity;
};

/* All operations are single-threaded. Inputs and returned snapshots are owned by the caller. */
struct mon_event_processor *mon_event_processor_create(struct mon_event_processor_config config);
void mon_event_processor_destroy(struct mon_event_processor *processor);
/* Pass NULL to detach. At most one consumer; the detection pipeline is it. */
void mon_event_processor_set_consumer(struct mon_event_processor *processor,
                                      mon_event_consumer_fn consumer, void *context);
void mon_event_processor_advance(struct mon_event_processor *processor, mon_u64 now_ns);
/* Accepts a validated event, returns its ID, and optionally copies the stored snapshot. */
mon_event_id mon_event_processor_record(struct mon_event_processor *processor,
                                        const struct mon_decoded_event *event,
                                        struct mon_enriched_event *snapshot);
/* Expired history references and unknown process generations return false. */
bool mon_event_processor_get(const struct mon_event_processor *processor, mon_event_id id,
                             struct mon_enriched_event *snapshot);
bool mon_event_processor_history_bounds(const struct mon_event_processor *processor,
                                        mon_event_id *first, mon_event_id *last);
bool mon_event_processor_process_lookup(struct mon_event_processor *processor, struct mon_process_id id,
                                        struct mon_process_snapshot *snapshot);
size_t mon_event_processor_children(struct mon_event_processor *processor, struct mon_process_id parent,
                                    struct mon_process_id *children, size_t capacity);

#endif
