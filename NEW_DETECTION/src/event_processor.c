#include "event_processor.h"

#include <stdint.h>
#include <stdlib.h>

struct mon_event_processor {
    struct mon_process_tracker *tracker;
    struct mon_enriched_event *history;
    size_t capacity;
    size_t count;
    mon_event_id latest;
    mon_event_consumer_fn consumer;
    void *consumer_context;
};

struct mon_event_processor *mon_event_processor_create(struct mon_event_processor_config config)
{
    if (!config.history_capacity || config.history_capacity > SIZE_MAX / sizeof(struct mon_enriched_event))
        return NULL;

    struct mon_event_processor *processor = calloc(1, sizeof(*processor));
    if (!processor)
        return NULL;
    processor->tracker = mon_process_tracker_create(config.tracker);
    if (processor->tracker)
        processor->history = calloc(config.history_capacity, sizeof(*processor->history));
    if (!processor->history) {
        mon_event_processor_destroy(processor);
        return NULL;
    }
    processor->capacity = config.history_capacity;
    return processor;
}

void mon_event_processor_destroy(struct mon_event_processor *processor)
{
    if (processor) {
        mon_process_tracker_destroy(processor->tracker);
        free(processor->history);
        free(processor);
    }
}

void mon_event_processor_set_consumer(struct mon_event_processor *processor,
                                      mon_event_consumer_fn consumer, void *context)
{
    processor->consumer = consumer;
    processor->consumer_context = context;
}

void mon_event_processor_advance(struct mon_event_processor *processor, mon_u64 now_ns)
{
    mon_process_tracker_advance(processor->tracker, now_ns);
}

mon_event_id mon_event_processor_record(struct mon_event_processor *processor,
                                        const struct mon_decoded_event *event,
                                        struct mon_enriched_event *snapshot)
{
    if (processor->latest == UINT64_MAX)
        return 0;

    mon_event_id id = ++processor->latest;
    struct mon_enriched_event *entry = &processor->history[(id - 1) % processor->capacity];
    entry->id = id;
    entry->event = *event;
    mon_process_tracker_observe(processor->tracker, event, &entry->process);
    if (processor->count < processor->capacity)
        ++processor->count;
    if (processor->consumer)
        processor->consumer(processor->consumer_context, entry);
    if (snapshot)
        *snapshot = *entry;
    return id;
}

bool mon_event_processor_get(const struct mon_event_processor *processor, mon_event_id id,
                             struct mon_enriched_event *snapshot)
{
    if (!id || id > processor->latest || processor->latest - id >= processor->count)
        return false;
    *snapshot = processor->history[(id - 1) % processor->capacity];
    return true;
}

bool mon_event_processor_history_bounds(const struct mon_event_processor *processor,
                                        mon_event_id *first, mon_event_id *last)
{
    if (!processor->count)
        return false;
    *first = processor->latest - processor->count + 1;
    *last = processor->latest;
    return true;
}

bool mon_event_processor_process_lookup(struct mon_event_processor *processor, struct mon_process_id id,
                                        struct mon_process_snapshot *snapshot)
{
    return mon_process_tracker_lookup(processor->tracker, id, snapshot);
}

size_t mon_event_processor_children(struct mon_event_processor *processor, struct mon_process_id parent,
                                    struct mon_process_id *children, size_t capacity)
{
    return mon_process_tracker_children(processor->tracker, parent, children, capacity);
}
