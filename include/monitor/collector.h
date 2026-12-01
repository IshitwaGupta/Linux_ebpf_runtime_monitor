#ifndef MON_COLLECTOR_H
#define MON_COLLECTOR_H

#include <signal.h>
#include <stddef.h>
#include <stdio.h>

#include "monitor/event_decoder.h"

struct ring_buffer;
struct mon_event_processor;
struct mon_enriched_event;
struct mon_network_activity_store;

struct mon_collector {
    struct ring_buffer *ring;
    struct mon_event_processor *processor;
    int (*on_event)(void *context, const struct mon_enriched_event *event);
    void *event_context;
    /* Optional bounded network history; records are exposed by network_activity.h. */
    struct mon_network_activity_store *network_activity;
    mon_u64 network_run_id;
    FILE *output;
    FILE *process_output;
    const volatile sig_atomic_t *stop_requested;
    mon_u32 pid_filter;
    mon_u64 records;
    mon_u64 emitted;
    mon_u64 filtered;
    mon_u64 malformed;
    mon_u64 output_errors;
    mon_u64 processing_errors;
    mon_u64 accepted[MON_EVENT_TYPE_MAX];
    mon_u64 rejected[MON_DECODE_STATUS_COUNT];
};

int mon_collector_open(struct mon_collector *collector, int map_fd);
int mon_collector_record(void *context, void *data, size_t size);
int mon_collector_poll(struct mon_collector *collector, int timeout_ms);
int mon_collector_drain(struct mon_collector *collector);
void mon_collector_report(const struct mon_collector *collector);
void mon_collector_close(struct mon_collector *collector);

#endif /* MON_COLLECTOR_H */
