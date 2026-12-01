#include "monitor/collector.h"

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <string.h>

#include <bpf/libbpf.h>

#include "monitor/event_processor.h"
#include "monitor/network_activity.h"
#include "monitor/terminal.h"

int mon_collector_record(void *context, void *data, size_t size)
{
    struct mon_collector *collector = context;
    struct mon_decoded_event event;
    ++collector->records;

    enum mon_decode_status status = mon_decode_event(data, size, &event);
    if (status != MON_DECODE_OK) {
        ++collector->malformed;
        ++collector->rejected[status];
        return 0;
    }

    ++collector->accepted[event.header.event_type];
    bool filtered = collector->pid_filter && event.header.pid != collector->pid_filter;
    bool print_context = !filtered && collector->process_output;
    struct mon_enriched_event snapshot;
    bool retain_snapshot = print_context || collector->on_event ||
                           (collector->network_activity && event.header.event_type == MON_EVENT_NET_CONNECT);
    if (retain_snapshot && !collector->processor) {
        ++collector->processing_errors;
        return -EINVAL;
    }

    /* The TGID display filter must not hide parents or children from tracking. */
    if (collector->processor &&
        !mon_event_processor_record(collector->processor, &event,
                                    retain_snapshot ? &snapshot : NULL)) {
        ++collector->processing_errors;
        return -EOVERFLOW;
    }
    if (collector->network_activity && event.header.event_type == MON_EVENT_NET_CONNECT) {
        int status = mon_network_activity_record(collector->network_activity, collector->network_run_id, &snapshot);
        if (status) {
            ++collector->processing_errors;
            return status;
        }
    }
    if (collector->on_event) {
        int result = collector->on_event(collector->event_context, &snapshot);
        if (result) {
            ++collector->output_errors;
            return result;
        }
    }
    if (filtered) {
        ++collector->filtered;
        return 0;
    }
    if ((collector->output && mon_print_event(collector->output, &event) < 0) ||
        (print_context && mon_print_process_context(collector->process_output, &snapshot) < 0)) {
        ++collector->output_errors;
        return -EIO;
    }

    if (collector->output || print_context)
        ++collector->emitted;
    return 0;
}

static int ring_callback(void *context, void *data, size_t size)
{
    struct mon_collector *collector = context;
    int status = mon_collector_record(collector, data, size);

    /* Return to the main loop even if the ring stays busy during shutdown. */
    if (status == 0 && collector->stop_requested && *collector->stop_requested)
        return -EINTR;
    return status;
}

int mon_collector_open(struct mon_collector *collector, int map_fd)
{
    struct ring_buffer *ring = ring_buffer__new(map_fd, ring_callback, collector, NULL);
    int status = (int)libbpf_get_error(ring);
    if (!ring || status) {
        fprintf(stderr, "Open ring buffer consumer failed: %s\n",
                strerror(status < 0 ? -status : EINVAL));
        return -1;
    }
    collector->ring = ring;
    return 0;
}

int mon_collector_poll(struct mon_collector *collector, int timeout_ms)
{
    return ring_buffer__poll(collector->ring, timeout_ms);
}

int mon_collector_drain(struct mon_collector *collector)
{
    /* Only drain after detaching producers, so the remaining stream is finite. */
    collector->stop_requested = NULL;
    return ring_buffer__consume(collector->ring);
}

void mon_collector_report(const struct mon_collector *collector)
{
    fprintf(stderr, "Collector records=%" PRIu64 " emitted=%" PRIu64 " filtered=%" PRIu64
            " malformed=%" PRIu64 " output_errors=%" PRIu64 "\n",
            collector->records, collector->emitted, collector->filtered,
            collector->malformed, collector->output_errors);
    if (collector->processing_errors)
        fprintf(stderr, "Collector processing_errors=%" PRIu64 "\n", collector->processing_errors);
    for (mon_u16 type = 1; type < MON_EVENT_TYPE_MAX; ++type) {
        if (collector->accepted[type])
            fprintf(stderr, "Decoded %s=%" PRIu64 "\n", mon_event_name(type), collector->accepted[type]);
    }
    for (enum mon_decode_status status = MON_DECODE_SIZE; status < MON_DECODE_STATUS_COUNT; ++status) {
        if (collector->rejected[status])
            fprintf(stderr, "Rejected %s=%" PRIu64 "\n",
                    mon_decode_status_name(status), collector->rejected[status]);
    }
}

void mon_collector_close(struct mon_collector *collector)
{
    if (collector->ring)
        ring_buffer__free(collector->ring);
    collector->ring = NULL;
}
