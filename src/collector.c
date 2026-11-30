#include "collector.h"

#include <errno.h>
#include <inttypes.h>
#include <string.h>

#include <bpf/libbpf.h>

#include "event_processor.h"
#include "terminal.h"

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
    /* The TGID display filter must not hide parents or children from tracking. */
    mon_event_id id = 0;
    if (collector->processor) {
        id = mon_event_processor_record(collector->processor, &event, NULL);
        if (!id)
            return -EOVERFLOW;
    }
    if (collector->pid_filter && event.header.pid != collector->pid_filter) {
        ++collector->filtered;
        return 0;
    }
    if (mon_print_event(collector->output, &event) < 0) {
        ++collector->output_errors;
        return -EIO;
    }
    if (collector->process_output) {
        struct mon_enriched_event stored;
        if (!collector->processor || !mon_event_processor_get(collector->processor, id, &stored) ||
            mon_print_process_context(collector->process_output, &stored) < 0) {
            ++collector->output_errors;
            return -EIO;
        }
    }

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
