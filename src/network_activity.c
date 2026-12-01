#include "monitor/network_activity.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "monitor/event_processor.h"

struct mon_network_activity_store {
    struct mon_network_activity *items;
    size_t capacity;
    size_t count;
    size_t next;
};

struct mon_network_activity_store *mon_network_activity_store_create(size_t capacity)
{
    if (!capacity || capacity > SIZE_MAX / sizeof(struct mon_network_activity)) return NULL;
    struct mon_network_activity_store *store = calloc(1, sizeof(*store));
    if (!store) return NULL;
    store->items = calloc(capacity, sizeof(*store->items));
    if (!store->items) { free(store); return NULL; }
    store->capacity = capacity;
    return store;
}

void mon_network_activity_store_destroy(struct mon_network_activity_store **store)
{
    if (store && *store) { free((*store)->items); free(*store); *store = NULL; }
}

int mon_network_activity_record(struct mon_network_activity_store *store, mon_u64 run_id,
                                const struct mon_enriched_event *event)
{
    if (!store || !event || !run_id || event->event.header.event_type != MON_EVENT_NET_CONNECT)
        return -EINVAL;
    const struct mon_event_header *header = &event->event.header;
    const struct mon_net_connect_event *net = &event->event.wire.net;
    if (!(header->flags & MON_FLAG_ENDPOINT_VALID) ||
        (net->family != MON_AF_INET && net->family != MON_AF_INET6))
        return 0;
    struct mon_network_activity activity = {
        .run_id = run_id, .event_id = event->id,
        .timestamp_monotonic_ns = header->timestamp_ns,
        .pid = header->pid, .address_family = net->family,
        .destination_port = net->dst_port,
        .outcome = net->semantics == MON_NET_SEM_CONNECT_ATTEMPT
            ? MON_CONNECTION_ATTEMPTED : MON_CONNECTION_OUTCOME_UNKNOWN,
    };
    activity.process_generation_known = (header->flags & MON_FLAG_START_TIME_VALID) != 0;
    activity.process_start_ns = header->start_time_ns;
    if (header->flags & MON_FLAG_COMM_VALID)
        memcpy(activity.process_name, header->comm, sizeof(activity.process_name));
    if (event->process.subject.image_valid && !event->process.subject.image_truncated &&
        event->process.subject.image_len < sizeof(activity.executable)) {
        memcpy(activity.executable, event->process.subject.image, event->process.subject.image_len);
        activity.executable_known = true;
    }
    if (!inet_ntop(net->family == MON_AF_INET6 ? AF_INET6 : AF_INET, net->dst_addr,
                   activity.destination_ip, sizeof(activity.destination_ip)))
        return -errno;
    store->items[store->next] = activity;
    store->next = (store->next + 1) % store->capacity;
    if (store->count < store->capacity) ++store->count;
    return 0;
}

size_t mon_network_activity_count(const struct mon_network_activity_store *store)
{
    return store ? store->count : 0;
}

bool mon_network_activity_get_recent(const struct mon_network_activity_store *store,
                                     size_t offset, struct mon_network_activity *activity)
{
    if (!store || !activity || offset >= store->count) return false;
    size_t index = (store->next + store->capacity - 1 - offset) % store->capacity;
    *activity = store->items[index];
    return true;
}
