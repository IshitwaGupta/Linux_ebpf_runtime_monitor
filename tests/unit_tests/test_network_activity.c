#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "monitor/network_activity.h"
#include "monitor/event_processor.h"

int main(void)
{
    struct mon_network_activity_store *store = mon_network_activity_store_create(2);
    assert(store);
    struct mon_event_processor_config config = {
        .tracker = {.capacity = 4, .idle_ttl_ns = 100, .reorder_window_ns = 10},
        .history_capacity = 4,
    };
    struct mon_event_processor *processor = mon_event_processor_create(config);
    assert(processor);
    for (mon_u64 i = 1; i <= 3; ++i) {
        struct mon_net_connect_event wire = {
            .hdr = {.schema_version = MON_SCHEMA_VERSION, .event_type = MON_EVENT_NET_CONNECT,
                    .event_size = sizeof(wire), .timestamp_ns = i * 10, .start_time_ns = 4,
                    .pid = 70, .tid = 70, .flags = MON_FLAG_ENDPOINT_VALID | MON_FLAG_START_TIME_VALID |
                    MON_FLAG_COMM_VALID},
            .family = MON_AF_INET6, .protocol = MON_PROTO_UNKNOWN, .dst_port = 443,
            .semantics = MON_NET_SEM_CONNECT_ATTEMPT, .addr_len = 24,
            .dst_addr = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (mon_u8)i},
        };
        strcpy(wire.hdr.comm, "curl");
        struct mon_decoded_event decoded;
        struct mon_enriched_event event;
        assert(mon_decode_event(&wire, sizeof(wire), &decoded) == MON_DECODE_OK);
        assert(mon_event_processor_record(processor, &decoded, &event) == i);
        assert(mon_network_activity_record(store, 17, &event) == 0);
    }
    assert(mon_network_activity_count(store) == 2);
    struct mon_network_activity activity;
    assert(mon_network_activity_get_recent(store, 0, &activity));
    assert(activity.event_id == 3 && activity.run_id == 17 && activity.pid == 70);
    assert(activity.process_generation_known && activity.process_start_ns == 4);
    assert(!strcmp(activity.process_name, "curl") && !strcmp(activity.destination_ip, "2001:db8::3"));
    assert(activity.destination_port == 443 && activity.address_family == MON_AF_INET6);
    assert(activity.outcome == MON_CONNECTION_ATTEMPTED);
    mon_event_processor_destroy(processor);
    mon_network_activity_store_destroy(&store);
    assert(!store);
    puts("Network activity store lifecycle passed");
    return 0;
}
