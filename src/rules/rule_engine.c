#include "monitor/rule_engine.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "monitor/event_processor.h"

#define RATE_SAMPLE_CAPACITY 64u

struct rate_state {
    size_t rule_index;
    mon_u32 tgid;
    mon_u64 generation;
    mon_u64 last_seen;
    mon_u64 samples[RATE_SAMPLE_CAPACITY];
    size_t count;
    size_t next;
};

struct mon_rule_engine {
    const struct mon_rule_set *rules;
    struct mon_event_processor *processor;
    struct rate_state *states;
    size_t capacity;
};

struct mon_rule_engine *mon_rule_engine_create(const struct mon_rule_set *rules,
                                               struct mon_event_processor *processor, size_t capacity)
{
    if (!rules || !rules->count || !processor || !capacity || capacity > SIZE_MAX / sizeof(struct rate_state))
        return NULL;
    struct mon_rule_engine *engine = calloc(1, sizeof(*engine));
    if (!engine) return NULL;
    engine->states = calloc(capacity, sizeof(*engine->states));
    if (!engine->states) { free(engine); return NULL; }
    engine->rules = rules;
    engine->processor = processor;
    engine->capacity = capacity;
    return engine;
}

void mon_rule_engine_destroy(struct mon_rule_engine **engine)
{
    if (engine && *engine) {
        free((*engine)->states);
        free(*engine);
        *engine = NULL;
    }
}

static struct rate_state *rate_slot(struct mon_rule_engine *engine, size_t rule_index,
                                    const struct mon_enriched_event *event)
{
    mon_u32 tgid = event->event.header.pid;
    mon_u64 generation = (event->event.header.flags & MON_FLAG_START_TIME_VALID)
        ? event->event.header.start_time_ns : 0;
    struct rate_state *oldest = &engine->states[0];
    for (size_t i = 0; i < engine->capacity; ++i) {
        struct rate_state *state = &engine->states[i];
        if (state->tgid == tgid && state->generation == generation && state->rule_index == rule_index)
            return state;
        if (!state->tgid) return state;
        if (state->last_seen < oldest->last_seen) oldest = state;
    }
    return oldest;
}

static bool is_loopback(const struct mon_net_connect_event *event)
{
    static const mon_u8 ipv6_loopback[16] = {[15] = 1};
    static const mon_u8 mapped_prefix[12] = {[10] = 0xff, [11] = 0xff};
    if (event->family == MON_AF_INET)
        return event->dst_addr[0] == 127;
    return event->family == MON_AF_INET6 &&
           (!memcmp(event->dst_addr, ipv6_loopback, sizeof(ipv6_loopback)) ||
            (!memcmp(event->dst_addr, mapped_prefix, sizeof(mapped_prefix)) && event->dst_addr[12] == 127));
}

static size_t rate_observe(struct mon_rule_engine *engine, size_t rule_index,
                           const struct mon_rule *rule, const struct mon_enriched_event *event)
{
    if (event->event.header.event_type != MON_EVENT_NET_CONNECT ||
        !(event->event.header.flags & MON_FLAG_ENDPOINT_VALID) ||
        !(event->event.header.flags & MON_FLAG_START_TIME_VALID) ||
        !event->event.header.pid || !event->event.header.start_time_ns ||
        event->event.header.start_time_ns > event->event.header.timestamp_ns ||
        event->process.subject.status == MON_PROCESS_STALE ||
        event->event.wire.net.semantics != MON_NET_SEM_CONNECT_ATTEMPT ||
        (rule->conditions.connection_exclude_loopback && is_loopback(&event->event.wire.net)))
        return 0;
    struct rate_state *state = rate_slot(engine, rule_index, event);
    mon_u64 timestamp = event->event.header.timestamp_ns;
    if (state->tgid != event->event.header.pid || state->rule_index != rule_index ||
        state->generation != ((event->event.header.flags & MON_FLAG_START_TIME_VALID) ? event->event.header.start_time_ns : 0))
        memset(state, 0, sizeof(*state));
    state->tgid = event->event.header.pid;
    state->rule_index = rule_index;
    state->generation = (event->event.header.flags & MON_FLAG_START_TIME_VALID) ? event->event.header.start_time_ns : 0;
    if (timestamp > state->last_seen) state->last_seen = timestamp;
    state->samples[state->next] = timestamp;
    state->next = (state->next + 1) % RATE_SAMPLE_CAPACITY;
    if (state->count < RATE_SAMPLE_CAPACITY) ++state->count;
    size_t matches = 0;
    for (size_t i = 0; i < state->count; ++i)
        if (state->samples[i] <= timestamp && timestamp - state->samples[i] <= rule->conditions.connection_window_ns)
            ++matches;
    return matches;
}

int mon_rule_engine_evaluate(struct mon_rule_engine *engine,
                             const struct mon_enriched_event *event,
                             const struct mon_rule **matches, size_t capacity,
                             size_t *match_count)
{
    if (!engine || !event || (!matches && capacity) || !match_count)
        return -EINVAL;
    *match_count = 0;
    struct mon_process_snapshot parent;
    struct mon_process_snapshot *parent_ptr = NULL;
    const struct mon_process_id parent_id = event->process.subject.parent;
    if (parent_id.tgid && mon_event_processor_process_lookup(engine->processor, parent_id, &parent))
        parent_ptr = &parent;
    for (size_t i = 0; i < engine->rules->count; ++i) {
        const struct mon_rule *rule = &engine->rules->rules[i];
        if (!mon_rule_matches_event(rule, event, parent_ptr)) continue;
        if (rule->conditions.present_mask & MON_RULE_COND_NET_RATE) {
            size_t attempts = rate_observe(engine, i, rule, event);
            if (attempts < rule->conditions.connection_attempt_limit) continue;
        }
        if (*match_count == capacity) return -ENOSPC;
        matches[(*match_count)++] = rule;
    }
    return 0;
}
