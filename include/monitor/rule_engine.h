#ifndef MON_RULE_ENGINE_H
#define MON_RULE_ENGINE_H

#include <stddef.h>

#include "monitor/rules.h"

struct mon_rule_engine;
struct mon_event_processor;

/* The engine borrows the rule set and processor for its lifetime. */
struct mon_rule_engine *mon_rule_engine_create(const struct mon_rule_set *rules,
                                               struct mon_event_processor *processor,
                                               size_t state_capacity);
void mon_rule_engine_destroy(struct mon_rule_engine **engine);

/* Returns borrowed rule pointers for this event. Rate rules use the event's
 * CLOCK_MONOTONIC timestamp and group attempts by TGID and available start time. */
int mon_rule_engine_evaluate(struct mon_rule_engine *engine,
                             const struct mon_enriched_event *event,
                             const struct mon_rule **matches, size_t capacity,
                             size_t *match_count);

#endif
