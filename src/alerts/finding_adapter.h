#ifndef MON_FINDING_ADAPTER_H
#define MON_FINDING_ADAPTER_H

#include "monitor/detector.h"

#include "alert_types.h"

struct mon_finding_sources {
    const struct mon_event_processor *processor;
    const struct mon_rule_set *rules;
    const struct mon_rule *(*find_rule)(const struct mon_rule_set *rules, const char *id);
    /* Optional immutable observation metadata for evidence outside processor history. */
    bool (*get_observation)(const void *context, mon_event_id id, enum mon_alert_observation *value);
    const void *observation_context;
};

/* The public detector type is the current input contract. This adapter neither
 * assigns delivery IDs nor submits to the alert manager. Returns negative errno
 * on error and leaves output untouched. Sources can be NULL. */
int mon_finding_to_alert_details(struct mon_alert_details *out, const struct mon_alert *finding,
                                 const struct mon_finding_sources *sources);

#endif
