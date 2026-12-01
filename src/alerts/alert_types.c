#include "alert_types.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int mon_alert_id_format(char *text, size_t size, struct mon_alert_id id)
{
    if (!text || !id.run_id || !id.sequence)
        return -EINVAL;
    if (size < MON_ALERT_ID_BYTES)
        return -ENOSPC;
    int length = snprintf(text, size, "%016" PRIx64 ":%" PRIu64, id.run_id, id.sequence);
    return length < 0 ? -EIO : 0;
}

const char *mon_alert_severity_name(enum mon_alert_severity severity)
{
    switch (severity) {
    case MON_ALERT_LOW: return "LOW";
    case MON_ALERT_MEDIUM: return "MEDIUM";
    case MON_ALERT_HIGH: return "HIGH";
    case MON_ALERT_CRITICAL: return "CRITICAL";
    }
    return NULL;
}

const char *mon_alert_observation_name(enum mon_alert_observation observation)
{
    switch (observation) {
    case MON_ALERT_OBSERVATION_UNKNOWN: return "unknown";
    case MON_ALERT_ATTEMPT: return "attempt/outcome=unknown";
    case MON_ALERT_SUCCEEDED: return "outcome=success";
    case MON_ALERT_FAILED: return "outcome=failure";
    }
    return NULL;
}

static bool valid_process(const struct mon_alert_process *process)
{
    if (!memchr(process->comm, '\0', sizeof(process->comm)) ||
        !memchr(process->executable, '\0', sizeof(process->executable)))
        return false;
    if (!process->tgid)
        return !process->generation_known && !process->parent_tgid &&
               !process->parent_generation_known && !process->comm[0] && !process->executable[0];
    return process->parent_tgid != process->tgid &&
           (process->parent_tgid || !process->parent_generation_known);
}

bool mon_alert_details_valid(const struct mon_alert_details *details)
{
    if (!details || !mon_alert_severity_name(details->severity) ||
        !details->rule_count || details->rule_count > MON_ALERT_MAX_RULES ||
        !details->evidence_count || details->evidence_count > MON_DISPATCH_MAX_EVIDENCE ||
        !details->explanation[0] || !memchr(details->explanation, '\0', sizeof(details->explanation)) ||
        !memchr(details->finding_key, '\0', sizeof(details->finding_key)) ||
        !valid_process(&details->process))
        return false;

    for (size_t i = 0; i < details->rule_count; ++i) {
        const struct mon_alert_rule *rule = &details->rules[i];
        if (!rule->id[0] || !memchr(rule->id, '\0', sizeof(rule->id)) ||
            !memchr(rule->name, '\0', sizeof(rule->name)) ||
            !memchr(rule->description, '\0', sizeof(rule->description)))
            return false;
        for (size_t j = 0; j < i; ++j)
            if (strcmp(rule->id, details->rules[j].id) == 0)
                return false;
    }
    for (size_t i = 0; i < details->evidence_count; ++i) {
        const struct mon_alert_evidence *evidence = &details->evidence[i];
        if (!evidence->event_id || !mon_alert_observation_name(evidence->observation))
            return false;
        for (size_t j = 0; j < i; ++j)
            if (evidence->event_id == details->evidence[j].event_id)
                return false;
    }
    return true;
}
