#include "finding_adapter.h"

#include <errno.h>
#include <string.h>

static int copy_text(char *out, size_t capacity, const char *text, size_t size)
{
    const char *end = memchr(text, '\0', size);
    if (!end)
        return -EINVAL;
    size_t length = (size_t)(end - text);
    if (length >= capacity)
        return -E2BIG;
    memcpy(out, text, length + 1);
    return 0;
}

static int copy_process(struct mon_alert_process *out, const struct mon_process_snapshot *process,
                        bool generation_unknown)
{
    if (!process->id.tgid)
        return 0;
    out->tgid = process->id.tgid;
    out->generation_known = !generation_unknown;
    out->start_ns = process->id.start_ns;
    if (process->parent_observed) {
        out->parent_tgid = process->parent_tgid;
        if (process->parent.tgid && process->parent.tgid == process->parent_tgid) {
            out->parent_generation_known = true;
            out->parent_start_ns = process->parent.start_ns;
        }
    }
    if (process->image_valid) {
        if (process->image_len >= sizeof(process->image) ||
            memchr(process->image, '\0', process->image_len))
            return -EINVAL;
        memcpy(out->executable, process->image, process->image_len);
    }
    return process->comm_valid ? copy_text(out->comm, sizeof(out->comm), process->comm, sizeof(process->comm)) : 0;
}

static int add_rule(struct mon_alert_details *out, const struct mon_score_factor *factor,
                    const struct mon_finding_sources *sources)
{
    char id[MON_ALERT_RULE_ID_BYTES];
    int result = copy_text(id, sizeof(id), factor->rule_id, sizeof(factor->rule_id));
    if (result || !id[0])
        return result; /* Some score factors describe correlation, not a rule. */
    for (size_t i = 0; i < out->rule_count; ++i)
        if (!strcmp(id, out->rules[i].id))
            return 0;
    if (out->rule_count == MON_ALERT_MAX_RULES)
        return -E2BIG;
    struct mon_alert_rule *entry = &out->rules[out->rule_count++];
    strcpy(entry->id, id);
    if (!sources || !sources->rules || !sources->find_rule)
        return 0;
    const struct mon_rule *rule = sources->find_rule(sources->rules, id);
    if (!rule)
        return 0;
    result = copy_text(entry->name, sizeof(entry->name), rule->name, sizeof(rule->name));
    if (!result)
        result = copy_text(entry->description, sizeof(entry->description), rule->description, sizeof(rule->description));
    return result;
}

static enum mon_alert_observation evidence_observation(mon_event_id id, enum mon_event_type type,
                                                        const struct mon_finding_sources *sources)
{
    if (sources) {
        struct mon_enriched_event event;
        enum mon_alert_observation value = MON_ALERT_OBSERVATION_UNKNOWN;
        if (sources->processor && mon_event_processor_get(sources->processor, id, &event))
            type = (enum mon_event_type)event.event.header.event_type;
        else if (sources->get_observation && sources->get_observation(sources->observation_context, id, &value))
            return value;
    }
    switch (type) {
    case MON_EVENT_PROCESS_EXEC:
        return MON_ALERT_SUCCEEDED;
    case MON_EVENT_PROCESS_EXEC_ATTEMPT:
    case MON_EVENT_FILE_OPEN:
    case MON_EVENT_NET_CONNECT:
    case MON_EVENT_CRED_CHANGE:
        return MON_ALERT_ATTEMPT;
    default:
        return MON_ALERT_OBSERVATION_UNKNOWN;
    }
}

static int add_evidence(struct mon_alert_details *out, mon_event_id id, enum mon_event_type type,
                        const struct mon_finding_sources *sources)
{
    if (!id)
        return -EINVAL;
    for (size_t i = 0; i < out->evidence_count; ++i)
        if (out->evidence[i].event_id == id)
            return 0;
    if (out->evidence_count == MON_DISPATCH_MAX_EVIDENCE)
        return -E2BIG;
    out->evidence[out->evidence_count++] = (struct mon_alert_evidence){id, evidence_observation(id, type, sources)};
    return 0;
}

int mon_finding_to_alert_details(struct mon_alert_details *out, const struct mon_alert *finding,
                                 const struct mon_finding_sources *sources)
{
    if (!out || !finding || finding->evidence_count > MON_ALERT_MAX_EVIDENCE ||
        finding->assessment.factor_count > MON_DETECTOR_MAX_FACTORS)
        return -EINVAL;
    struct mon_alert_details details = {
        .score = finding->risk_score, .trigger_event_id = finding->trigger_event_id,
        .correlation = finding->correlation, .ancestor = finding->ancestor,
    };
    switch (finding->severity) {
    case MON_SEVERITY_LOW: details.severity = MON_ALERT_LOW; break;
    case MON_SEVERITY_MEDIUM: details.severity = MON_ALERT_MEDIUM; break;
    case MON_SEVERITY_HIGH: details.severity = MON_ALERT_HIGH; break;
    case MON_SEVERITY_CRITICAL: details.severity = MON_ALERT_CRITICAL; break;
    default: return -EINVAL;
    }
    int result = copy_process(&details.process, &finding->process, finding->process_generation_unknown);
    if (!result)
        result = copy_text(details.correlation_pattern, sizeof(details.correlation_pattern),
                           finding->correlation_pattern, sizeof(finding->correlation_pattern));
    if (!result)
        result = copy_text(details.explanation, sizeof(details.explanation), finding->assessment.summary,
                           sizeof(finding->assessment.summary));
    for (size_t i = 0; !result && i < finding->assessment.factor_count; ++i) {
        const struct mon_score_factor *factor = &finding->assessment.factors[i];
        result = add_rule(&details, factor, sources);
        if (!result && factor->event_id)
            details.score_factors[details.score_factor_count++] = *factor;
        if (!result && !details.explanation[0])
            result = copy_text(details.explanation, sizeof(details.explanation), factor->reason, sizeof(factor->reason));
    }
    for (size_t i = 0; !result && i < finding->evidence_count; ++i)
        result = add_evidence(&details, finding->evidence_ids[i], finding->evidence_types[i], sources);
    if (!result && finding->trigger_event_id)
        result = add_evidence(&details, finding->trigger_event_id, 0, sources);
    if (result)
        return result;
    if (!mon_alert_details_valid(&details))
        return -EINVAL;
    *out = details;
    return 0;
}
