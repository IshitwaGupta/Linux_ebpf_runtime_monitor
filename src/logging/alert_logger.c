#include "alert_logger.h"

#include <errno.h>
#include <string.h>

static int add_text(struct mon_json_record *record, const char *key, const char *text)
{
    return mon_json_add_text(record, key, text, strlen(text));
}

static int add_optional_text(struct mon_json_record *record, const char *key,
                             const char *hex_key, const char *text)
{
    if (!text[0])
        return 0;
    return mon_json_add_text_or_hex(record, key, hex_key, text, strlen(text));
}

static int add_rule(struct mon_json_record *record, size_t index, const void *context)
{
    const struct mon_alert_rule *rules = context;
    const struct mon_alert_rule *rule = &rules[index];
    int result = add_optional_text(record, "id", "id_hex", rule->id);
    if (!result)
        result = add_optional_text(record, "name", "name_hex", rule->name);
    if (!result)
        result = add_optional_text(record, "description", "description_hex", rule->description);
    return result;
}

static int add_evidence(struct mon_json_record *record, size_t index, const void *context)
{
    const struct mon_alert_evidence *items = context;
    const struct mon_alert_evidence *item = &items[index];
    const char *phase = "unknown";
    const char *outcome = "unknown";
    switch (item->observation) {
    case MON_ALERT_OBSERVATION_UNKNOWN:
        break;
    case MON_ALERT_ATTEMPT:
        phase = "attempt";
        break;
    case MON_ALERT_SUCCEEDED:
        phase = "outcome";
        outcome = "success";
        break;
    case MON_ALERT_FAILED:
        phase = "outcome";
        outcome = "failure";
        break;
    }
    int result = mon_json_add_uint(record, "event_id", item->event_id);
    if (!result)
        result = add_text(record, "phase", phase);
    if (!result)
        result = add_text(record, "outcome", outcome);
    return result;
}

static int add_parent(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_alert_process *process = context;
    int result = mon_json_add_uint(record, "tgid", process->parent_tgid);
    if (!result && process->parent_generation_known)
        result = mon_json_add_uint(record, "start_ns", process->parent_start_ns);
    return result;
}

static int add_process(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_alert_process *process = context;
    int result = mon_json_add_uint(record, "tgid", process->tgid);
    if (!result && process->generation_known)
        result = mon_json_add_uint(record, "start_ns", process->start_ns);
    if (!result)
        result = add_optional_text(record, "comm", "comm_hex", process->comm);
    if (!result)
        result = add_optional_text(record, "executable", "executable_hex", process->executable);
    if (!result && process->parent_tgid)
        result = mon_json_add_object(record, "parent", add_parent, process);
    return result;
}

static int add_containment_identity(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_dispatched_alert *alert = context;
    int result = add_text(record, "boot_id", alert->containment_boot_id);
    if (!result)
        result = mon_json_add_uint(record, "start_ticks", alert->containment_start_ticks);
    return result;
}

static int add_score_factor(struct mon_json_record *record, size_t index, const void *context)
{
    const struct mon_score_factor *factor = &((const struct mon_score_factor *)context)[index];
    int result = mon_json_add_uint(record, "event_id", factor->event_id);
    if (!result)
        result = add_optional_text(record, "rule_id", "rule_id_hex", factor->rule_id);
    if (!result)
        result = mon_json_add_uint(record, "points", factor->points);
    if (!result)
        result = mon_json_add_bool(record, "capped", factor->capped);
    if (!result)
        result = add_optional_text(record, "reason", "reason_hex", factor->reason);
    return result;
}

static int add_ancestor(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_process_id *id = context;
    int result = mon_json_add_uint(record, "tgid", id->tgid);
    return result ? result : mon_json_add_uint(record, "start_ns", id->start_ns);
}

int mon_alert_to_json(struct mon_json_record **out, const struct mon_dispatched_alert *alert)
{
    if (!out || *out || !alert || !mon_alert_details_valid(&alert->details))
        return -EINVAL;
    char id[MON_ALERT_ID_BYTES];
    int result = mon_alert_id_format(id, sizeof(id), alert->id);
    if (result)
        return result;

    const struct mon_alert_details *details = &alert->details;
    struct mon_json_record *record = NULL;
    result = mon_json_record_create(&record, MON_ALERT_JSON_SCHEMA_VERSION);
    if (!result)
        result = add_text(record, "alert_id", id);
    if (!result)
        result = mon_log_add_run_id(record, alert->id.run_id);
    if (!result)
        result = mon_json_add_uint(record, "emitted_monotonic_ns", alert->emitted_monotonic_ns);
    if (!result)
        result = details->wall_time_known ? mon_json_add_uint(record, "wall_time_unix_ns", details->wall_time_unix_ns) :
                                           mon_json_add_null(record, "wall_time_unix_ns");
    if (!result)
        result = add_text(record, "severity", mon_alert_severity_name(details->severity));
    if (!result)
        result = mon_json_add_uint(record, "score", details->score);
    if (!result && details->trigger_event_id)
        result = mon_json_add_uint(record, "trigger_event_id", details->trigger_event_id);
    if (!result && details->correlation != MON_CORR_NONE)
        result = add_text(record, "correlation", mon_alert_correlation_name(details->correlation));
    if (!result && details->correlation_pattern[0])
        result = add_text(record, "correlation_pattern", details->correlation_pattern);
    if (!result && details->ancestor.tgid)
        result = mon_json_add_object(record, "ancestor", add_ancestor, &details->ancestor);
    if (!result && details->score_factor_count)
        result = mon_json_add_object_array(record, "score_factors", details->score_factor_count,
                                           add_score_factor, details->score_factors);
    if (!result)
        result = mon_json_add_object_array(record, "rules", details->rule_count, add_rule, details->rules);
    if (!result)
        result = add_optional_text(record, "explanation", "explanation_hex", details->explanation);
    if (!result)
        result = details->process.tgid ? mon_json_add_object(record, "process", add_process, &details->process) :
                                        mon_json_add_null(record, "process");
    if (!result && alert->containment_boot_id[0])
        result = mon_json_add_object(record, "containment_identity", add_containment_identity, alert);
    if (!result)
        result = mon_json_add_object_array(record, "evidence", details->evidence_count,
                                           add_evidence, details->evidence);
    if (result) {
        mon_json_record_destroy(record);
        return result;
    }
    *out = record;
    return 0;
}

int mon_log_structured_alert(struct mon_log_outputs *outputs, const struct mon_dispatched_alert *alert)
{
    if (!outputs)
        return -EINVAL;
    struct mon_json_record *record = NULL;
    int result = mon_alert_to_json(&record, alert);
    if (!result)
        result = mon_log_alert(outputs, record);
    mon_json_record_destroy(record);
    return result;
}
