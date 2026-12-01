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
    size_t length = strlen(text);
    int result = mon_json_add_text(record, key, text, length);
    return result == -EILSEQ ? mon_json_add_bytes(record, hex_key, text, length) : result;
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

int mon_alert_to_json(struct mon_json_record **out, const struct mon_alert *alert)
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
        result = mon_json_add_text(record, "run_id", id, strcspn(id, ":"));
    if (!result)
        result = mon_json_add_uint(record, "emitted_monotonic_ns", alert->emitted_monotonic_ns);
    if (!result)
        result = details->wall_time_known ? mon_json_add_uint(record, "wall_time_unix_ns", details->wall_time_unix_ns) :
                                           mon_json_add_null(record, "wall_time_unix_ns");
    if (!result)
        result = add_text(record, "severity", mon_alert_severity_name(details->severity));
    if (!result)
        result = mon_json_add_uint(record, "score", details->score);
    if (!result)
        result = mon_json_add_object_array(record, "rules", details->rule_count, add_rule, details->rules);
    if (!result)
        result = add_optional_text(record, "explanation", "explanation_hex", details->explanation);
    if (!result)
        result = details->process.tgid ? mon_json_add_object(record, "process", add_process, &details->process) :
                                        mon_json_add_null(record, "process");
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

int mon_log_structured_alert(struct mon_log_outputs *outputs, const struct mon_alert *alert)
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
