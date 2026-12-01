#define _POSIX_C_SOURCE 200809L

#include "dashboard_policy.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "jsonl_writer.h"
#include "monitor/event_decoder.h"

struct values {
    const void *items;
    size_t width;
    uint64_t (*number)(const void *, size_t);
    const char *(*text)(const void *, size_t, char *, size_t);
};

static int add_text(struct mon_json_record *record, const char *key, const char *value)
{
    return mon_json_add_text(record, key, value, strlen(value));
}

static uint64_t port(const void *items, size_t index)
{
    return ((const mon_u16 *)items)[index];
}

static uint64_t uid(const void *items, size_t index)
{
    return ((const mon_u32 *)items)[index];
}

static const char *credential(const void *items, size_t index, char *buffer, size_t size)
{
    (void)buffer;
    (void)size;
    return mon_credential_name(((const mon_u32 *)items)[index]);
}

static const char *network(const void *items, size_t index, char *buffer, size_t size)
{
    const struct mon_rule_addr *address = &((const struct mon_rule_addr *)items)[index];
    char ip[INET6_ADDRSTRLEN];
    if (!inet_ntop(address->family == MON_AF_INET ? AF_INET : AF_INET6, address->addr, ip, sizeof(ip)))
        return NULL;
    int count = snprintf(buffer, size, "%s/%u", ip, (unsigned)address->prefix_len);
    return count >= 0 && (size_t)count < size ? buffer : NULL;
}

static int add_value(struct mon_json_record *item, size_t index, const void *context)
{
    const struct values *values = context;
    if (values->number)
        return mon_json_add_uint(item, "value", values->number(values->items, index));
    char buffer[INET6_ADDRSTRLEN + 5];
    const char *text = values->text ? values->text(values->items, index, buffer, sizeof(buffer)) :
        (const char *)values->items + index * values->width;
    return text ? add_text(item, "value", text) : -EINVAL;
}

static int add_conditions(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_rule_conditions *c = context;
    const struct {
        const char *name;
        size_t count;
        struct values values;
    } clauses[] = {
        {"path_prefix", c->path_prefix_count, {c->path_prefixes, sizeof(c->path_prefixes[0]), NULL, NULL}},
        {"path_exact", c->exact_path_count, {c->exact_paths, sizeof(c->exact_paths[0]), NULL, NULL}},
        {"image_exact", c->exact_image_count, {c->exact_images, sizeof(c->exact_images[0]), NULL, NULL}},
        {"comm", c->comm_count, {c->comms, sizeof(c->comms[0]), NULL, NULL}},
        {"destination_port", c->destination_port_count, {c->destination_ports, 0, port, NULL}},
        {"destination_address", c->destination_addr_count, {c->destination_addrs, 0, NULL, network}},
        {"operation", c->cred_operation_count, {c->cred_operations, 0, NULL, credential}},
        {"parent_comm", c->parent_comm_count, {c->parent_comms, sizeof(c->parent_comms[0]), NULL, NULL}},
        {"parent_path_prefix", c->parent_path_prefix_count,
         {c->parent_path_prefixes, sizeof(c->parent_path_prefixes[0]), NULL, NULL}},
        {"target_uid", c->target_uid_count, {c->target_uids, 0, uid, NULL}},
    };
    int result = 0;
    for (size_t i = 0; !result && i < sizeof(clauses) / sizeof(clauses[0]); ++i) {
        if (clauses[i].count)
            result = mon_json_add_object_array(record, clauses[i].name, clauses[i].count,
                                              add_value, &clauses[i].values);
    }
    if (!result && (c->present_mask & MON_RULE_COND_NET_RATE)) {
        result = mon_json_add_uint(record, "connection_attempts", c->connection_attempt_limit);
        if (!result) result = mon_json_add_uint(record, "connection_window_ns", c->connection_window_ns);
        if (!result) result = mon_json_add_bool(record, "exclude_loopback", c->connection_exclude_loopback);
    }
    return result;
}

static int add_rule(struct mon_json_record *record, size_t index, const void *context)
{
    const struct mon_rule *rule = &((const struct mon_rule_set *)context)->rules[index];
    int result = add_text(record, "id", rule->id);
    if (!result) result = add_text(record, "name", rule->name);
    if (!result) result = add_text(record, "description", rule->description);
    if (!result) result = add_text(record, "event_type", mon_event_name(rule->event_type));
    if (!result) result = add_text(record, "severity", mon_severity_name(rule->severity));
    if (!result) result = mon_json_add_bool(record, "enabled", rule->enabled);
    if (!result) result = mon_json_add_uint(record, "weight", rule->weight);
    if (!result) result = mon_json_add_uint(record, "correlation_window_ns", rule->correlation_window_ns);
    if (!result) result = add_text(record, "match", rule->match_mode == MON_RULE_MATCH_ALL ? "all" : "any");
    if (!result) result = mon_json_add_object(record, "conditions", add_conditions, &rule->conditions);
    if (!result && rule->tag_count) {
        const struct values tags = {rule->tags, sizeof(rule->tags[0]), NULL, NULL};
        result = mon_json_add_object_array(record, "tags", rule->tag_count, add_value, &tags);
    }
    return result;
}

static int add_detector(struct mon_json_record *record, size_t index, const void *context)
{
    (void)index;
    const struct mon_detector_config *c = context;
    int result = mon_json_add_uint(record, "threshold_low", c->threshold_low);
    if (!result) result = mon_json_add_uint(record, "threshold_medium", c->threshold_medium);
    if (!result) result = mon_json_add_uint(record, "threshold_high", c->threshold_high);
    if (!result) result = mon_json_add_uint(record, "threshold_critical", c->threshold_critical);
    if (!result) result = mon_json_add_uint(record, "correlation_window_ns", c->correlation_window_ns);
    if (!result) result = mon_json_add_uint(record, "alert_cooldown_ns", c->alert_cooldown_ns);
    if (!result) result = mon_json_add_uint(record, "per_rule_cap", c->per_rule_cap);
    if (!result) result = mon_json_add_uint(record, "ancestry_bonus", c->ancestry_bonus);
    if (!result) result = mon_json_add_uint(record, "process_window_capacity", c->process_window_capacity);
    if (!result) result = mon_json_add_bool(record, "deduplicate_exec_pairs", c->deduplicate_exec_pairs);
    if (!result) result = add_text(record, "correlation_min_rule_severity",
                                   mon_severity_name(c->correlation_min_rule_severity));
    return result;
}

struct correlation_policy {
    const struct mon_correlation_pattern *patterns;
    const struct mon_rule_set *rules;
    const struct mon_detector_config *config;
};

struct pattern_policy {
    const struct mon_correlation_pattern *pattern;
    const struct mon_rule_set *rules;
};

static int add_tag(struct mon_json_record *record, size_t index, const void *context)
{
    const struct mon_correlation_step *step = context;
    return add_text(record, "value", step->tags[index]);
}

static int add_stage(struct mon_json_record *record, size_t index, const void *context)
{
    const struct pattern_policy *policy = context;
    const struct mon_correlation_step *step = &policy->pattern->steps[index];
    bool has_rule = false;
    for (size_t i = 0; i < policy->rules->count; ++i) {
        const struct mon_rule *rule = &policy->rules->rules[i];
        if (rule->enabled && mon_correlation_step_matches_rule(step, rule)) {
            has_rule = true;
            break;
        }
    }
    int result = add_text(record, "event_type", mon_event_name(step->event_type));
    if (!result) result = mon_json_add_bool(record, "has_enabled_rule", has_rule);
    if (!result) result = mon_json_add_object_array(record, "tags", step->tags[1] ? 2 : 1, add_tag, step);
    return result;
}

static int add_pattern(struct mon_json_record *record, size_t index, const void *context)
{
    const struct correlation_policy *policy = context;
    const struct mon_correlation_pattern *pattern = &policy->patterns[index];
    struct pattern_policy stages = {pattern, policy->rules};
    mon_u64 window = policy->config->correlation_window_ns;
    if (pattern->window_ns < window)
        window = pattern->window_ns;
    int result = add_text(record, "id", pattern->id);
    if (!result) result = add_text(record, "name", pattern->name);
    if (!result) result = mon_json_add_uint(record, "window_ns", window);
    if (!result) result = mon_json_add_uint(record, "bonus", pattern->bonus);
    if (!result) result = mon_json_add_object_array(record, "steps", pattern->step_count, add_stage, &stages);
    return result;
}

static int write_policy(FILE *stream, const struct mon_rule_set *rules,
                        const struct mon_detector_config *config, uint64_t run_id)
{
    struct mon_json_record *record = NULL;
    int result = mon_json_record_create(&record, 1);
    if (!result) result = mon_log_add_run_id(record, run_id);
    if (!result && rules) result = mon_json_add_object(record, "detector", add_detector, config);
    if (!result) result = mon_json_add_object_array(record, "rules", rules ? rules->count : 0, add_rule, rules);
    if (!result && rules) {
        size_t count;
        const struct mon_correlation_pattern *patterns = mon_detector_patterns(&count);
        const struct correlation_policy policy = {patterns, rules, config};
        result = mon_json_add_object_array(record, "correlation_patterns", count, add_pattern, &policy);
    }
    const char *text;
    size_t length;
    if (!result) result = mon_json_serialize(record, &text, &length);
    if (!result && (length > 2u * 1024u * 1024u || fwrite(text, 1, length, stream) != length))
        result = -EIO;
    mon_json_record_destroy(record);
    return result;
}

void mon_dashboard_policy_publish(const struct mon_rule_set *rules,
                                  const struct mon_detector_config *config, uint64_t run_id)
{
    const char *descriptor = getenv("MONITOR_DASHBOARD_POLICY_FD");
    if (!descriptor || !*descriptor)
        return;
    char *tail;
    errno = 0;
    long fd = strtol(descriptor, &tail, 10);
    if (errno || *tail || fd < 3 || fd > INT_MAX)
        return;
    struct stat info;
    if (fstat((int)fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 0 || info.st_size != 0)
        return;
    FILE *stream = fdopen((int)fd, "w");
    if (!stream) {
        close((int)fd);
        return;
    }
    const int result = write_policy(stream, rules, config, run_id);
    if (fclose(stream) != 0 || result)
        fputs("Dashboard policy snapshot unavailable\n", stderr);
}
