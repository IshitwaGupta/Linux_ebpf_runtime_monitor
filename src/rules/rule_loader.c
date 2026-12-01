#define _POSIX_C_SOURCE 200809L

#include "monitor/rules.h"
#include "monitor/detector.h"
#include "monitor/event_decoder.h"
#include "monitor/event_processor.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <yaml.h>

static void set_error(struct mon_rule_error *error, const char *path, yaml_node_t *node,
                      const char *message)
{
    if (!error)
        return;
    memset(error, 0, sizeof(*error));
    snprintf(error->path, sizeof(error->path), "%s", path ? path : "");
    if (node) {
        error->line = node->start_mark.line + 1;
        error->column = node->start_mark.column + 1;
    }
    snprintf(error->message, sizeof(error->message), "%s", message);
}

static const char *scalar(yaml_document_t *document, yaml_node_t *node)
{
    (void)document;
    if (!node || node->type != YAML_SCALAR_NODE ||
        memchr(node->data.scalar.value, '\0', node->data.scalar.length))
        return NULL;
    return (const char *)node->data.scalar.value;
}

static yaml_node_t *map_get(yaml_document_t *document, yaml_node_t *map, const char *key)
{
    if (!map || map->type != YAML_MAPPING_NODE)
        return NULL;
    for (yaml_node_pair_t *pair = map->data.mapping.pairs.start;
         pair < map->data.mapping.pairs.top; ++pair) {
        yaml_node_t *key_node = yaml_document_get_node(document, pair->key);
        const char *name = scalar(document, key_node);
        if (name && !strcmp(name, key))
            return yaml_document_get_node(document, pair->value);
    }
    return NULL;
}

static int mapping_keys_valid(yaml_document_t *doc, yaml_node_t *map,
                              const char *const *allowed, size_t allowed_count)
{
    if (!map || map->type != YAML_MAPPING_NODE) return -1;
    for (yaml_node_pair_t *pair = map->data.mapping.pairs.start;
         pair < map->data.mapping.pairs.top; ++pair) {
        const char *key = scalar(doc, yaml_document_get_node(doc, pair->key));
        bool known = false;
        if (!key) return -1;
        for (size_t i = 0; i < allowed_count; ++i)
            if (!strcmp(key, allowed[i])) known = true;
        if (!known) return -1;
        for (yaml_node_pair_t *prior = map->data.mapping.pairs.start; prior < pair; ++prior) {
            const char *prior_key = scalar(doc, yaml_document_get_node(doc, prior->key));
            if (prior_key && !strcmp(key, prior_key)) return -1;
        }
    }
    return 0;
}

static int parse_uint(const char *text, uint64_t maximum, uint64_t *value)
{
    if (!text || !*text)
        return -1;
    uint64_t result = 0;
    for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
        if (*p < '0' || *p > '9' || result > (maximum - (uint64_t)(*p - '0')) / 10)
            return -1;
        result = result * 10 + (uint64_t)(*p - '0');
    }
    *value = result;
    return 0;
}

static int append_text(yaml_document_t *doc, yaml_node_t *node, char *values,
                       size_t *count, size_t width)
{
    if (!node || *count >= MON_RULE_MAX_VALUES)
        return -1;
    if (node->type == YAML_SEQUENCE_NODE) {
        for (yaml_node_item_t *item = node->data.sequence.items.start;
             item < node->data.sequence.items.top; ++item) {
            yaml_node_t *value = yaml_document_get_node(doc, *item);
            const char *text = scalar(doc, value);
            if (!text || !*text || strlen(text) >= width || *count >= MON_RULE_MAX_VALUES)
                return -1;
            strcpy(values + (*count)++ * width, text);
        }
        return *count ? 0 : -1;
    }
    const char *text = scalar(doc, node);
    if (!text || !*text || strlen(text) >= width)
        return -1;
    strcpy(values + (*count)++ * width, text);
    return 0;
}

static int append_ports(yaml_document_t *doc, yaml_node_t *node, struct mon_rule_conditions *c)
{
    if (!node)
        return -1;
    size_t n = 0;
    yaml_node_item_t *item = NULL;
    if (node->type == YAML_SEQUENCE_NODE) {
        for (item = node->data.sequence.items.start; item < node->data.sequence.items.top; ++item) {
            const char *text = scalar(doc, yaml_document_get_node(doc, *item));
            uint64_t port;
            if (parse_uint(text, UINT16_MAX, &port) || !port || c->destination_port_count >= MON_RULE_MAX_VALUES)
                return -1;
            c->destination_ports[c->destination_port_count++] = (mon_u16)port;
            ++n;
        }
    } else {
        const char *text = scalar(doc, node);
        uint64_t port;
        if (c->destination_port_count >= MON_RULE_MAX_VALUES || parse_uint(text, UINT16_MAX, &port) || !port)
            return -1;
        c->destination_ports[c->destination_port_count++] = (mon_u16)port;
        n = 1;
    }
    return n ? 0 : -1;
}

static int parse_address(const char *text, struct mon_rule_addr *address)
{
    char buffer[INET6_ADDRSTRLEN];
    const char *slash = strchr(text, '/');
    size_t length = slash ? (size_t)(slash - text) : strlen(text);
    if (!length || length >= sizeof(buffer))
        return -1;
    memcpy(buffer, text, length);
    buffer[length] = '\0';
    if (inet_pton(AF_INET, buffer, address->addr) == 1) {
        address->family = MON_AF_INET;
        address->prefix_len = 32;
    } else if (inet_pton(AF_INET6, buffer, address->addr) == 1) {
        address->family = MON_AF_INET6;
        address->prefix_len = 128;
    } else {
        return -1;
    }
    if (slash) {
        uint64_t prefix;
        uint64_t max = address->family == MON_AF_INET ? 32 : 128;
        if (parse_uint(slash + 1, max, &prefix))
            return -1;
        address->prefix_len = (mon_u8)prefix;
    }
    return 0;
}

static int append_addresses(yaml_document_t *doc, yaml_node_t *node, struct mon_rule_conditions *c)
{
    if (!node)
        return -1;
    size_t count = 0;
    if (node->type == YAML_SEQUENCE_NODE) {
        for (yaml_node_item_t *item = node->data.sequence.items.start;
             item < node->data.sequence.items.top; ++item) {
            const char *text = scalar(doc, yaml_document_get_node(doc, *item));
            if (c->destination_addr_count >= MON_RULE_MAX_VALUES || !text ||
                parse_address(text, &c->destination_addrs[c->destination_addr_count]))
                return -1;
            ++c->destination_addr_count;
            ++count;
        }
    } else {
        const char *text = scalar(doc, node);
        if (c->destination_addr_count >= MON_RULE_MAX_VALUES || !text ||
            parse_address(text, &c->destination_addrs[c->destination_addr_count]))
            return -1;
        ++c->destination_addr_count;
        count = 1;
    }
    return count ? 0 : -1;
}

static int parse_rate(yaml_document_t *doc, yaml_node_t *node, struct mon_rule_conditions *c)
{
    static const char *const keys[] = {"count", "within_seconds", "exclude_loopback"};
    if (mapping_keys_valid(doc, node, keys, sizeof(keys) / sizeof(keys[0]))) return -1;
    yaml_node_t *count_node = map_get(doc, node, "count");
    yaml_node_t *window_node = map_get(doc, node, "within_seconds");
    uint64_t count, seconds;
    if (!count_node || !window_node || parse_uint(scalar(doc, count_node), 64, &count) ||
        !count || parse_uint(scalar(doc, window_node), 86400, &seconds) || !seconds)
        return -1;
    c->connection_attempt_limit = (mon_u32)count;
    c->connection_window_ns = seconds * UINT64_C(1000000000);
    yaml_node_t *exclude = map_get(doc, node, "exclude_loopback");
    if (exclude) {
        const char *value = scalar(doc, exclude);
        if (!value || (strcmp(value, "true") && strcmp(value, "false")))
            return -1;
        c->connection_exclude_loopback = !strcmp(value, "true");
    }
    c->present_mask |= MON_RULE_COND_NET_RATE;
    return 0;
}

static int parse_conditions(yaml_document_t *doc, yaml_node_t *node, struct mon_rule_conditions *c)
{
    if (!node || node->type != YAML_MAPPING_NODE)
        return -1;
    static const char *const keys[] = {"path_prefix", "path_exact", "image_exact", "comm", "destination_port", "destination_address",
        "operation", "parent_comm", "parent_path_prefix", "target_uid", "connection_attempts"};
    if (mapping_keys_valid(doc, node, keys, sizeof(keys) / sizeof(keys[0]))) return -1;
    for (yaml_node_pair_t *pair = node->data.mapping.pairs.start;
         pair < node->data.mapping.pairs.top; ++pair) {
        const char *key = scalar(doc, yaml_document_get_node(doc, pair->key));
        yaml_node_t *value = yaml_document_get_node(doc, pair->value);
        if (!key)
            return -1;
        if (!strcmp(key, "path_prefix")) {
            if (append_text(doc, value, &c->path_prefixes[0][0], &c->path_prefix_count, MON_MAX_PATH_LEN)) return -1;
            c->present_mask |= MON_RULE_COND_PATH_PREFIX;
        } else if (!strcmp(key, "path_exact")) {
            if (append_text(doc, value, &c->exact_paths[0][0], &c->exact_path_count, MON_MAX_PATH_LEN))
                return -1;
            for (size_t i = 0; i < c->exact_path_count; ++i)
                if (c->exact_paths[i][0] != '/')
                    return -1;
            c->present_mask |= MON_RULE_COND_PATH_EXACT;
        } else if (!strcmp(key, "image_exact")) {
            if (append_text(doc, value, &c->exact_images[0][0], &c->exact_image_count, MON_MAX_PATH_LEN))
                return -1;
            for (size_t i = 0; i < c->exact_image_count; ++i)
                if (c->exact_images[i][0] != '/')
                    return -1;
            c->present_mask |= MON_RULE_COND_IMAGE_EXACT;
        } else if (!strcmp(key, "comm")) {
            if (append_text(doc, value, &c->comms[0][0], &c->comm_count, MON_TASK_COMM_LEN)) return -1;
            c->present_mask |= MON_RULE_COND_COMM;
        } else if (!strcmp(key, "destination_port")) {
            if (append_ports(doc, value, c)) return -1;
            c->present_mask |= MON_RULE_COND_DST_PORT;
        } else if (!strcmp(key, "destination_address")) {
            if (append_addresses(doc, value, c)) return -1;
            c->present_mask |= MON_RULE_COND_DST_ADDR;
        } else if (!strcmp(key, "operation")) {
            size_t before = c->cred_operation_count;
            if (value->type == YAML_SEQUENCE_NODE) {
                for (yaml_node_item_t *item = value->data.sequence.items.start;
                     item < value->data.sequence.items.top; ++item) {
                    const char *name = scalar(doc, yaml_document_get_node(doc, *item));
                    mon_u32 op;
                    if (!name || !mon_credential_op_from_name(name, &op) || before >= MON_RULE_MAX_VALUES) return -1;
                    c->cred_operations[before++] = op;
                }
            } else {
                const char *name = scalar(doc, value);
                mon_u32 op;
                if (!name || before >= MON_RULE_MAX_VALUES || !mon_credential_op_from_name(name, &op)) return -1;
                c->cred_operations[before++] = op;
            }
            c->cred_operation_count = before;
            if (before == 0) return -1;
            c->present_mask |= MON_RULE_COND_CRED_OP;
        } else if (!strcmp(key, "parent_comm")) {
            if (append_text(doc, value, &c->parent_comms[0][0], &c->parent_comm_count, MON_TASK_COMM_LEN)) return -1;
            c->present_mask |= MON_RULE_COND_PARENT_COMM;
        } else if (!strcmp(key, "parent_path_prefix")) {
            if (append_text(doc, value, &c->parent_path_prefixes[0][0], &c->parent_path_prefix_count, MON_MAX_PATH_LEN)) return -1;
            c->present_mask |= MON_RULE_COND_PARENT_PATH_PREFIX;
        } else if (!strcmp(key, "target_uid")) {
            uint64_t uid;
            if (parse_uint(scalar(doc, value), UINT32_MAX, &uid) || c->target_uid_count >= MON_RULE_MAX_VALUES) return -1;
            c->target_uids[c->target_uid_count++] = (mon_u32)uid;
            c->present_mask |= MON_RULE_COND_TARGET_UID;
        } else if (!strcmp(key, "connection_attempts")) {
            if (parse_rate(doc, value, c)) return -1;
        } else {
            return -1;
        }
    }
    return c->present_mask ? 0 : -1;
}

static int parse_rule(yaml_document_t *doc, yaml_node_t *node, const char *path,
                      struct mon_rule *rule, struct mon_rule_error *error)
{
    if (!node || node->type != YAML_MAPPING_NODE)
        goto invalid;
    static const char *const keys[] = {"id", "name", "description", "event_type", "severity", "enabled",
                                       "conditions", "tags", "weight", "correlation_window_ns"};
    if (mapping_keys_valid(doc, node, keys, sizeof(keys) / sizeof(keys[0]))) goto invalid;
    const char *id = scalar(doc, map_get(doc, node, "id"));
    const char *name = scalar(doc, map_get(doc, node, "name"));
    const char *description = scalar(doc, map_get(doc, node, "description"));
    const char *event_name = scalar(doc, map_get(doc, node, "event_type"));
    const char *severity = scalar(doc, map_get(doc, node, "severity"));
    const char *enabled = scalar(doc, map_get(doc, node, "enabled"));
    if (!id || !*id || strlen(id) >= sizeof(rule->id) || !name || !*name || strlen(name) >= sizeof(rule->name) ||
        !description || !*description || strlen(description) >= sizeof(rule->description) || !event_name || !severity ||
        !enabled || (strcmp(enabled, "true") && strcmp(enabled, "false")) ||
        !mon_event_type_from_name(event_name, &rule->event_type) ||
        !mon_severity_from_string(severity, &rule->severity))
        goto invalid;
    strcpy(rule->id, id);
    strcpy(rule->name, name);
    strcpy(rule->description, description);
    rule->enabled = !strcmp(enabled, "true");
    rule->match_mode = MON_RULE_MATCH_ALL;
    yaml_node_t *weight = map_get(doc, node, "weight");
    yaml_node_t *window = map_get(doc, node, "correlation_window_ns");
    uint64_t value;
    if (weight) {
        if (parse_uint(scalar(doc, weight), UINT32_MAX, &value))
            goto invalid;
        rule->weight = (mon_u32)value;
    }
    if (window) {
        if (parse_uint(scalar(doc, window), UINT64_MAX, &value))
            goto invalid;
        rule->correlation_window_ns = value;
    }
    yaml_node_t *conditions = map_get(doc, node, "conditions");
    if (parse_conditions(doc, conditions, &rule->conditions))
        goto invalid;
    mon_u32 network_conditions = MON_RULE_COND_DST_PORT | MON_RULE_COND_DST_ADDR | MON_RULE_COND_NET_RATE;
    if ((rule->conditions.present_mask & network_conditions) && rule->event_type != MON_EVENT_NET_CONNECT)
        goto invalid;
    if ((rule->conditions.present_mask & MON_RULE_COND_CRED_OP) && rule->event_type != MON_EVENT_CRED_CHANGE)
        goto invalid;
    if ((rule->conditions.present_mask & (MON_RULE_COND_PATH_PREFIX | MON_RULE_COND_PATH_EXACT)) &&
        rule->event_type != MON_EVENT_PROCESS_EXEC && rule->event_type != MON_EVENT_PROCESS_EXEC_ATTEMPT &&
        rule->event_type != MON_EVENT_FILE_OPEN)
        goto invalid;
    yaml_node_t *tags = map_get(doc, node, "tags");
    if (tags) {
        if (tags->type != YAML_SEQUENCE_NODE)
            goto invalid;
        for (yaml_node_item_t *item = tags->data.sequence.items.start;
             item < tags->data.sequence.items.top; ++item) {
            const char *tag = scalar(doc, yaml_document_get_node(doc, *item));
            if (!tag || strlen(tag) >= MON_RULE_TAG_MAX || rule->tag_count >= MON_RULE_MAX_TAGS)
                goto invalid;
            strcpy(rule->tags[rule->tag_count++], tag);
        }
    }
    return 0;
invalid:
    set_error(error, path, node, "invalid rule: required field, type, condition, or value");
    return -1;
}

static int reserve_rule(struct mon_rule_set *set, const struct mon_rule *rule)
{
    if (mon_rule_find_by_id(set, rule->id))
        return -EEXIST;
    if (set->count == set->capacity) {
        size_t capacity = set->capacity ? set->capacity * 2 : 16;
        if (capacity < set->capacity || capacity > SIZE_MAX / sizeof(*set->rules))
            return -ENOMEM;
        struct mon_rule *rules = realloc(set->rules, capacity * sizeof(*rules));
        if (!rules)
            return -ENOMEM;
        set->rules = rules;
        set->capacity = capacity;
    }
    set->rules[set->count++] = *rule;
    return 0;
}

static int read_yaml(const char *path, yaml_document_t *document, struct mon_rule_error *error)
{
    FILE *stream = fopen(path, "rb");
    if (!stream) {
        set_error(error, path, NULL, strerror(errno));
        return -1;
    }
    yaml_parser_t parser;
    if (!yaml_parser_initialize(&parser)) {
        fclose(stream);
        set_error(error, path, NULL, "cannot initialize libyaml");
        return -1;
    }
    yaml_parser_set_input_file(&parser, stream);
    int parsed = yaml_parser_load(&parser, document);
    if (parsed && !parser.stream_end_produced) {
        yaml_document_t extra;
        if (!yaml_parser_load(&parser, &extra)) {
            yaml_document_delete(document);
            parsed = 0;
        } else {
            yaml_node_t *root = yaml_document_get_root_node(&extra);
            if (root) {
                set_error(error, path, root, "expected a single YAML document");
                yaml_document_delete(document);
                yaml_document_delete(&extra);
                yaml_parser_delete(&parser);
                fclose(stream);
                return -1;
            }
            yaml_document_delete(&extra);
        }
    }
    if (!parsed) {
        if (error) {
            set_error(error, path, NULL, parser.problem ? parser.problem : "YAML parse error");
            error->line = parser.problem_mark.line + 1;
            error->column = parser.problem_mark.column + 1;
        }
    }
    yaml_parser_delete(&parser);
    fclose(stream);
    return parsed ? 0 : -1;
}

int mon_rule_set_load_file(struct mon_rule_set *set, const char *path, struct mon_rule_error *error)
{
    if (!set || !path)
        return -1;
    size_t original_count = set->count;
    yaml_document_t doc;
    if (read_yaml(path, &doc, error))
        return -1;
    yaml_node_t *root = yaml_document_get_root_node(&doc);
    yaml_node_t *rules = map_get(&doc, root, "rules");
    int result = 0;
    static const char *const root_keys[] = {"rules"};
    if (mapping_keys_valid(&doc, root, root_keys, 1) || !rules || rules->type != YAML_SEQUENCE_NODE) {
        set_error(error, path, root, "root must contain a rules sequence");
        result = -1;
    } else {
        for (yaml_node_item_t *item = rules->data.sequence.items.start;
             item < rules->data.sequence.items.top; ++item) {
            struct mon_rule rule = {0};
            yaml_node_t *node = yaml_document_get_node(&doc, *item);
            if (parse_rule(&doc, node, path, &rule, error)) {
                result = -1;
                break;
            }
            int stored = reserve_rule(set, &rule);
            if (stored) {
                set_error(error, path, node, stored == -EEXIST ? "duplicate rule identifier" : "out of memory");
                result = -1;
                break;
            }
        }
    }
    yaml_document_delete(&doc);
    if (result) set->count = original_count;
    return result;
}

int mon_detector_config_load_file(struct mon_detector_config *config, const char *path,
                                  struct mon_rule_error *error)
{
    if (!config || !path)
        return -1;
    yaml_document_t doc;
    if (read_yaml(path, &doc, error))
        return -1;
    yaml_node_t *root = yaml_document_get_root_node(&doc);
    static const char *const root_keys[] = {"detector"};
    static const char *const keys[] = {
        "process_window_capacity", "correlation_window_ns", "alert_cooldown_ns",
        "threshold_low", "threshold_medium", "threshold_high", "threshold_critical",
        "per_rule_cap", "ancestry_bonus", "correlation_min_rule_severity", "deduplicate_exec_pairs",
    };
    yaml_node_t *mapping = map_get(&doc, root, "detector");
    struct mon_detector_config next = *config;
    int result = -1;
    if (mapping_keys_valid(&doc, root, root_keys, 1) ||
        mapping_keys_valid(&doc, mapping, keys, sizeof(keys) / sizeof(keys[0]))) {
        set_error(error, path, root, "expected detector mapping with supported, unique keys");
        goto done;
    }
    uint64_t values[] = {
        next.process_window_capacity, next.correlation_window_ns, next.alert_cooldown_ns,
        next.threshold_low, next.threshold_medium, next.threshold_high, next.threshold_critical,
        next.per_rule_cap, next.ancestry_bonus,
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        yaml_node_t *node = map_get(&doc, mapping, keys[i]);
        uint64_t maximum = i == 0 ? SIZE_MAX : i <= 2 ? UINT64_MAX : UINT32_MAX;
        if (node && parse_uint(scalar(&doc, node), maximum, &values[i])) {
            set_error(error, path, node, "expected an unsigned integer in range");
            goto done;
        }
    }
    next.process_window_capacity = (size_t)values[0];
    next.correlation_window_ns = values[1];
    next.alert_cooldown_ns = values[2];
    next.threshold_low = (mon_u32)values[3];
    next.threshold_medium = (mon_u32)values[4];
    next.threshold_high = (mon_u32)values[5];
    next.threshold_critical = (mon_u32)values[6];
    next.per_rule_cap = (mon_u32)values[7];
    next.ancestry_bonus = (mon_u32)values[8];
    yaml_node_t *severity = map_get(&doc, mapping, "correlation_min_rule_severity");
    if (severity && !mon_severity_from_string(scalar(&doc, severity), &next.correlation_min_rule_severity)) {
        set_error(error, path, severity, "expected LOW, MEDIUM, HIGH or CRITICAL");
        goto done;
    }
    yaml_node_t *deduplicate = map_get(&doc, mapping, "deduplicate_exec_pairs");
    if (deduplicate) {
        const char *text = scalar(&doc, deduplicate);
        if (!text || (strcmp(text, "true") && strcmp(text, "false"))) {
            set_error(error, path, deduplicate, "expected true or false");
            goto done;
        }
        next.deduplicate_exec_pairs = !strcmp(text, "true");
    }
    if (!mon_detector_config_valid(&next)) {
        set_error(error, path, mapping, "require increasing positive thresholds, a positive window and cap, and capacity 1–16384");
        goto done;
    }
    *config = next;
    result = 0;
done:
    yaml_document_delete(&doc);
    return result;
}

static int compare_paths(const void *left, const void *right)
{
    return strcmp(*(char *const *)left, *(char *const *)right);
}

int mon_rule_set_load_dir(struct mon_rule_set *set, const char *directory, struct mon_rule_error *error)
{
    if (!set || !directory)
        return -1;
    DIR *dir = opendir(directory);
    if (!dir) {
        set_error(error, directory, NULL, strerror(errno));
        return -1;
    }
    char **paths = NULL;
    size_t count = 0, capacity = 0;
    struct dirent *entry;
    int result = 0;
    while ((entry = readdir(dir))) {
        size_t len = strlen(entry->d_name);
        bool yaml = len >= 5 && !strcmp(entry->d_name + len - 5, ".yaml");
        bool yml = len >= 4 && !strcmp(entry->d_name + len - 4, ".yml");
        if (!yaml && !yml)
            continue;
        size_t path_len = strlen(directory) + len + 2;
        char *path = malloc(path_len);
        if (!path) { result = -1; break; }
        snprintf(path, path_len, "%s/%s", directory, entry->d_name);
        if (count == capacity) {
            size_t next = capacity ? capacity * 2 : 8;
            char **items = realloc(paths, next * sizeof(*items));
            if (!items) { free(path); result = -1; break; }
            paths = items;
            capacity = next;
        }
        paths[count++] = path;
    }
    closedir(dir);
    if (count > 1) qsort(paths, count, sizeof(*paths), compare_paths);
    size_t original_count = set->count;
    for (size_t i = 0; !result && i < count; ++i)
        result = mon_rule_set_load_file(set, paths[i], error);
    if (!result && set->count == original_count) {
        set_error(error, directory, NULL, "no YAML rules found");
        result = -1;
    }
    if (result)
        set->count = original_count;
    for (size_t i = 0; i < count; ++i)
        free(paths[i]);
    free(paths);
    return result;
}

struct mon_rule_set *mon_rule_set_create(void)
{
    return calloc(1, sizeof(struct mon_rule_set));
}

void mon_rule_set_destroy(struct mon_rule_set *set)
{
    if (set) { free(set->rules); free(set); }
}

const struct mon_rule *mon_rule_find_by_id(const struct mon_rule_set *set, const char *id)
{
    if (!set || !id) return NULL;
    for (size_t i = 0; i < set->count; ++i)
        if (!strcmp(set->rules[i].id, id)) return &set->rules[i];
    return NULL;
}

int mon_rule_set_validate(const struct mon_rule_set *set, struct mon_rule_error *error)
{
    if (!set || !set->rules || !set->count) { set_error(error, NULL, NULL, "rule set is empty"); return -1; }
    for (size_t i = 0; i < set->count; ++i) {
        const struct mon_rule *rule = &set->rules[i];
        if (!rule->id[0] || !rule->event_type || !rule->conditions.present_mask ||
            (unsigned)rule->severity >= MON_SEVERITY_COUNT) {
            set_error(error, NULL, NULL, "rule set contains an invalid rule"); return -1;
        }
        for (size_t j = i + 1; j < set->count; ++j)
            if (!strcmp(rule->id, set->rules[j].id)) {
                set_error(error, NULL, NULL, "duplicate rule identifier"); return -1;
            }
    }
    return 0;
}

const char *mon_severity_name(enum mon_severity severity)
{
    static const char *const names[] = {"LOW", "MEDIUM", "HIGH", "CRITICAL"};
    return severity >= MON_SEVERITY_LOW && severity < MON_SEVERITY_COUNT ? names[severity] : "UNKNOWN";
}

bool mon_severity_from_string(const char *text, enum mon_severity *severity)
{
    if (!text || !severity) return false;
    for (int i = 0; i < MON_SEVERITY_COUNT; ++i)
        if (!strcmp(text, mon_severity_name((enum mon_severity)i))) { *severity = (enum mon_severity)i; return true; }
    return false;
}

bool mon_event_type_from_name(const char *name, enum mon_event_type *type)
{
    if (!name || !type) return false;
    for (mon_u16 i = 1; i < MON_EVENT_TYPE_MAX; ++i) {
        const char *candidate = mon_event_name(i);
        if (candidate && !strcmp(candidate, name)) { *type = (enum mon_event_type)i; return true; }
    }
    return false;
}

bool mon_credential_op_from_name(const char *name, mon_u32 *operation)
{
    if (!name || !operation) return false;
    for (mon_u32 i = MON_CRED_OP_SETUID; i <= MON_CRED_OP_SETRESGID; ++i) {
        static const char *const names[] = {"", "setuid", "setgid", "setreuid", "setregid", "setresuid", "setresgid"};
        if (!strcmp(name, names[i])) { *operation = i; return true; }
    }
    return false;
}

static bool prefix_match(const char *value, const char *prefix)
{
    size_t length = strlen(prefix);
    if (strncmp(value, prefix, length)) return false;
    return !value[length] || prefix[length - 1] == '/' || value[length] == '/';
}

static bool comm_in(const char *value, char values[][MON_TASK_COMM_LEN], size_t count)
{
    for (size_t i = 0; i < count; ++i) if (!strcmp(value, values[i])) return true;
    return false;
}

static bool path_in(const char *value, char values[][MON_MAX_PATH_LEN], size_t count)
{
    for (size_t i = 0; i < count; ++i) if (prefix_match(value, values[i])) return true;
    return false;
}

static bool address_matches(const struct mon_rule_addr *rule, const struct mon_net_connect_event *net)
{
    if (rule->family != net->family) return false;
    unsigned bits = rule->prefix_len;
    size_t bytes = bits / 8;
    unsigned rem = bits % 8;
    if (bytes && memcmp(rule->addr, net->dst_addr, bytes)) return false;
    if (rem) {
        mon_u8 mask = (mon_u8)(0xffu << (8 - rem));
        if ((rule->addr[bytes] & mask) != (net->dst_addr[bytes] & mask)) return false;
    }
    return true;
}

bool mon_rule_matches_event(const struct mon_rule *rule, const struct mon_enriched_event *event,
                            const struct mon_process_snapshot *parent)
{
    if (!rule || !event || !rule->enabled || rule->event_type != event->event.header.event_type)
        return false;
    const struct mon_rule_conditions *c = &rule->conditions;
    const struct mon_event_header *h = &event->event.header;
    bool matched = true;
    if (c->present_mask & (MON_RULE_COND_PATH_PREFIX | MON_RULE_COND_PATH_EXACT)) {
        const char *path = NULL;
        if (h->flags & MON_FLAG_PATH_VALID) {
            if (h->event_type == MON_EVENT_PROCESS_EXEC) path = event->event.wire.exec.filename;
            else if (h->event_type == MON_EVENT_PROCESS_EXEC_ATTEMPT) path = event->event.wire.exec_attempt.path;
            else if (h->event_type == MON_EVENT_FILE_OPEN) path = event->event.wire.file.path;
        }
        matched = path && !(h->flags & MON_FLAG_PATH_TRUNCATED);
        if (matched && (c->present_mask & MON_RULE_COND_PATH_PREFIX))
            matched = path_in(path, (char (*)[MON_MAX_PATH_LEN])c->path_prefixes, c->path_prefix_count);
        if (matched && (c->present_mask & MON_RULE_COND_PATH_EXACT)) {
            matched = false;
            for (size_t i = 0; i < c->exact_path_count; ++i)
                if (!strcmp(path, c->exact_paths[i]))
                    matched = true;
        }
    }
    if (matched && (c->present_mask & MON_RULE_COND_IMAGE_EXACT)) {
        const struct mon_process_snapshot *process = &event->process.subject;
        matched = false;
        if (process->image_valid && !process->image_truncated && process->status != MON_PROCESS_STALE)
            for (size_t i = 0; i < c->exact_image_count; ++i)
                if (!strcmp(process->image, c->exact_images[i]))
                    matched = true;
    }
    if (matched && (c->present_mask & MON_RULE_COND_COMM))
        matched = (h->flags & MON_FLAG_COMM_VALID) && comm_in(h->comm, (char (*)[MON_TASK_COMM_LEN])c->comms, c->comm_count);
    if (matched && (c->present_mask & MON_RULE_COND_DST_PORT)) {
        matched = false;
        if (h->flags & MON_FLAG_ENDPOINT_VALID)
            for (size_t i = 0; i < c->destination_port_count; ++i)
                if (event->event.wire.net.dst_port == c->destination_ports[i]) matched = true;
    }
    if (matched && (c->present_mask & MON_RULE_COND_DST_ADDR)) {
        matched = false;
        if (h->flags & MON_FLAG_ENDPOINT_VALID)
            for (size_t i = 0; i < c->destination_addr_count; ++i)
                if (address_matches(&c->destination_addrs[i], &event->event.wire.net)) matched = true;
    }
    if (matched && (c->present_mask & MON_RULE_COND_CRED_OP)) {
        matched = false;
        for (size_t i = 0; i < c->cred_operation_count; ++i)
            if (event->event.wire.credential.operation == c->cred_operations[i]) matched = true;
    }
    if (matched && (c->present_mask & MON_RULE_COND_PARENT_COMM)) {
        matched = false;
        if (parent && parent->comm_valid)
            for (size_t i = 0; i < c->parent_comm_count; ++i)
                if (!strcmp(parent->comm, c->parent_comms[i])) matched = true;
    }
    if (matched && (c->present_mask & MON_RULE_COND_PARENT_PATH_PREFIX))
        matched = parent && parent->image_valid && !parent->image_truncated &&
                  path_in(parent->image, (char (*)[MON_MAX_PATH_LEN])c->parent_path_prefixes, c->parent_path_prefix_count);
    if (matched && (c->present_mask & MON_RULE_COND_TARGET_UID)) {
        matched = false;
        for (size_t i = 0; i < c->target_uid_count; ++i) if (h->uid == c->target_uids[i]) matched = true;
    }
    return matched;
}
