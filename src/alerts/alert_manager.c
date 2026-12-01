#include "alert_manager.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

struct alert_key {
    enum mon_alert_severity severity;
    uint32_t tgid;
    bool generation_known;
    uint64_t start_ns;
    unsigned int observations;
    size_t rule_count;
    char rule_ids[MON_ALERT_MAX_RULES][MON_ALERT_RULE_ID_BYTES];
    char finding[MON_ALERT_FINDING_KEY_BYTES];
    size_t evidence_count;
    struct mon_alert_evidence evidence[MON_DISPATCH_MAX_EVIDENCE];
};

struct alert_cache_entry {
    uint64_t emitted_ns;
    struct alert_key key;
};

struct mon_alert_manager {
    struct mon_alert_manager_config config;
    uint64_t last_submission_ns;
    uint64_t sequence;
    struct alert_cache_entry cache[];
};

static void init_key(struct alert_key *key, const struct mon_alert_details *details)
{
    const struct mon_alert_process *process = &details->process;
    *key = (struct alert_key){
        .severity = details->severity,
        .tgid = process->tgid,
        .generation_known = process->generation_known,
        .start_ns = process->generation_known ? process->start_ns : 0,
        .rule_count = details->rule_count,
    };
    for (size_t i = 0; i < key->rule_count; ++i)
        strcpy(key->rule_ids[i], details->rules[i].id);
    for (size_t i = 0; i < details->evidence_count; ++i)
        key->observations |= 1u << details->evidence[i].observation;
    if (details->finding_key[0] && process->generation_known) {
        strcpy(key->finding, details->finding_key);
    } else {
        key->evidence_count = details->evidence_count;
        memcpy(key->evidence, details->evidence, key->evidence_count * sizeof(key->evidence[0]));
    }
}

static bool same_key(const struct alert_key *left, const struct alert_key *right)
{
    if (left->severity != right->severity || left->tgid != right->tgid ||
        left->generation_known != right->generation_known || left->start_ns != right->start_ns ||
        left->observations != right->observations || left->rule_count != right->rule_count ||
        left->evidence_count != right->evidence_count || strcmp(left->finding, right->finding))
        return false;

    /* Both inputs have unique rule IDs and evidence IDs. Order is immaterial. */
    for (size_t i = 0; i < left->rule_count; ++i) {
        size_t j = 0;
        while (j < right->rule_count && strcmp(left->rule_ids[i], right->rule_ids[j]))
            ++j;
        if (j == right->rule_count)
            return false;
    }
    for (size_t i = 0; i < left->evidence_count; ++i) {
        size_t j = 0;
        while (j < right->evidence_count && left->evidence[i].event_id != right->evidence[j].event_id)
            ++j;
        if (j == right->evidence_count || left->evidence[i].observation != right->evidence[j].observation)
            return false;
    }
    return true;
}

int mon_alert_manager_create(struct mon_alert_manager **out, struct mon_alert_manager_config config)
{
    if (!out || *out || !config.run_id || !config.window_ns ||
        !config.capacity || config.capacity > MON_ALERT_MAX_CAPACITY)
        return -EINVAL;
    struct mon_alert_manager *manager;
    manager = calloc(1, sizeof(*manager) + config.capacity * sizeof(manager->cache[0]));
    if (!manager)
        return -ENOMEM;
    manager->config = config;
    *out = manager;
    return 0;
}

void mon_alert_manager_destroy(struct mon_alert_manager **manager)
{
    if (manager) {
        free(*manager);
        *manager = NULL;
    }
}

int mon_alert_manager_submit(struct mon_alert_manager *manager,
                             const struct mon_alert_details *details,
                             uint64_t now_monotonic_ns, struct mon_dispatched_alert *out)
{
    if (!manager || !out || now_monotonic_ns < manager->last_submission_ns ||
        !mon_alert_details_valid(details))
        return -EINVAL;

    manager->last_submission_ns = now_monotonic_ns;
    struct alert_key key;
    init_key(&key, details);
    struct alert_cache_entry *available = NULL;
    for (size_t i = 0; i < manager->config.capacity; ++i) {
        struct alert_cache_entry *entry = &manager->cache[i];
        if (!entry->key.rule_count || now_monotonic_ns - entry->emitted_ns >= manager->config.window_ns) {
            if (!available)
                available = entry;
        } else if (same_key(&entry->key, &key)) {
            return MON_ALERT_SUPPRESSED_DUPLICATE;
        }
    }
    if (!available)
        return MON_ALERT_THROTTLED_CAPACITY;
    if (manager->sequence == UINT64_MAX)
        return -EOVERFLOW;

    *out = (struct mon_dispatched_alert){
        .id = { .run_id = manager->config.run_id, .sequence = ++manager->sequence },
        .emitted_monotonic_ns = now_monotonic_ns,
        .details = *details,
    };
    *available = (struct alert_cache_entry){ .emitted_ns = now_monotonic_ns, .key = key };
    return MON_ALERT_EMITTED;
}
