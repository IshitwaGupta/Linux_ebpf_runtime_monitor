#define _POSIX_C_SOURCE 200809L

#include "detection/correlation_engine.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define SECOND UINT64_C(1000000000)
#define MAX_LINEAGE (MON_CORR_MAX_ANCESTOR_DEPTH + 1)
#define MAX_CANDIDATES (MAX_LINEAGE * MON_CORR_MAX_CONTEXT_SIGNALS)

/*
 * Built-in patterns. Steps are tags carried by the YAML rules (see the rules directory),
 * so a pattern fires only if the matching rules are loaded and enabled.
 */
static const struct mon_corr_pattern default_patterns[] = {
    {
        .id = "CORR_001",
        .name = "Staged execution reached sensitive data and the network",
        .description = "A process executed from a temporary directory; its lineage then accessed "
                       "a sensitive file and attempted a network connection",
        .severity = MON_SEVERITY_HIGH, .bonus = 30, .window_ns = 60 * SECOND, .ordered = true,
        .step_count = 3,
        .steps = {
            {.tags = {"exec-from-temp"}},
            {.tags = {"sensitive-data"}},
            {.tags = {"unusual-endpoint", "local-connection"}},
        },
    },
    {
        .id = "CORR_002",
        .name = "Temporary-directory executable spawned a shell",
        .description = "A process executed from a temporary directory and its lineage then started a shell",
        .severity = MON_SEVERITY_HIGH, .bonus = 20, .window_ns = 60 * SECOND, .ordered = true,
        .step_count = 2,
        .steps = {
            {.tags = {"exec-from-temp"}},
            {.tags = {"shell"}},
        },
    },
    {
        .id = "CORR_003",
        .name = "Sensitive file access followed by a privilege change",
        .description = "A process lineage accessed a sensitive file and then requested a credential change",
        .severity = MON_SEVERITY_HIGH, .bonus = 25, .window_ns = 60 * SECOND, .ordered = true,
        .step_count = 2,
        .steps = {
            {.tags = {"sensitive-data"}},
            {.tags = {"credentials"}},
        },
    },
    {
        .id = "CORR_004",
        .name = "Sensitive file access followed by a network attempt",
        .description = "A process lineage accessed a sensitive file and then attempted a network connection",
        .severity = MON_SEVERITY_HIGH, .bonus = 25, .window_ns = 60 * SECOND, .ordered = true,
        .step_count = 2,
        .steps = {
            {.tags = {"sensitive-data"}},
            {.tags = {"unusual-endpoint", "local-connection"}},
        },
        .suppressed_by = "CORR_001",
    },
};

const struct mon_corr_pattern *mon_correlation_default_patterns(size_t *count)
{
    if (count)
        *count = sizeof(default_patterns) / sizeof(default_patterns[0]);
    return default_patterns;
}

void mon_correlation_config_default(struct mon_correlation_config *config)
{
    *config = (struct mon_correlation_config){
        .max_contexts = 1024,
        .retention_ns = 120 * SECOND,
        .max_ancestor_depth = 4,
        .ordering_slack_ns = UINT64_C(10000000),
    };
}

struct corr_context {
    struct mon_process_id id;
    mon_u64 last_ns;
    mon_u32 fired_mask;
    size_t signal_count;
    int32_t next; /* bucket chain, or free list; -1 ends */
    bool used;
    struct mon_signal signals[MON_CORR_MAX_CONTEXT_SIGNALS];
};

struct mon_correlation_engine {
    struct mon_correlation_config config;
    const struct mon_corr_pattern *patterns;
    size_t pattern_count;
    struct corr_context *contexts;
    size_t capacity;
    int32_t *buckets;
    size_t bucket_count; /* power of two */
    int32_t free_head;
    size_t in_use;
    mon_u64 watermark_ns;
    mon_u64 last_sweep_ns;
    mon_u64 sweep_interval_ns;
    struct mon_correlation_stats stats;
};

static bool same_process(struct mon_process_id a, struct mon_process_id b)
{
    return a.tgid == b.tgid && a.start_ns == b.start_ns;
}

static size_t bucket_of(const struct mon_correlation_engine *engine, struct mon_process_id id)
{
    mon_u64 h = (mon_u64)id.tgid * UINT64_C(0x9E3779B97F4A7C15) ^ id.start_ns * UINT64_C(0xC2B2AE3D27D4EB4F);
    h ^= h >> 32;
    return (size_t)(h & (engine->bucket_count - 1));
}

static bool patterns_valid(const struct mon_corr_pattern *patterns, size_t count)
{
    if (count > MON_CORR_MAX_PATTERNS)
        return false;
    for (size_t i = 0; i < count; ++i) {
        const struct mon_corr_pattern *pattern = &patterns[i];
        if (!pattern->id || !pattern->name || !pattern->window_ns || pattern->step_count == 0 ||
            pattern->step_count > MON_CORR_MAX_STEPS || pattern->severity <= MON_SEVERITY_NONE ||
            pattern->severity >= MON_SEVERITY_COUNT)
            return false;
        for (size_t s = 0; s < pattern->step_count; ++s) {
            if (!pattern->steps[s].tags[0])
                return false;
        }
    }
    return true;
}

struct mon_correlation_engine *mon_correlation_engine_create(const struct mon_correlation_config *config)
{
    struct mon_correlation_config effective;
    mon_correlation_config_default(&effective);
    if (config) {
        effective = *config;
        struct mon_correlation_config defaults;
        mon_correlation_config_default(&defaults);
        if (!effective.max_contexts)
            effective.max_contexts = defaults.max_contexts;
        if (!effective.retention_ns)
            effective.retention_ns = defaults.retention_ns;
    }
    if (effective.max_ancestor_depth > MON_CORR_MAX_ANCESTOR_DEPTH)
        effective.max_ancestor_depth = MON_CORR_MAX_ANCESTOR_DEPTH;
    if (effective.max_contexts >= (size_t)INT32_MAX / 2)
        return NULL;

    const struct mon_corr_pattern *patterns = effective.patterns;
    size_t pattern_count = effective.pattern_count;
    if (!patterns)
        patterns = mon_correlation_default_patterns(&pattern_count);
    if (!patterns_valid(patterns, pattern_count))
        return NULL;

    mon_u64 longest = 0;
    for (size_t i = 0; i < pattern_count; ++i) {
        if (patterns[i].window_ns > longest)
            longest = patterns[i].window_ns;
    }
    if (effective.retention_ns < longest)
        effective.retention_ns = longest;

    struct mon_correlation_engine *engine = calloc(1, sizeof(*engine));
    if (!engine)
        return NULL;
    engine->config = effective;
    engine->patterns = patterns;
    engine->pattern_count = pattern_count;
    engine->capacity = effective.max_contexts;
    engine->bucket_count = 16;
    while (engine->bucket_count < engine->capacity)
        engine->bucket_count *= 2;
    engine->contexts = calloc(engine->capacity, sizeof(*engine->contexts));
    engine->buckets = malloc(engine->bucket_count * sizeof(*engine->buckets));
    if (!engine->contexts || !engine->buckets) {
        mon_correlation_engine_destroy(engine);
        return NULL;
    }
    for (size_t i = 0; i < engine->bucket_count; ++i)
        engine->buckets[i] = -1;
    for (size_t i = 0; i < engine->capacity; ++i)
        engine->contexts[i].next = i + 1 < engine->capacity ? (int32_t)(i + 1) : -1;
    engine->free_head = 0;
    engine->sweep_interval_ns = effective.retention_ns / 8 ? effective.retention_ns / 8 : 1;
    return engine;
}

void mon_correlation_engine_destroy(struct mon_correlation_engine *engine)
{
    if (!engine)
        return;
    free(engine->contexts);
    free(engine->buckets);
    free(engine);
}

static struct corr_context *find_context(struct mon_correlation_engine *engine, struct mon_process_id id)
{
    for (int32_t index = engine->buckets[bucket_of(engine, id)]; index >= 0;
         index = engine->contexts[index].next) {
        if (same_process(engine->contexts[index].id, id))
            return &engine->contexts[index];
    }
    return NULL;
}

static void remove_context(struct mon_correlation_engine *engine, struct corr_context *context)
{
    int32_t *link = &engine->buckets[bucket_of(engine, context->id)];
    int32_t self = (int32_t)(context - engine->contexts);

    while (*link >= 0 && *link != self)
        link = &engine->contexts[*link].next;
    if (*link == self)
        *link = context->next;
    memset(context, 0, sizeof(*context));
    context->next = engine->free_head;
    engine->free_head = self;
    --engine->in_use;
}

static void evict_least_recent(struct mon_correlation_engine *engine)
{
    struct corr_context *oldest = NULL;
    for (size_t i = 0; i < engine->capacity; ++i) {
        struct corr_context *context = &engine->contexts[i];
        if (context->used && (!oldest || context->last_ns < oldest->last_ns))
            oldest = context;
    }
    if (oldest) {
        remove_context(engine, oldest);
        ++engine->stats.contexts_evicted;
    }
}

static struct corr_context *get_context(struct mon_correlation_engine *engine, struct mon_process_id id)
{
    struct corr_context *context = find_context(engine, id);
    if (context)
        return context;
    if (engine->free_head < 0)
        evict_least_recent(engine);
    if (engine->free_head < 0)
        return NULL;

    int32_t index = engine->free_head;
    context = &engine->contexts[index];
    engine->free_head = context->next;
    memset(context, 0, sizeof(*context));
    context->used = true;
    context->id = id;
    size_t bucket = bucket_of(engine, id);
    context->next = engine->buckets[bucket];
    engine->buckets[bucket] = index;
    ++engine->in_use;
    return context;
}

static void sweep(struct mon_correlation_engine *engine)
{
    for (size_t i = 0; i < engine->capacity; ++i) {
        struct corr_context *context = &engine->contexts[i];
        if (context->used && engine->watermark_ns > context->last_ns &&
            engine->watermark_ns - context->last_ns > engine->config.retention_ns) {
            remove_context(engine, context);
            ++engine->stats.contexts_expired;
        }
    }
    engine->last_sweep_ns = engine->watermark_ns;
}

void mon_correlation_advance(struct mon_correlation_engine *engine, mon_u64 now_ns)
{
    if (now_ns > engine->watermark_ns)
        engine->watermark_ns = now_ns;
    if (engine->watermark_ns - engine->last_sweep_ns >= engine->sweep_interval_ns)
        sweep(engine);
}

size_t mon_correlation_context_count(const struct mon_correlation_engine *engine)
{
    return engine->in_use;
}

void mon_correlation_stats_get(const struct mon_correlation_engine *engine,
                               struct mon_correlation_stats *stats)
{
    *stats = engine->stats;
}

static void add_signal(struct mon_correlation_engine *engine, struct corr_context *context,
                       const struct mon_rule *rule, const struct mon_enriched_event *event,
                       const char *summary)
{
    const mon_u64 time_ns = event->event.header.timestamp_ns;
    struct mon_signal *slot = NULL;

    for (size_t i = 0; i < context->signal_count; ++i) {
        struct mon_signal *signal = &context->signals[i];
        if (signal->rule != rule)
            continue;
        ++signal->count;
        ++engine->stats.signals_repeated;
        if (time_ns > signal->last_ns) {
            signal->last_ns = time_ns;
            signal->last_event_id = event->id;
        }
        return;
    }

    if (context->signal_count < MON_CORR_MAX_CONTEXT_SIGNALS) {
        slot = &context->signals[context->signal_count++];
    } else {
        /* Full: replace the least severe (then oldest) signal, but only with a more severe one. */
        struct mon_signal *victim = &context->signals[0];
        for (size_t i = 1; i < context->signal_count; ++i) {
            struct mon_signal *candidate = &context->signals[i];
            if (candidate->rule->severity < victim->rule->severity ||
                (candidate->rule->severity == victim->rule->severity &&
                 candidate->last_ns < victim->last_ns))
                victim = candidate;
        }
        ++engine->stats.signals_dropped;
        if (rule->severity <= victim->rule->severity)
            return;
        slot = victim;
    }

    memset(slot, 0, sizeof(*slot));
    slot->rule = rule;
    slot->process = context->id;
    slot->count = 1;
    slot->first_ns = slot->last_ns = time_ns;
    slot->last_event_id = event->id;
    slot->first.event_id = event->id;
    slot->first.timestamp_ns = time_ns;
    slot->first.event_type = event->event.header.event_type;
    memcpy(slot->first.summary, summary, MON_SUMMARY_MAX);
    ++engine->stats.signals_added;
}

static bool step_matches(const struct mon_corr_step *step, const struct mon_rule *rule)
{
    for (size_t t = 0; t < MON_CORR_STEP_ALTERNATIVES && step->tags[t]; ++t) {
        for (size_t r = 0; r < rule->tag_count; ++r) {
            if (strcmp(step->tags[t], rule->tags[r]) == 0)
                return true;
        }
    }
    return false;
}

struct hit_entry {
    const struct mon_signal *signal;
    int step; /* -1 when the signal only contributes context */
};

static bool pattern_matches(const struct mon_correlation_engine *engine,
                            const struct mon_corr_pattern *pattern,
                            struct corr_context *const *lineage, size_t lineage_count,
                            mon_u64 now_ns, struct mon_process_id subject, struct mon_corr_hit *hit)
{
    const struct mon_signal *candidates[MAX_CANDIDATES];
    bool used[MAX_CANDIDATES] = {false};
    size_t chosen[MON_CORR_MAX_STEPS];
    size_t count = 0;

    for (size_t l = 0; l < lineage_count; ++l) {
        for (size_t s = 0; s < lineage[l]->signal_count; ++s) {
            const struct mon_signal *signal = &lineage[l]->signals[s];
            if (now_ns <= signal->last_ns || now_ns - signal->last_ns <= pattern->window_ns)
                candidates[count++] = signal;
        }
    }

    mon_u64 previous_first = 0;
    for (size_t step = 0; step < pattern->step_count; ++step) {
        size_t best = count;
        for (size_t c = 0; c < count; ++c) {
            if (used[c] || !step_matches(&pattern->steps[step], candidates[c]->rule))
                continue;
            if (pattern->ordered && step > 0 &&
                candidates[c]->first_ns + engine->config.ordering_slack_ns < previous_first)
                continue;
            if (best == count || candidates[c]->first_ns < candidates[best]->first_ns)
                best = c;
        }
        if (best == count)
            return false;
        used[best] = true;
        chosen[step] = best;
        previous_first = candidates[best]->first_ns;
    }

    mon_u64 earliest = UINT64_MAX, latest = 0;
    for (size_t step = 0; step < pattern->step_count; ++step) {
        const struct mon_signal *signal = candidates[chosen[step]];
        if (signal->first_ns < earliest)
            earliest = signal->first_ns;
        if (signal->last_ns > latest)
            latest = signal->last_ns;
    }
    if (latest - earliest > pattern->window_ns)
        return false;

    struct hit_entry entries[MON_CORR_MAX_HIT_SIGNALS];
    size_t entry_count = 0;
    for (size_t step = 0; step < pattern->step_count; ++step)
        entries[entry_count++] = (struct hit_entry){candidates[chosen[step]], (int)step};
    for (size_t c = 0; c < count && entry_count < MON_CORR_MAX_HIT_SIGNALS; ++c) {
        bool is_chosen = false;
        for (size_t step = 0; step < pattern->step_count; ++step)
            is_chosen = is_chosen || chosen[step] == c;
        if (!is_chosen)
            entries[entry_count++] = (struct hit_entry){candidates[c], -1};
    }
    for (size_t i = 1; i < entry_count; ++i) { /* stable insertion sort by first occurrence */
        struct hit_entry entry = entries[i];
        size_t j = i;
        while (j > 0 && entries[j - 1].signal->first_ns > entry.signal->first_ns) {
            entries[j] = entries[j - 1];
            --j;
        }
        entries[j] = entry;
    }

    memset(hit, 0, sizeof(*hit));
    hit->pattern = pattern;
    hit->subject = subject;
    hit->signal_count = entry_count;
    hit->first_ns = entries[0].signal->first_ns;
    hit->last_ns = latest;
    for (size_t i = 0; i < entry_count; ++i) {
        hit->signals[i] = *entries[i].signal;
        if (entries[i].step >= 0)
            hit->step_signal[entries[i].step] = i;
        if (entries[i].signal->last_ns > hit->last_ns)
            hit->last_ns = entries[i].signal->last_ns;
    }
    hit->origin = hit->signals[0].process;
    return true;
}

size_t mon_correlation_observe(struct mon_correlation_engine *engine,
                               const struct mon_enriched_event *event,
                               const struct mon_rule_match *matches, size_t match_count,
                               struct mon_corr_hit *hits, size_t hit_capacity)
{
    const mon_u64 time_ns = event->event.header.timestamp_ns;
    mon_correlation_advance(engine, time_ns);
    if (match_count == 0)
        return 0;

    struct mon_process_id subject = event->process.subject.id;
    if (!subject.tgid) {
        ++engine->stats.unidentified_events;
        return 0;
    }
    struct corr_context *context = get_context(engine, subject);
    if (!context)
        return 0;

    char summary[MON_SUMMARY_MAX];
    mon_event_summary(event, summary, sizeof(summary));
    for (size_t i = 0; i < match_count; ++i)
        add_signal(engine, context, matches[i].rule, event, summary);
    if (time_ns > context->last_ns)
        context->last_ns = time_ns;

    struct corr_context *lineage[MAX_LINEAGE];
    size_t lineage_count = 0;
    lineage[lineage_count++] = context;
    if (engine->config.parent_of) {
        struct mon_process_id current = subject;
        unsigned depth = 0;
        for (; depth < engine->config.max_ancestor_depth; ++depth) {
            struct mon_process_id parent;
            if (!engine->config.parent_of(engine->config.parent_context, current, &parent) ||
                !parent.tgid || same_process(parent, current))
                break;
            struct corr_context *ancestor = find_context(engine, parent);
            if (ancestor)
                lineage[lineage_count++] = ancestor;
            current = parent;
        }
        if (depth == engine->config.max_ancestor_depth) {
            struct mon_process_id beyond;
            if (engine->config.parent_of(engine->config.parent_context, current, &beyond) && beyond.tgid)
                ++engine->stats.lineage_truncated;
        }
    }

    size_t produced = 0;
    for (size_t p = 0; p < engine->pattern_count && produced < hit_capacity; ++p) {
        mon_u32 bit = (mon_u32)1u << p;
        if (context->fired_mask & bit)
            continue;
        if (!pattern_matches(engine, &engine->patterns[p], lineage, lineage_count, time_ns,
                             subject, &hits[produced]))
            continue;
        context->fired_mask |= bit;
        ++produced;
    }

    /* Drop narrower hits when the broader pattern fired on the same event. */
    size_t kept = 0;
    for (size_t i = 0; i < produced; ++i) {
        bool suppressed = false;
        const char *by = hits[i].pattern->suppressed_by;
        for (size_t j = 0; by && j < produced; ++j)
            suppressed = suppressed || (j != i && strcmp(hits[j].pattern->id, by) == 0);
        if (suppressed) {
            ++engine->stats.hits_suppressed;
            continue;
        }
        if (kept != i)
            hits[kept] = hits[i];
        ++kept;
    }
    engine->stats.hits += kept;
    return kept;
}
