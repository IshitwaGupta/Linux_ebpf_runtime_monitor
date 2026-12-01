#include "monitor/detector.h"
#include "monitor/rule_engine.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HASH_NONFATAL_OOM 1
#include <uthash.h>

#define HIT_CAPACITY 24
#define HITS_PER_RULE 4
#define EXEC_PAIR_NS UINT64_C(1000000000)
#define PATTERN_WINDOW_NS UINT64_C(60000000000)

enum correlation_stage {
    TEMP_EXEC, SHELL_EXEC, SENSITIVE_FILE, CREDENTIALS, NETWORK, TAGGED_STAGE_COUNT,
};

enum pattern_index {
    STAGED_NETWORK, TEMP_SHELL, SENSITIVE_CREDENTIAL, SENSITIVE_NETWORK,
};

static const struct mon_correlation_pattern patterns[] = {
    [STAGED_NETWORK] = {
     "CORR_001", "Temporary execution, sensitive file and network attempt", PATTERN_WINDOW_NS, 30, 3,
     {{MON_EVENT_PROCESS_EXEC, {"exec-from-temp"}}, {MON_EVENT_FILE_OPEN, {"sensitive-data"}},
      {MON_EVENT_NET_CONNECT, {"unusual-endpoint", "local-connection"}}}},
    [TEMP_SHELL] = {
     "CORR_002", "Temporary execution followed by shell execution", PATTERN_WINDOW_NS, 20, 2,
     {{MON_EVENT_PROCESS_EXEC, {"exec-from-temp"}}, {MON_EVENT_PROCESS_EXEC, {"shell"}}}},
    [SENSITIVE_CREDENTIAL] = {
     "CORR_003", "Sensitive file access followed by a credential request", PATTERN_WINDOW_NS, 25, 2,
     {{MON_EVENT_FILE_OPEN, {"sensitive-data"}}, {MON_EVENT_CRED_CHANGE, {"credentials"}}}},
    [SENSITIVE_NETWORK] = {
     "CORR_004", "Sensitive file access followed by a network attempt", PATTERN_WINDOW_NS, 25, 2,
     {{MON_EVENT_FILE_OPEN, {"sensitive-data"}},
      {MON_EVENT_NET_CONNECT, {"unusual-endpoint", "local-connection"}}}},
};

static const struct mon_correlation_pattern generic_network = {
    .step_count = 3,
    .steps = {{MON_EVENT_PROCESS_EXEC, {NULL}}, {MON_EVENT_FILE_OPEN, {NULL}},
              {MON_EVENT_NET_CONNECT, {NULL}}},
};

static const struct mon_correlation_step *const tagged_stages[] = {
    [TEMP_EXEC] = &patterns[STAGED_NETWORK].steps[0],
    [SHELL_EXEC] = &patterns[TEMP_SHELL].steps[1],
    [SENSITIVE_FILE] = &patterns[STAGED_NETWORK].steps[1],
    [CREDENTIALS] = &patterns[SENSITIVE_CREDENTIAL].steps[1],
    [NETWORK] = &patterns[STAGED_NETWORK].steps[2],
};

const struct mon_correlation_pattern *mon_detector_patterns(size_t *count)
{
    if (count)
        *count = sizeof(patterns) / sizeof(patterns[0]);
    return patterns;
}

struct process_key {
    mon_u64 start_ns;
    mon_u32 tgid;
    mon_u32 reserved;
};

struct rule_hit {
    const struct mon_rule *rule;
    const struct mon_rule *tagged[TAGGED_STAGE_COUNT];
    mon_event_id id;
    bool correlated;
    mon_u64 timestamp;
    enum mon_event_type type;
    mon_u32 tid;
    char exec_path[MON_MAX_PATH_LEN];
};

struct rule_emission {
    const struct mon_rule *rule;
    mon_u64 at;
};

struct correlation_emission {
    mon_u64 at;
    enum mon_severity severity;
    bool emitted;
};

struct process_window {
    struct process_key key;
    UT_hash_handle hh;
    struct rule_hit hits[HIT_CAPACITY];
    size_t hit_count;
    struct rule_emission emitted[HIT_CAPACITY];
    mon_u64 last_seen;
    struct correlation_emission correlations[MON_EVENT_TYPE_MAX];
    struct mon_risk_assessment *correlated_score;
    mon_u64 correlation_expires;
};

struct mon_detector {
    struct mon_detector_config config;
    struct mon_detector_stats stats;
    struct mon_rule_engine *matcher;
    const struct mon_rule **matches;
    size_t match_capacity;
    struct process_window *windows;
    mon_u64 watermark;
    mon_event_id latest;
    mon_u64 sequence;
};

static const mon_u32 default_points[] = {10, 25, 50, 80};

struct mon_detector_config mon_detector_config_defaults(void)
{
    return (struct mon_detector_config){
        .process_window_capacity = 4096,
        .correlation_window_ns = UINT64_C(30000000000),
        .alert_cooldown_ns = UINT64_C(10000000000),
        .threshold_low = 10, .threshold_medium = 25, .threshold_high = 50, .threshold_critical = 80,
        .per_rule_cap = 100, .ancestry_bonus = 15,
        .correlation_min_rule_severity = MON_SEVERITY_HIGH,
        .deduplicate_exec_pairs = true,
    };
}

bool mon_detector_config_valid(const struct mon_detector_config *config)
{
    return config && config->process_window_capacity && config->process_window_capacity <= 16384 &&
           config->correlation_window_ns && config->per_rule_cap &&
           config->threshold_low && config->threshold_low < config->threshold_medium &&
           config->threshold_medium < config->threshold_high &&
           config->threshold_high < config->threshold_critical &&
           (unsigned)config->correlation_min_rule_severity < MON_SEVERITY_COUNT;
}

enum mon_severity mon_severity_for_score(const struct mon_detector_config *config, mon_u32 score)
{
    if (!config)
        return MON_SEVERITY_LOW;
    if (score >= config->threshold_critical) return MON_SEVERITY_CRITICAL;
    if (score >= config->threshold_high) return MON_SEVERITY_HIGH;
    if (score >= config->threshold_medium) return MON_SEVERITY_MEDIUM;
    return MON_SEVERITY_LOW;
}

struct mon_detector *mon_detector_create(const struct mon_rule_set *rules,
                                         struct mon_event_processor *processor,
                                         struct mon_detector_config config)
{
    if (!mon_detector_config_valid(&config) || !rules ||
        !rules->rules || !rules->count ||
        rules->count > SIZE_MAX / sizeof(struct mon_rule *))
        return NULL;
    if (mon_rule_set_validate(rules, NULL))
        return NULL;
    struct mon_detector *detector = calloc(1, sizeof(*detector));
    if (!detector)
        return NULL;
    detector->config = config;
    detector->match_capacity = rules->count;
    detector->matches = calloc(rules->count, sizeof(*detector->matches));
    detector->matcher = mon_rule_engine_create(rules, processor, config.process_window_capacity);
    if (!detector->matches || !detector->matcher) {
        mon_detector_destroy(detector);
        return NULL;
    }
    return detector;
}

static void remove_window(struct mon_detector *detector, struct process_window *window)
{
    HASH_DEL(detector->windows, window);
    free(window->correlated_score);
    free(window);
}

void mon_detector_destroy(struct mon_detector *detector)
{
    if (!detector)
        return;
    struct process_window *window, *next;
    HASH_ITER(hh, detector->windows, window, next)
        remove_window(detector, window);
    mon_rule_engine_destroy(&detector->matcher);
    free(detector->matches);
    free(detector);
}

static bool within(mon_u64 earlier, mon_u64 later, mon_u64 duration)
{
    return earlier <= later && later - earlier <= duration;
}

void mon_detector_advance(struct mon_detector *detector, mon_u64 now_ns)
{
    if (!detector || now_ns <= detector->watermark)
        return;
    detector->watermark = now_ns;
    mon_u64 lifetime = detector->config.correlation_window_ns;
    if (detector->config.alert_cooldown_ns > lifetime)
        lifetime = detector->config.alert_cooldown_ns;
    struct process_window *window, *next;
    HASH_ITER(hh, detector->windows, window, next)
        if (!within(window->last_seen, now_ns, lifetime))
            remove_window(detector, window);
}

static struct process_window *find_window(const struct mon_detector *detector, struct mon_process_id id)
{
    struct process_key key = {.start_ns = id.start_ns, .tgid = id.tgid};
    struct process_window *window;
    HASH_FIND(hh, detector->windows, &key, sizeof(key), window);
    return window;
}

static struct process_window *get_window(struct mon_detector *detector, struct mon_process_id id)
{
    struct process_window *window = find_window(detector, id);
    if (window)
        return window;
    struct process_window *oldest = NULL;
    if (HASH_COUNT(detector->windows) == detector->config.process_window_capacity) {
        for (struct process_window *entry = detector->windows; entry; entry = entry->hh.next)
            if (!oldest || entry->last_seen < oldest->last_seen)
                oldest = entry;
    }
    window = calloc(1, sizeof(*window));
    if (!window)
        return NULL;
    window->key = (struct process_key){.start_ns = id.start_ns, .tgid = id.tgid};
    HASH_ADD(hh, detector->windows, key, sizeof(window->key), window);
    if (!window->hh.tbl) {
        free(window);
        return NULL;
    }
    if (oldest)
        remove_window(detector, oldest);
    return window;
}

static mon_u32 rule_points(const struct mon_detector *detector, const struct mon_rule *rule)
{
    mon_u32 weight = rule->weight ? rule->weight : default_points[rule->severity];
    return weight > detector->config.per_rule_cap ? detector->config.per_rule_cap : weight;
}

static const char *exec_path(const struct mon_decoded_event *event)
{
    if (!(event->header.flags & MON_FLAG_PATH_VALID) || (event->header.flags & MON_FLAG_PATH_TRUNCATED))
        return "";
    return event->header.event_type == MON_EVENT_PROCESS_EXEC ? event->wire.exec.filename :
           event->header.event_type == MON_EVENT_PROCESS_EXEC_ATTEMPT ? event->wire.exec_attempt.path : "";
}

/* A successful exec can replace only the nearest observed matching attempt on its old TID. */
static void deduplicate_exec(struct mon_detector *detector, struct process_window *window,
                             const struct mon_enriched_event *event)
{
    if (!detector->config.deduplicate_exec_pairs ||
        event->event.header.event_type != MON_EVENT_PROCESS_EXEC)
        return;
    const char *path = exec_path(&event->event);
    size_t nearest = window->hit_count;
    for (size_t i = 0; i < window->hit_count; ++i) {
        const struct rule_hit *hit = &window->hits[i];
        if (hit->type == MON_EVENT_PROCESS_EXEC_ATTEMPT && hit->tid == event->event.wire.exec.old_pid &&
            within(hit->timestamp, event->event.header.timestamp_ns, EXEC_PAIR_NS) &&
            (nearest == window->hit_count || hit->timestamp >= window->hits[nearest].timestamp))
            nearest = i;
    }
    if (nearest < window->hit_count && path[0] && !strcmp(path, window->hits[nearest].exec_path)) {
        window->hits[nearest] = window->hits[--window->hit_count];
        ++detector->stats.exec_pairs_deduplicated;
    }
}

static bool stronger(const struct mon_detector *detector, const struct mon_rule *rule,
                     const struct mon_rule *current)
{
    return !current || rule_points(detector, rule) > rule_points(detector, current) ||
           (rule_points(detector, rule) == rule_points(detector, current) &&
            rule->severity > current->severity);
}

bool mon_correlation_step_matches_rule(const struct mon_correlation_step *stage,
                                        const struct mon_rule *rule)
{
    if (rule->event_type != stage->event_type)
        return false;
    for (size_t i = 0; i < rule->tag_count; ++i)
        for (size_t tag = 0; tag < 2 && stage->tags[tag]; ++tag)
            if (!strcmp(rule->tags[i], stage->tags[tag]))
                return true;
    return false;
}

static void record_hit(const struct mon_detector *detector, struct process_window *window,
                       const struct mon_enriched_event *event, size_t matched)
{
    const struct mon_event_header *header = &event->event.header;
    const struct mon_rule *rule = NULL;
    const struct mon_rule *tagged[TAGGED_STAGE_COUNT] = {0};
    for (size_t i = 0; i < matched; ++i) {
        const struct mon_rule *match = detector->matches[i];
        if (stronger(detector, match, rule))
            rule = match;
        for (size_t stage = 0; stage < TAGGED_STAGE_COUNT; ++stage)
            if (mon_correlation_step_matches_rule(tagged_stages[stage], match) &&
                stronger(detector, match, tagged[stage]))
                tagged[stage] = match;
    }
    size_t slot = window->hit_count;
    size_t same_rule = 0, oldest_same = 0;
    for (size_t i = 0; i < window->hit_count; ++i) {
        if (window->hits[i].rule != rule)
            continue;
        if (!same_rule++ || window->hits[i].timestamp < window->hits[oldest_same].timestamp ||
            (window->hits[i].timestamp == window->hits[oldest_same].timestamp &&
             window->hits[i].id < window->hits[oldest_same].id))
            oldest_same = i;
    }
    if (same_rule == HITS_PER_RULE) {
        slot = oldest_same;
    } else if (slot == HIT_CAPACITY) {
        slot = 0;
        for (size_t i = 1; i < HIT_CAPACITY; ++i)
            if (window->hits[i].timestamp < window->hits[slot].timestamp ||
                (window->hits[i].timestamp == window->hits[slot].timestamp &&
                 window->hits[i].id < window->hits[slot].id))
                slot = i;
    }
    if (slot == window->hit_count) {
        ++window->hit_count;
    } else if (header->timestamp_ns < window->hits[slot].timestamp) {
        return;
    }
    window->hits[slot] = (struct rule_hit){
        .rule = rule, .id = event->id, .timestamp = header->timestamp_ns,
        .type = header->event_type, .tid = header->tid,
    };
    memcpy(window->hits[slot].tagged, tagged, sizeof(tagged));
    if (header->event_type == MON_EVENT_PROCESS_EXEC_ATTEMPT)
        snprintf(window->hits[slot].exec_path, sizeof(window->hits[slot].exec_path),
                 "%s", exec_path(&event->event));
}

static void credit(struct mon_detector const *detector, struct mon_risk_assessment *score,
                   const struct rule_hit *hit, mon_u32 ceiling)
{
    if (score->factor_count == MON_DETECTOR_MAX_FACTORS)
        return;
    for (size_t i = 0; i < score->factor_count; ++i)
        if (!strcmp(score->factors[i].rule_id, hit->rule->id))
            return;
    struct mon_score_factor *factor = &score->factors[score->factor_count++];
    mon_u32 weight = rule_points(detector, hit->rule);
    mon_u32 remaining = ceiling - score->total_score;
    factor->event_id = hit->id;
    factor->points = weight > remaining ? remaining : weight;
    factor->capped = factor->points != (hit->rule->weight ? hit->rule->weight : default_points[hit->rule->severity]);
    strcpy(factor->rule_id, hit->rule->id);
    snprintf(factor->reason, sizeof(factor->reason), "%.159s", hit->rule->description);
    score->total_score += factor->points;
}

static void window_score(const struct mon_detector *detector, const struct process_window *window,
                         mon_u64 now, struct mon_risk_assessment *score)
{
    /* Credit recent evidence first to keep the reported bounded set deterministic. */
    bool used[HIT_CAPACITY] = {false};
    while (score->factor_count < MON_DETECTOR_MAX_FACTORS) {
        size_t newest = window->hit_count;
        for (size_t i = 0; i < window->hit_count; ++i) {
            const struct rule_hit *hit = &window->hits[i];
            if (!used[i] && within(hit->timestamp, now, detector->config.correlation_window_ns) &&
                (newest == window->hit_count || hit->timestamp > window->hits[newest].timestamp ||
                 (hit->timestamp == window->hits[newest].timestamp && hit->id > window->hits[newest].id)))
                newest = i;
        }
        if (newest == window->hit_count)
            break;
        used[newest] = true;
        credit(detector, score, &window->hits[newest], UINT32_MAX);
    }
    score->severity = mon_severity_for_score(&detector->config, score->total_score);
}

bool mon_detector_process_score(const struct mon_detector *detector, struct mon_process_id id,
                                struct mon_risk_assessment *assessment)
{
    if (!detector || !assessment || !id.tgid || !id.start_ns)
        return false;
    const struct process_window *window = find_window(detector, id);
    if (!window)
        return false;
    *assessment = (struct mon_risk_assessment){0};
    window_score(detector, window, detector->watermark, assessment);
    if (window->correlated_score && detector->watermark <= window->correlation_expires &&
        window->correlated_score->total_score > assessment->total_score) {
        *assessment = *window->correlated_score;
        return true;
    }
    snprintf(assessment->summary, sizeof(assessment->summary), "%u points from %zu distinct rules",
             assessment->total_score, assessment->factor_count);
    return assessment->factor_count != 0;
}

void mon_detector_visit_scores(const struct mon_detector *detector,
                               mon_process_score_visitor visit, void *context)
{
    const struct process_window *window;
    if (!detector)
        return;
    for (window = detector->windows; window; window = window->hh.next) {
        struct mon_process_id id = {window->key.tgid, window->key.start_ns};
        struct mon_risk_assessment score;
        if (mon_detector_process_score(detector, id, &score))
            visit(context, id, &score);
    }
}

void mon_detector_get_stats(const struct mon_detector *detector, struct mon_detector_stats *stats)
{
    if (detector && stats)
        *stats = detector->stats;
}

static bool before(const struct rule_hit *a, const struct rule_hit *b)
{
    return a->timestamp < b->timestamp || (a->timestamp == b->timestamp && a->id < b->id);
}

static mon_u64 rule_window(const struct mon_detector *detector, const struct mon_rule *rule)
{
    mon_u64 configured = rule->correlation_window_ns;
    return configured && configured < detector->config.correlation_window_ns ?
           configured : detector->config.correlation_window_ns;
}

struct sequence {
    const struct mon_correlation_pattern *pattern;
    const struct rule_hit *hits[MON_CORRELATION_MAX_STEPS];
    const struct mon_rule *rules[MON_CORRELATION_MAX_STEPS];
    struct mon_process_id ancestor;
};

static const struct mon_rule *stage_rule(const struct rule_hit *hit,
                                         const struct mon_correlation_step *step)
{
    if (hit->type != step->event_type)
        return NULL;
    if (!step->tags[0])
        return hit->rule;
    for (size_t i = 0; i < TAGGED_STAGE_COUNT; ++i)
        if (!strcmp(tagged_stages[i]->tags[0], step->tags[0]))
            return hit->tagged[i];
    return NULL;
}

/* Search backward from the terminal observation. Keep the newest valid
 * prefix for each terminal while requiring strictly increasing capture time. */
static bool find_prefix(const struct mon_detector *detector, const struct process_window *source,
                        struct sequence *seq, size_t step, mon_u64 before_child,
                        mon_event_id trigger, bool includes_trigger, bool anchored)
{
    size_t last = seq->pattern->step_count - 1;
    mon_u64 end = seq->hits[last]->timestamp;
    const struct rule_hit *best = NULL;
    for (size_t i = 0; i < source->hit_count; ++i) {
        const struct rule_hit *hit = &source->hits[i];
        if (hit->timestamp >= seq->hits[step + 1]->timestamp ||
            (before_child && hit->timestamp >= before_child) ||
            (best && !before(best, hit)) ||
            (seq->pattern->window_ns && !within(hit->timestamp, end, seq->pattern->window_ns)))
            continue;
        const struct mon_rule *rule = stage_rule(hit, &seq->pattern->steps[step]);
        if (!rule || !within(hit->timestamp, end, rule_window(detector, rule)) ||
            (!step && !within(hit->timestamp, end, rule_window(detector, seq->rules[last]))))
            continue;
        bool contains = includes_trigger || hit->id == trigger;
        bool anchor = anchored || rule->severity >= detector->config.correlation_min_rule_severity;
        struct sequence candidate = *seq;
        candidate.hits[step] = hit;
        candidate.rules[step] = rule;
        if (step ? find_prefix(detector, source, &candidate, step - 1, before_child, trigger,
                               contains, anchor) : contains && anchor) {
            *seq = candidate;
            best = hit;
        }
    }
    return best != NULL;
}

static bool find_sequence(const struct mon_detector *detector, const struct process_window *window,
                          const struct mon_enriched_event *event,
                          const struct mon_correlation_pattern *pattern, struct sequence *out)
{
    const struct mon_event_header *header = &event->event.header;
    const struct mon_process_snapshot *subject = &event->process.subject;
    size_t last = pattern->step_count - 1;
    for (size_t i = 0; i < window->hit_count; ++i) {
        const struct rule_hit *terminal = &window->hits[i];
        if (terminal->correlated ||
            !within(terminal->timestamp, detector->watermark, detector->config.correlation_window_ns) ||
            (out->hits[last] && !before(out->hits[last], terminal)))
            continue;
        const struct mon_rule *rule = stage_rule(terminal, &pattern->steps[last]);
        if (!rule)
            continue;
        struct sequence candidate = {.pattern = pattern};
        candidate.hits[last] = terminal;
        candidate.rules[last] = rule;
        bool triggered = terminal->id == event->id;
        bool anchor = rule->severity >= detector->config.correlation_min_rule_severity;
        if (find_prefix(detector, window, &candidate, last - 1, 0, event->id, triggered, anchor)) {
            *out = candidate;
        } else if (triggered && subject->parent_from_fork && subject->parent.tgid &&
                   subject->parent.start_ns && subject->parent.start_ns < header->start_time_ns) {
            const struct process_window *parent = find_window(detector, subject->parent);
            if (parent && find_prefix(detector, parent, &candidate, last - 1, header->start_time_ns,
                                      event->id, true, anchor)) {
                candidate.ancestor = subject->parent;
                *out = candidate;
            }
        }
    }
    return out->pattern != NULL;
}

static void fill_subject(struct mon_alert *alert, const struct mon_enriched_event *event, bool known)
{
    const struct mon_event_header *header = &event->event.header;
    alert->process = event->process.subject;
    alert->process.id = (struct mon_process_id){.tgid = header->pid,
                                               .start_ns = known ? header->start_time_ns : 0};
    alert->process_generation_unknown = !known;
    alert->trigger_event_id = event->id;
    alert->timestamp_ns = header->timestamp_ns;
    if (!alert->process.comm_valid && header->flags & MON_FLAG_COMM_VALID) {
        memcpy(alert->process.comm, header->comm, sizeof(header->comm));
        alert->process.comm_valid = true;
    }
}

static void add_evidence(struct mon_alert *alert, mon_event_id id, enum mon_event_type type)
{
    for (size_t i = 0; i < alert->evidence_count; ++i)
        if (alert->evidence_ids[i] == id)
            return;
    if (alert->evidence_count < MON_ALERT_MAX_EVIDENCE) {
        alert->evidence_ids[alert->evidence_count] = id;
        alert->evidence_types[alert->evidence_count++] = type;
    }
}

static void add_bonus(struct mon_risk_assessment *score, mon_event_id id, mon_u32 points,
                      mon_u32 ceiling, const char *reason)
{
    if (!points || score->factor_count == MON_DETECTOR_MAX_FACTORS)
        return;
    mon_u32 remaining = score->total_score < ceiling ? ceiling - score->total_score : 0;
    struct mon_score_factor *factor = &score->factors[score->factor_count++];
    factor->event_id = id;
    factor->points = points > remaining ? remaining : points;
    factor->capped = factor->points != points;
    snprintf(factor->reason, sizeof(factor->reason), "%s", reason);
    score->total_score += factor->points;
}

static void build_correlation(const struct mon_detector *detector, const struct process_window *window,
                              const struct mon_enriched_event *event, const struct sequence *seq,
                              struct mon_alert *alert)
{
    const struct mon_correlation_pattern *pattern = seq->pattern;
    const struct rule_hit *terminal = seq->hits[pattern->step_count - 1];
    bool ancestry = seq->ancestor.tgid != 0;
    *alert = (struct mon_alert){.correlation = ancestry ? MON_CORR_ANCESTRY_CHAIN : MON_CORR_PROCESS_BURST,
                                .ancestor = seq->ancestor};
    fill_subject(alert, event, true);
    mon_u32 ceiling = UINT32_MAX;
    if (pattern->id)
        ceiling = detector->config.threshold_critical > 100 ? detector->config.threshold_critical : 100;
    for (size_t i = 0; i < pattern->step_count; ++i) {
        struct rule_hit hit = *seq->hits[i];
        hit.rule = seq->rules[i];
        credit(detector, &alert->assessment, &hit, ceiling);
        add_evidence(alert, hit.id, hit.type);
    }
    if (ancestry)
        add_bonus(&alert->assessment, terminal->id, detector->config.ancestry_bonus, ceiling,
                  "Verified parent generation and pre-fork activity");
    if (pattern->id) {
        bool seen[MON_EVENT_TYPE_MAX] = {false};
        unsigned categories = 0;
        for (size_t i = 0; i < pattern->step_count; ++i) {
            enum mon_event_type type = seq->hits[i]->type;
            categories += !seen[type];
            seen[type] = true;
        }
        add_bonus(&alert->assessment, terminal->id, 5 * (categories - 1), ceiling,
                  "Sequence spans multiple telemetry categories");
        add_bonus(&alert->assessment, terminal->id, pattern->bonus, ceiling, pattern->name);
        strcpy(alert->correlation_pattern, pattern->id);
        snprintf(alert->assessment.summary, sizeof(alert->assessment.summary), "%s (%s, %s)",
                 pattern->name, pattern->id, ancestry ? "verified parent-child" : "same process");
    } else {
        /* Score history at the connection timestamp, excluding later activity. */
        window_score(detector, window, terminal->timestamp, &alert->assessment);
        for (size_t i = 0; i < alert->assessment.factor_count; ++i)
            for (size_t j = 0; j < window->hit_count; ++j)
                if (window->hits[j].id == alert->assessment.factors[i].event_id)
                    add_evidence(alert, window->hits[j].id, window->hits[j].type);
        snprintf(alert->assessment.summary, sizeof(alert->assessment.summary),
                 "%.22s: exec %s, file attempt %s, connect attempt %s",
                 ancestry ? "Parent-child sequence" : "Same-process sequence",
                 seq->rules[0]->id, seq->rules[1]->id, seq->rules[2]->id);
    }
    alert->risk_score = alert->assessment.total_score;
    alert->severity = alert->assessment.severity =
        mon_severity_for_score(&detector->config, alert->risk_score);
}

static mon_u64 expires_at(mon_u64 start, mon_u64 duration)
{
    return start > UINT64_MAX - duration ? UINT64_MAX : start + duration;
}

static void retain_correlation(const struct mon_detector *detector, struct process_window *window,
                               const struct sequence *seq, const struct mon_risk_assessment *assessment)
{
    if (window->correlated_score && window->correlation_expires >= detector->watermark &&
        window->correlated_score->total_score > assessment->total_score)
        return;
    if (!window->correlated_score)
        window->correlated_score = malloc(sizeof(*window->correlated_score));
    if (!window->correlated_score)
        return;
    size_t last = seq->pattern->step_count - 1;
    mon_u64 span = rule_window(detector, seq->rules[last]);
    if (seq->pattern->window_ns && seq->pattern->window_ns < span)
        span = seq->pattern->window_ns;
    mon_u64 expires = expires_at(seq->hits[0]->timestamp, span);
    for (size_t step = 0; step < last; ++step) {
        mon_u64 expiry = expires_at(seq->hits[step]->timestamp, rule_window(detector, seq->rules[step]));
        if (expiry < expires)
            expires = expiry;
    }
    *window->correlated_score = *assessment;
    window->correlation_expires = expires;
}

static bool cooled_down(mon_u64 previous, mon_u64 now, mon_u64 duration)
{
    return now >= previous && now - previous >= duration;
}

static struct rule_emission *emission_slot(struct process_window *window, const struct mon_rule *rule)
{
    struct rule_emission *oldest = &window->emitted[0];
    for (size_t i = 0; i < HIT_CAPACITY; ++i) {
        struct rule_emission *entry = &window->emitted[i];
        if (entry->rule == rule || !entry->rule)
            return entry;
        if (entry->at < oldest->at)
            oldest = entry;
    }
    return oldest;
}

static bool emit(struct mon_detector *detector, struct mon_alert *alerts, size_t capacity,
                 size_t *count, const struct mon_alert *alert)
{
    if (alert->risk_score < detector->config.threshold_low || *count == capacity ||
        detector->sequence == UINT64_MAX) {
        ++detector->stats.alerts_suppressed;
        return false;
    }
    alerts[*count] = *alert;
    alerts[(*count)++].alert_id = ++detector->sequence;
    ++detector->stats.alerts_emitted;
    return true;
}

int mon_detector_evaluate(struct mon_detector *detector, const struct mon_enriched_event *event,
                          struct mon_alert *alerts, size_t alert_capacity, size_t *alerts_out)
{
    if (alerts_out)
        *alerts_out = 0;
    if (!detector || !event || !event->id || (alert_capacity && !alerts))
        return -EINVAL;
    if (event->id <= detector->latest)
        return 0;
    const struct mon_event_header *header = &event->event.header;
    size_t matched;
    int result = mon_rule_engine_evaluate(detector->matcher, event, detector->matches,
                                          detector->match_capacity, &matched);
    if (result)
        return result;
    detector->latest = event->id;
    ++detector->stats.events_evaluated;
    detector->stats.rule_matches += matched;
    if (header->timestamp_ns > detector->watermark)
        detector->watermark = header->timestamp_ns;
    if (!matched)
        return 0;
    bool known = (header->flags & MON_FLAG_START_TIME_VALID) && header->pid &&
                 header->start_time_ns && header->start_time_ns <= header->timestamp_ns &&
                 event->process.subject.status != MON_PROCESS_STALE;
    struct process_window *window = NULL;
    size_t count = 0;
    struct mon_alert alert;
    if (known && within(header->timestamp_ns, detector->watermark, detector->config.correlation_window_ns)) {
        window = get_window(detector, (struct mon_process_id){header->pid, header->start_time_ns});
        if (!window)
            return -ENOMEM;
        if (header->timestamp_ns > window->last_seen)
            window->last_seen = header->timestamp_ns;
        deduplicate_exec(detector, window, event);
        record_hit(detector, window, event, matched);
        /* Prefer a full network chain to its sensitive-file/network subset. */
        const struct mon_correlation_pattern *const priority[] = {
            &patterns[STAGED_NETWORK], &generic_network, &patterns[SENSITIVE_NETWORK],
            &patterns[TEMP_SHELL], &patterns[SENSITIVE_CREDENTIAL],
        };
        struct sequence seq = {0};
        for (size_t i = 0; i < sizeof(priority) / sizeof(priority[0]); ++i) {
            const struct mon_correlation_pattern *pattern = priority[i];
            for (size_t step = 0; step < pattern->step_count; ++step) {
                if (header->event_type == pattern->steps[step].event_type) {
                    find_sequence(detector, window, event, pattern, &seq);
                    break;
                }
            }
            if (seq.pattern)
                break;
        }
        if (seq.pattern) {
            const struct rule_hit *terminal = seq.hits[seq.pattern->step_count - 1];
            struct correlation_emission *entry = &window->correlations[terminal->type];
            build_correlation(detector, window, event, &seq, &alert);
            if (entry->emitted && alert.severity <= entry->severity &&
                !cooled_down(entry->at, detector->watermark, detector->config.alert_cooldown_ns)) {
                ++detector->stats.alerts_suppressed;
            } else if (emit(detector, alerts, alert_capacity, &count, &alert)) {
                window->hits[terminal - window->hits].correlated = true;
                retain_correlation(detector, window, &seq, &alert.assessment);
                *entry = (struct correlation_emission){detector->watermark, alert.severity, true};
                if (alert.correlation == MON_CORR_ANCESTRY_CHAIN)
                    ++detector->stats.ancestry_correlations;
            }
        }
    }
    for (size_t i = 0; i < matched; ++i) {
        const struct mon_rule *rule = detector->matches[i];
        struct rule_emission *entry = window ? emission_slot(window, rule) : NULL;
        if (entry && entry->rule == rule &&
            !cooled_down(entry->at, detector->watermark, detector->config.alert_cooldown_ns)) {
            ++detector->stats.alerts_suppressed;
            continue;
        }
        alert = (struct mon_alert){0};
        fill_subject(&alert, event, known);
        struct rule_hit hit = {.rule = rule, .id = event->id};
        credit(detector, &alert.assessment, &hit, UINT32_MAX);
        alert.risk_score = alert.assessment.total_score;
        alert.severity = alert.assessment.severity =
            mon_severity_for_score(&detector->config, alert.risk_score);
        snprintf(alert.assessment.summary, sizeof(alert.assessment.summary), "Matched YAML rule %s: %.165s",
                 rule->id, rule->description);
        add_evidence(&alert, event->id, header->event_type);
        if (emit(detector, alerts, alert_capacity, &count, &alert) && entry)
            *entry = (struct rule_emission){rule, detector->watermark};
    }
    if (alerts_out)
        *alerts_out = count;
    return 0;
}
