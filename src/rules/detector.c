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

struct process_key {
    mon_u64 start_ns;
    mon_u32 tgid;
    mon_u32 reserved;
};

struct rule_hit {
    const struct mon_rule *rule;
    mon_event_id id;
    mon_u64 timestamp;
    enum mon_event_type type;
    mon_u32 tid;
    char exec_path[MON_MAX_PATH_LEN];
};

struct rule_emission {
    const struct mon_rule *rule;
    mon_u64 at;
};

struct process_window {
    struct process_key key;
    UT_hash_handle hh;
    struct rule_hit hits[HIT_CAPACITY];
    size_t hit_count;
    struct rule_emission emitted[HIT_CAPACITY];
    mon_u64 last_seen;
    mon_u64 correlation_at;
    enum mon_severity correlation_severity;
    bool correlation_emitted;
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

static void record_hit(struct process_window *window, const struct mon_enriched_event *event,
                       const struct mon_rule *rule)
{
    const struct mon_event_header *header = &event->event.header;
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
    if (header->event_type == MON_EVENT_PROCESS_EXEC_ATTEMPT)
        snprintf(window->hits[slot].exec_path, sizeof(window->hits[slot].exec_path),
                 "%s", exec_path(&event->event));
}

static void credit(struct mon_detector const *detector, struct mon_risk_assessment *score,
                   const struct rule_hit *hit)
{
    if (score->factor_count == MON_DETECTOR_MAX_FACTORS)
        return;
    for (size_t i = 0; i < score->factor_count; ++i)
        if (!strcmp(score->factors[i].rule_id, hit->rule->id))
            return;
    struct mon_score_factor *factor = &score->factors[score->factor_count++];
    mon_u32 weight = rule_points(detector, hit->rule);
    mon_u32 remaining = UINT32_MAX - score->total_score;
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
        credit(detector, score, &window->hits[newest]);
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
    snprintf(assessment->summary, sizeof(assessment->summary), "%u points from %zu distinct rules",
             assessment->total_score, assessment->factor_count);
    return assessment->factor_count != 0;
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

static mon_u64 hit_window(const struct mon_detector *detector, const struct rule_hit *hit)
{
    mon_u64 configured = hit->rule->correlation_window_ns;
    return configured && configured < detector->config.correlation_window_ns ?
           configured : detector->config.correlation_window_ns;
}

struct sequence {
    const struct rule_hit *exec;
    const struct rule_hit *file;
    const struct rule_hit *net;
};

static bool find_sequence(const struct mon_detector *detector, const struct process_window *source,
                          const struct rule_hit *net, mon_u64 before_child, struct sequence *out)
{
    const struct rule_hit *best_file = NULL, *best_exec = NULL;
    for (size_t f = 0; f < source->hit_count; ++f) {
        const struct rule_hit *file = &source->hits[f];
        if (file->type != MON_EVENT_FILE_OPEN || file->timestamp >= net->timestamp ||
            (before_child && file->timestamp >= before_child) ||
            !within(file->timestamp, net->timestamp, hit_window(detector, file)) ||
            (best_file && !before(best_file, file)))
            continue;
        for (size_t e = 0; e < source->hit_count; ++e) {
            const struct rule_hit *exec = &source->hits[e];
            if (exec->type != MON_EVENT_PROCESS_EXEC || exec->timestamp >= file->timestamp ||
                !within(exec->timestamp, net->timestamp, hit_window(detector, exec)) ||
                !within(exec->timestamp, net->timestamp, hit_window(detector, net)))
                continue;
            enum mon_severity anchor = detector->config.correlation_min_rule_severity;
            if (exec->rule->severity < anchor && file->rule->severity < anchor && net->rule->severity < anchor)
                continue;
            if (file != best_file || before(best_exec, exec)) {
                best_file = file;
                best_exec = exec;
            }
        }
    }
    if (!best_file)
        return false;
    *out = (struct sequence){best_exec, best_file, net};
    return true;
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

static bool build_correlation(struct mon_detector *detector, struct process_window *window,
                              const struct mon_enriched_event *event, struct mon_alert *alert)
{
    const struct mon_event_header *header = &event->event.header;
    struct sequence seq = {0};
    bool ancestry = false;
    for (size_t i = 0; i < window->hit_count; ++i) {
        const struct rule_hit *net = &window->hits[i];
        if (net->type != MON_EVENT_NET_CONNECT ||
            !within(net->timestamp, detector->watermark, detector->config.correlation_window_ns) ||
            (seq.net && !before(seq.net, net)))
            continue;
        struct sequence candidate;
        if (find_sequence(detector, window, net, 0, &candidate) &&
            (net->id == event->id || candidate.exec->id == event->id || candidate.file->id == event->id)) {
            seq = candidate;
            ancestry = false;
        } else if (net->id == event->id && event->process.subject.parent_from_fork &&
                   event->process.subject.parent.tgid &&
                   event->process.subject.parent.start_ns &&
                   event->process.subject.parent.start_ns < header->start_time_ns) {
            const struct process_window *parent = find_window(detector, event->process.subject.parent);
            if (parent && find_sequence(detector, parent, net, header->start_time_ns, &candidate)) {
                seq = candidate;
                ancestry = true;
            }
        }
    }
    if (!seq.net)
        return false;
    *alert = (struct mon_alert){.correlation = ancestry ? MON_CORR_ANCESTRY_CHAIN : MON_CORR_PROCESS_BURST};
    fill_subject(alert, event, true);
    if (ancestry)
        alert->ancestor = event->process.subject.parent;
    const struct rule_hit *stages[] = {seq.exec, seq.file, seq.net};
    for (size_t i = 0; i < sizeof(stages) / sizeof(stages[0]); ++i) {
        credit(detector, &alert->assessment, stages[i]);
        add_evidence(alert, stages[i]->id, stages[i]->type);
    }
    if (ancestry && detector->config.ancestry_bonus) {
        struct mon_score_factor *factor = &alert->assessment.factors[alert->assessment.factor_count++];
        mon_u32 remaining = UINT32_MAX - alert->assessment.total_score;
        factor->event_id = seq.net->id;
        factor->points = detector->config.ancestry_bonus > remaining ? remaining : detector->config.ancestry_bonus;
        factor->capped = factor->points != detector->config.ancestry_bonus;
        strcpy(factor->reason, "Verified parent generation and pre-fork activity");
        alert->assessment.total_score += factor->points;
    }
    /* Score the retained process history as of the connection, so late
     * evidence cannot give credit to events that happened after it. */
    window_score(detector, window, seq.net->timestamp, &alert->assessment);
    for (size_t i = 0; i < alert->assessment.factor_count; ++i)
        for (size_t j = 0; j < window->hit_count; ++j)
            if (window->hits[j].id == alert->assessment.factors[i].event_id)
                add_evidence(alert, window->hits[j].id, window->hits[j].type);
    alert->risk_score = alert->assessment.total_score;
    alert->severity = alert->assessment.severity;
    snprintf(alert->assessment.summary, sizeof(alert->assessment.summary),
             "%.22s: exec %s, file attempt %s, connect attempt %s",
             ancestry ? "Parent-child sequence" : "Same-process sequence",
             seq.exec->rule->id, seq.file->rule->id, seq.net->rule->id);
    return true;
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
        const struct mon_rule *strongest = detector->matches[0];
        for (size_t i = 1; i < matched; ++i)
            if (rule_points(detector, detector->matches[i]) > rule_points(detector, strongest) ||
                (rule_points(detector, detector->matches[i]) == rule_points(detector, strongest) &&
                 detector->matches[i]->severity > strongest->severity))
                strongest = detector->matches[i];
        deduplicate_exec(detector, window, event);
        record_hit(window, event, strongest);
        if (build_correlation(detector, window, event, &alert)) {
            if (window->correlation_emitted && alert.severity <= window->correlation_severity &&
                !cooled_down(window->correlation_at, detector->watermark, detector->config.alert_cooldown_ns)) {
                ++detector->stats.alerts_suppressed;
            } else if (emit(detector, alerts, alert_capacity, &count, &alert)) {
                window->correlation_emitted = true;
                window->correlation_at = detector->watermark;
                window->correlation_severity = alert.severity;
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
        credit(detector, &alert.assessment, &hit);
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
