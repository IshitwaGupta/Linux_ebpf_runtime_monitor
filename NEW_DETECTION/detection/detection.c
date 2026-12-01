#define _POSIX_C_SOURCE 200809L

#include "detection/detection.h"

#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#define MAX_EVENT_MATCHES 16
#define MAX_EVENT_HITS    4

struct mon_detection {
    struct mon_rule_engine *rules;
    struct mon_correlation_engine *correlation;
    struct mon_alert_manager *alerts;
    struct mon_correlation_config correlation_config;
    struct mon_risk_config risk;
    struct mon_detection_stats stats;
    struct mon_rule_match matches[MAX_EVENT_MATCHES];
    struct mon_corr_hit hits[MAX_EVENT_HITS];
    struct mon_event_processor *processor;
};

void mon_detection_config_default(struct mon_detection_config *config)
{
    memset(config, 0, sizeof(*config));
    mon_correlation_config_default(&config->correlation);
    mon_risk_config_default(&config->risk);
    mon_alert_manager_config_default(&config->alerts);
}

struct mon_detection *mon_detection_create(const struct mon_detection_config *config,
                                           char *error, size_t error_len)
{
    if (error && error_len)
        error[0] = '\0';
    if (!config || !config->rules_path || !config->rules_path[0]) {
        if (error && error_len)
            snprintf(error, error_len, "no rules path given");
        return NULL;
    }
    if (!mon_risk_config_valid(&config->risk)) {
        if (error && error_len)
            snprintf(error, error_len, "invalid risk scoring configuration");
        return NULL;
    }

    struct mon_detection *detection = calloc(1, sizeof(*detection));
    if (!detection) {
        if (error && error_len)
            snprintf(error, error_len, "out of memory");
        return NULL;
    }
    detection->risk = config->risk;
    detection->correlation_config = config->correlation;

    detection->rules = mon_rule_engine_create();
    if (!detection->rules ||
        mon_rule_engine_load_path(detection->rules, config->rules_path, error, error_len) < 0) {
        if (detection->rules == NULL && error && error_len)
            snprintf(error, error_len, "out of memory");
        goto fail;
    }
    detection->correlation = mon_correlation_engine_create(&detection->correlation_config);
    if (!detection->correlation) {
        if (error && error_len)
            snprintf(error, error_len, "invalid correlation configuration");
        goto fail;
    }
    detection->alerts = mon_alert_manager_create(&config->alerts);
    if (!detection->alerts) {
        if (error && error_len)
            snprintf(error, error_len, "out of memory");
        goto fail;
    }
    return detection;

fail:
    mon_detection_destroy(detection);
    return NULL;
}

void mon_detection_destroy(struct mon_detection *detection)
{
    if (!detection)
        return;
    mon_alert_manager_destroy(detection->alerts);
    mon_correlation_engine_destroy(detection->correlation);
    mon_rule_engine_destroy(detection->rules);
    free(detection);
}

struct mon_alert_manager *mon_detection_alerts(struct mon_detection *detection)
{
    return detection->alerts;
}

size_t mon_detection_rule_count(const struct mon_detection *detection)
{
    return mon_rule_engine_rule_count(detection->rules);
}

size_t mon_detection_enabled_rule_count(const struct mon_detection *detection)
{
    return mon_rule_engine_enabled_count(detection->rules);
}

/* ------------------------------------------------------------------------- */
/* Alert construction                                                        */
/* ------------------------------------------------------------------------- */

static void copy_string(char *dest, size_t size, const char *src)
{
    snprintf(dest, size, "%s", src ? src : "");
}

static void fill_process(struct mon_alert *alert, const struct mon_enriched_event *event)
{
    const struct mon_event_header *header = &event->event.header;
    const struct mon_process_snapshot *subject = &event->process.subject;

    alert->process = subject->id;
    if (!alert->process.tgid) { /* untracked: fall back to what the kernel record itself says */
        alert->process.tgid = header->pid;
        alert->process.start_ns = (header->flags & MON_FLAG_START_TIME_VALID) ? header->start_time_ns : 0;
    }
    alert->uid = header->uid;
    if (header->flags & MON_FLAG_COMM_VALID)
        memcpy(alert->comm, header->comm, sizeof(alert->comm));
    else if (subject->comm_valid)
        memcpy(alert->comm, subject->comm, sizeof(alert->comm));
    alert->comm[sizeof(alert->comm) - 1] = '\0';
    if (subject->image_valid) {
        alert->image_valid = true;
        memcpy(alert->image, subject->image, sizeof(alert->image));
        alert->image[sizeof(alert->image) - 1] = '\0';
    }
}

static void fill_tags(struct mon_alert *alert, const struct mon_rule *rule)
{
    for (size_t i = 0; i < rule->tag_count && alert->tag_count < MON_RULE_MAX_TAGS; ++i)
        copy_string(alert->tags[alert->tag_count++], MON_TAG_MAX, rule->tags[i]);
}

static void copy_reasons(struct mon_alert *alert, const struct mon_risk_result *score)
{
    alert->score = score->score;
    alert->reason_count = score->reason_count;
    memcpy(alert->reasons, score->reasons, score->reason_count * sizeof(score->reasons[0]));
}

static void submit(struct mon_detection *detection, const struct mon_alert *alert, size_t *created)
{
    switch (mon_alert_manager_submit(detection->alerts, alert, NULL)) {
    case MON_ALERT_SUBMIT_NEW:
        ++detection->stats.alerts_created;
        ++*created;
        break;
    case MON_ALERT_SUBMIT_MERGED:
        ++detection->stats.alerts_merged;
        break;
    default:
        ++detection->stats.alert_errors;
        break;
    }
}

static void raise_rule_alert(struct mon_detection *detection, const struct mon_enriched_event *event,
                             const struct mon_rule *rule, const char *summary, size_t *created)
{
    const mon_u64 time_ns = event->event.header.timestamp_ns;
    struct mon_signal signal = {
        .rule = rule, .count = 1, .first_ns = time_ns, .last_ns = time_ns,
        .last_event_id = event->id,
    };
    struct mon_risk_result score;
    struct mon_alert *alert = calloc(1, sizeof(*alert));

    if (!alert) {
        ++detection->stats.alert_errors;
        return;
    }
    alert->kind = MON_ALERT_RULE;
    copy_string(alert->rule_id, sizeof(alert->rule_id), rule->id);
    copy_string(alert->name, sizeof(alert->name), rule->name);
    copy_string(alert->description, sizeof(alert->description), rule->description);
    fill_tags(alert, rule);
    fill_process(alert, event);
    alert->origin = alert->process;
    alert->count = 1;
    alert->first_ns = alert->last_ns = time_ns;
    alert->evidence_count = 1;
    alert->evidence[0] = (struct mon_evidence){
        .event_id = event->id, .timestamp_ns = time_ns, .event_type = event->event.header.event_type,
    };
    copy_string(alert->evidence[0].summary, sizeof(alert->evidence[0].summary), summary);

    signal.process = alert->process;
    mon_risk_score(&detection->risk, &signal, 1, time_ns, NULL, &score);
    copy_reasons(alert, &score);
    /* A rule's declared severity is a floor: scoring may raise it but never lowers it. */
    alert->severity = score.severity > rule->severity ? score.severity : rule->severity;
    submit(detection, alert, created);
    free(alert);
}

static void raise_correlation_alert(struct mon_detection *detection,
                                    const struct mon_enriched_event *event,
                                    const struct mon_corr_hit *hit, size_t *created)
{
    const struct mon_corr_pattern *pattern = hit->pattern;
    struct mon_risk_result score;
    struct mon_alert *alert = calloc(1, sizeof(*alert));

    if (!alert) {
        ++detection->stats.alert_errors;
        return;
    }
    alert->kind = MON_ALERT_CORRELATION;
    copy_string(alert->rule_id, sizeof(alert->rule_id), pattern->id);
    copy_string(alert->name, sizeof(alert->name), pattern->name);
    copy_string(alert->description, sizeof(alert->description), pattern->description);
    for (size_t i = 0; i < hit->signal_count; ++i)
        fill_tags(alert, hit->signals[i].rule); /* union of contributing rule tags, bounded */
    fill_process(alert, event);
    alert->origin = hit->origin;
    alert->count = 1;
    alert->first_ns = hit->first_ns;
    alert->last_ns = hit->last_ns;

    for (size_t i = 0; i < hit->signal_count && alert->evidence_count < MON_ALERT_MAX_EVIDENCE; ++i) {
        const struct mon_signal *signal = &hit->signals[i];
        struct mon_evidence *evidence = &alert->evidence[alert->evidence_count++];
        *evidence = signal->first;
        char text[MON_SUMMARY_MAX];
        memcpy(text, signal->first.summary, sizeof(text));
        text[sizeof(text) - 1] = '\0';
        int n = snprintf(evidence->summary, sizeof(evidence->summary), "[%s pid=%" PRIu32 "] ",
                         signal->rule->id, signal->process.tgid);
        if (n > 0 && (size_t)n < sizeof(evidence->summary))
            snprintf(evidence->summary + n, sizeof(evidence->summary) - (size_t)n, "%.*s",
                     (int)(sizeof(evidence->summary) - (size_t)n - 1), text);
    }

    mon_risk_score(&detection->risk, hit->signals, hit->signal_count, hit->last_ns, pattern, &score);
    copy_reasons(alert, &score);
    alert->severity = score.severity;
    submit(detection, alert, created);
    free(alert);
}

size_t mon_detection_process(struct mon_detection *detection, const struct mon_enriched_event *event)
{
    size_t created = 0;

    ++detection->stats.events_seen;
    size_t total = mon_rule_engine_evaluate(detection->rules, event, detection->matches, MAX_EVENT_MATCHES);
    size_t count = total < MAX_EVENT_MATCHES ? total : MAX_EVENT_MATCHES;
    if (total > count)
        ++detection->stats.matches_truncated;

    size_t hits = mon_correlation_observe(detection->correlation, event, detection->matches, count,
                                          detection->hits, MAX_EVENT_HITS);
    if (count == 0)
        return 0;

    ++detection->stats.events_matched;
    detection->stats.rule_matches += count;
    detection->stats.correlation_hits += hits;

    char summary[MON_SUMMARY_MAX];
    mon_event_summary(event, summary, sizeof(summary));
    for (size_t i = 0; i < count; ++i)
        raise_rule_alert(detection, event, detection->matches[i].rule, summary, &created);
    for (size_t i = 0; i < hits; ++i)
        raise_correlation_alert(detection, event, &detection->hits[i], &created);
    return created;
}

void mon_detection_consume(void *context, const struct mon_enriched_event *event)
{
    (void)mon_detection_process(context, event);
}

/* ------------------------------------------------------------------------- */
/* Wiring                                                                    */
/* ------------------------------------------------------------------------- */

void mon_detection_set_ancestry(struct mon_detection *detection, mon_parent_fn parent_of, void *context)
{
    /* The correlation engine copied its config at creation; rebuild it with the new resolver. */
    struct mon_correlation_config config = detection->correlation_config;
    config.parent_of = parent_of;
    config.parent_context = context;
    struct mon_correlation_engine *replacement = mon_correlation_engine_create(&config);
    if (!replacement)
        return;
    mon_correlation_engine_destroy(detection->correlation);
    detection->correlation = replacement;
    detection->correlation_config = config;
}

static bool processor_parent(void *context, struct mon_process_id child, struct mon_process_id *parent)
{
    struct mon_process_snapshot snapshot;
    if (!mon_event_processor_process_lookup(context, child, &snapshot) || !snapshot.parent.tgid)
        return false;
    *parent = snapshot.parent;
    return true;
}

void mon_detection_attach(struct mon_detection *detection, struct mon_event_processor *processor)
{
    detection->processor = processor;
    mon_detection_set_ancestry(detection, processor_parent, processor);
    mon_event_processor_set_consumer(processor, mon_detection_consume, detection);
}

void mon_detection_detach(struct mon_detection *detection, struct mon_event_processor *processor)
{
    mon_event_processor_set_consumer(processor, NULL, NULL);
    detection->processor = NULL;
}

void mon_detection_advance(struct mon_detection *detection, mon_u64 now_ns)
{
    mon_correlation_advance(detection->correlation, now_ns);
}

void mon_detection_flush(struct mon_detection *detection)
{
    mon_alert_manager_flush(detection->alerts);
}

void mon_detection_stats_get(const struct mon_detection *detection, struct mon_detection_stats *stats)
{
    *stats = detection->stats;
}

void mon_detection_report(const struct mon_detection *detection, FILE *stream)
{
    const struct mon_detection_stats *s = &detection->stats;
    struct mon_correlation_stats corr;
    struct mon_alert_manager_stats alerts;

    mon_correlation_stats_get(detection->correlation, &corr);
    mon_alert_manager_stats_get(detection->alerts, &alerts);
    fprintf(stream, "Detection rules=%zu enabled=%zu events=%" PRIu64 " matched=%" PRIu64
            " rule_matches=%" PRIu64 " matches_truncated=%" PRIu64 "\n",
            mon_rule_engine_rule_count(detection->rules), mon_rule_engine_enabled_count(detection->rules),
            s->events_seen, s->events_matched, s->rule_matches, s->matches_truncated);
    fprintf(stream, "Correlation hits=%" PRIu64 " suppressed=%" PRIu64 " contexts=%zu evicted=%" PRIu64
            " expired=%" PRIu64 " signals_dropped=%" PRIu64 " unidentified=%" PRIu64
            " lineage_truncated=%" PRIu64 "\n",
            corr.hits, corr.hits_suppressed, mon_correlation_context_count(detection->correlation),
            corr.contexts_evicted, corr.contexts_expired, corr.signals_dropped,
            corr.unidentified_events, corr.lineage_truncated);
    fprintf(stream, "Alerts created=%" PRIu64 " merged=%" PRIu64 " low=%" PRIu64 " medium=%" PRIu64
            " high=%" PRIu64 " critical=%" PRIu64 " sink_errors=%" PRIu64 " overwritten=%" PRIu64 "\n",
            alerts.created, alerts.merged, alerts.by_severity[MON_SEVERITY_LOW],
            alerts.by_severity[MON_SEVERITY_MEDIUM], alerts.by_severity[MON_SEVERITY_HIGH],
            alerts.by_severity[MON_SEVERITY_CRITICAL], alerts.sink_errors, alerts.overwritten);
}
