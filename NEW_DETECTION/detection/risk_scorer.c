#define _POSIX_C_SOURCE 200809L

#include "detection/risk_scorer.h"

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SECOND UINT64_C(1000000000)

void mon_risk_config_default(struct mon_risk_config *config)
{
    *config = (struct mon_risk_config){
        .base = {
            [MON_SEVERITY_LOW] = 10, [MON_SEVERITY_MEDIUM] = 25,
            [MON_SEVERITY_HIGH] = 50, [MON_SEVERITY_CRITICAL] = 80,
        },
        .repeat_bonus_each = 2, .repeat_bonus_cap = 6,
        .category_bonus_each = 5, .category_bonus_cap = 15,
        .max_score = 100,
        .decay_window_ns = 60 * SECOND, .decay_floor_percent = 50,
        .band_medium = 25, .band_high = 50, .band_critical = 80,
    };
}

bool mon_risk_config_valid(const struct mon_risk_config *config)
{
    return config->max_score > 0 && config->decay_floor_percent <= 100 && config->decay_window_ns > 0 &&
           config->band_medium > 0 && config->band_medium < config->band_high &&
           config->band_high < config->band_critical && config->band_critical <= config->max_score;
}

enum mon_severity mon_risk_severity_for_score(const struct mon_risk_config *config, unsigned score)
{
    if (score >= config->band_critical)
        return MON_SEVERITY_CRITICAL;
    if (score >= config->band_high)
        return MON_SEVERITY_HIGH;
    if (score >= config->band_medium)
        return MON_SEVERITY_MEDIUM;
    return MON_SEVERITY_LOW;
}

static void add_reason(struct mon_risk_result *result, unsigned points, const char *format, ...)
{
    if (result->reason_count >= MON_RISK_MAX_REASONS)
        return;
    struct mon_risk_reason *reason = &result->reasons[result->reason_count++];
    reason->points = points;
    va_list args;
    va_start(args, format);
    vsnprintf(reason->text, sizeof(reason->text), format, args);
    va_end(args);
}

/* All signals for one rule ID, merged. */
struct group {
    const struct mon_rule *rule;
    mon_u64 occurrences;
    mon_u64 last_ns;
    size_t processes;
};

static unsigned decay_percent(const struct mon_risk_config *config, mon_u64 age_ns)
{
    if (age_ns >= config->decay_window_ns)
        return config->decay_floor_percent;
    mon_u64 loss = (mon_u64)(100 - config->decay_floor_percent) * age_ns / config->decay_window_ns;
    return 100u - (unsigned)loss;
}

void mon_risk_score(const struct mon_risk_config *config, const struct mon_signal *signals,
                    size_t count, mon_u64 now_ns, const struct mon_corr_pattern *pattern,
                    struct mon_risk_result *result)
{
    struct group groups[MON_CORR_MAX_HIT_SIGNALS];
    size_t group_count = 0;
    unsigned total = 0;
    bool category_seen[MON_CATEGORY_COUNT] = {false};
    unsigned category_count = 0;

    memset(result, 0, sizeof(*result));
    if (count > MON_CORR_MAX_HIT_SIGNALS)
        count = MON_CORR_MAX_HIT_SIGNALS;

    for (size_t i = 0; i < count; ++i) {
        const struct mon_rule *rule = signals[i].rule;
        if (!rule)
            continue;
        struct group *group = NULL;
        for (size_t g = 0; g < group_count; ++g) {
            if (strcmp(groups[g].rule->id, rule->id) == 0)
                group = &groups[g];
        }
        if (!group) {
            group = &groups[group_count++];
            *group = (struct group){.rule = rule};
        }
        group->occurrences += signals[i].count;
        ++group->processes;
        if (signals[i].last_ns > group->last_ns)
            group->last_ns = signals[i].last_ns;
    }

    for (size_t g = 0; g < group_count; ++g) {
        const struct group *group = &groups[g];
        enum mon_severity severity = group->rule->severity;
        unsigned base = config->base[severity];
        mon_u64 age = now_ns > group->last_ns ? now_ns - group->last_ns : 0;
        unsigned percent = decay_percent(config, age);
        unsigned points = base * percent / 100u;

        if (percent < 100u)
            add_reason(result, points, "%s %s (%s): %u points x %u%% for age %llus",
                       group->rule->id, group->rule->name, mon_severity_name(severity), base,
                       percent, (unsigned long long)(age / SECOND));
        else
            add_reason(result, points, "%s %s (%s): %u points", group->rule->id,
                       group->rule->name, mon_severity_name(severity), base);
        total += points;

        if (group->occurrences > 1) {
            mon_u64 extra = group->occurrences - 1;
            mon_u64 raw = extra * config->repeat_bonus_each;
            unsigned bonus = raw > config->repeat_bonus_cap ? config->repeat_bonus_cap : (unsigned)raw;
            if (bonus) {
                add_reason(result, bonus, "%s repeated %llu times%s: +%u%s", group->rule->id,
                           (unsigned long long)group->occurrences,
                           group->processes > 1 ? " across processes" : "", bonus,
                           raw > config->repeat_bonus_cap ? " (capped)" : "");
                total += bonus;
            }
        }

        enum mon_category category = mon_category_for_event_type(group->rule->event_type);
        if (!category_seen[category]) {
            category_seen[category] = true;
            ++category_count;
        }
    }

    if (category_count > 1) {
        unsigned raw = (category_count - 1) * config->category_bonus_each;
        unsigned bonus = raw > config->category_bonus_cap ? config->category_bonus_cap : raw;
        char names[96] = "";
        size_t used = 0;
        for (int c = 0; c < MON_CATEGORY_COUNT; ++c) {
            if (!category_seen[c])
                continue;
            int written = snprintf(names + used, sizeof(names) - used, "%s%s", used ? ", " : "",
                                   mon_category_name((enum mon_category)c));
            if (written > 0 && (size_t)written < sizeof(names) - used)
                used += (size_t)written;
        }
        add_reason(result, bonus, "Signals from %u categories (%s): +%u%s", category_count, names,
                   bonus, raw > config->category_bonus_cap ? " (capped)" : "");
        total += bonus;
    }

    if (pattern && pattern->bonus) {
        add_reason(result, pattern->bonus, "Correlation %s (%s): +%u", pattern->id, pattern->name,
                   pattern->bonus);
        total += pattern->bonus;
    }

    result->uncapped_score = total;
    if (total > config->max_score) {
        result->capped = true;
        result->score = config->max_score;
        add_reason(result, 0, "Score capped at %u (uncapped total %u)", config->max_score, total);
    } else {
        result->score = total;
    }

    result->severity = mon_risk_severity_for_score(config, result->score);
    if (pattern && pattern->severity > result->severity)
        result->severity = pattern->severity;
}
