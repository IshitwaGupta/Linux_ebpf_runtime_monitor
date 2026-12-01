#ifndef MON_RISK_SCORER_H
#define MON_RISK_SCORER_H

/*
 * risk_scorer - turns distinct signals into an explainable 0-100 priority
 * score, a severity and a list of human-readable reasons.
 *
 * The score ranks what to look at first. It is NOT a probability of compromise.
 *
 * Formula (every number below is in struct mon_risk_config and every term that
 * contributes appears as one entry in result.reasons):
 *
 *   per distinct rule   base[severity] x decay%      (LOW 10, MEDIUM 25, HIGH 50, CRITICAL 80)
 *   repeats             +repeat_bonus_each per extra occurrence, capped at repeat_bonus_cap
 *   category diversity  +category_bonus_each per extra category (process / filesystem /
 *                       network / privilege), capped at category_bonus_cap
 *   correlation         +pattern bonus, once
 *   total               capped at max_score
 *
 * No double counting: signals are grouped by rule ID. The same rule firing for
 * several processes or many times is ONE contribution plus a small, capped
 * repeat bonus; it can never push a LOW finding into the next severity band.
 * Decay: a signal's weight falls linearly from 100% to decay_floor_percent as
 * its age (now - last occurrence) reaches decay_window_ns.
 *
 * Severity bands: score < band_medium LOW, < band_high MEDIUM, < band_critical
 * HIGH, otherwise CRITICAL. A correlation pattern's own severity is a floor.
 *
 * Stateless and deterministic: same inputs, same score and explanation.
 */

#include "detection/correlation_engine.h"

#define MON_RISK_MAX_REASONS 40
#define MON_RISK_REASON_MAX  128

struct mon_risk_config {
    unsigned base[MON_SEVERITY_COUNT]; /* indexed by enum mon_severity */
    unsigned repeat_bonus_each;
    unsigned repeat_bonus_cap;
    unsigned category_bonus_each;
    unsigned category_bonus_cap;
    unsigned max_score;
    mon_u64 decay_window_ns;
    unsigned decay_floor_percent;
    unsigned band_medium;
    unsigned band_high;
    unsigned band_critical;
};

struct mon_risk_reason {
    unsigned points;
    char text[MON_RISK_REASON_MAX];
};

struct mon_risk_result {
    unsigned score;           /* 0..max_score */
    unsigned uncapped_score;
    bool capped;
    enum mon_severity severity;
    struct mon_risk_reason reasons[MON_RISK_MAX_REASONS];
    size_t reason_count;
};

void mon_risk_config_default(struct mon_risk_config *config);
/* False if the config is inconsistent (bands not increasing, floor > 100, zero max, ...). */
bool mon_risk_config_valid(const struct mon_risk_config *config);

enum mon_severity mon_risk_severity_for_score(const struct mon_risk_config *config, unsigned score);

/*
 * Scores `count` signals (at most MON_CORR_MAX_HIT_SIGNALS are considered) as
 * of now_ns. `pattern` is the correlation pattern that fired, or NULL for a
 * single-rule finding.
 */
void mon_risk_score(const struct mon_risk_config *config, const struct mon_signal *signals,
                    size_t count, mon_u64 now_ns, const struct mon_corr_pattern *pattern,
                    struct mon_risk_result *result);

#endif
