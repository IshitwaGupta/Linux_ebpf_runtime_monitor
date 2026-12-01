#ifndef MON_DETECTION_TYPES_H
#define MON_DETECTION_TYPES_H

/*
 * detection_types.h - types shared by the four detection modules.
 *
 * Header-only on purpose: rule_engine, correlation_engine, risk_scorer and
 * alert_manager all need the same severity, category, evidence and signal
 * definitions, and none of them should have to include another module just to
 * get a type.
 *
 * Detection consumes struct mon_enriched_event (normalised, never raw ring
 * buffer bytes) and never depends on libbpf.
 */

#include <stdbool.h>
#include <stddef.h>

#include "event_processor.h"

#define MON_RULE_ID_MAX     32
#define MON_RULE_NAME_MAX   64
#define MON_RULE_DESC_MAX   160
#define MON_TAG_MAX         32
#define MON_RULE_MAX_TAGS   8
#define MON_SUMMARY_MAX     160

struct mon_rule; /* defined in rule_engine.h */

enum mon_severity {
    MON_SEVERITY_NONE = 0,
    MON_SEVERITY_LOW = 1,
    MON_SEVERITY_MEDIUM = 2,
    MON_SEVERITY_HIGH = 3,
    MON_SEVERITY_CRITICAL = 4,
    MON_SEVERITY_COUNT = 5,
};

enum mon_category {
    MON_CATEGORY_PROCESS,
    MON_CATEGORY_FILESYSTEM,
    MON_CATEGORY_NETWORK,
    MON_CATEGORY_PRIVILEGE,
    MON_CATEGORY_COUNT,
};

static inline const char *mon_severity_name(enum mon_severity severity)
{
    switch (severity) {
    case MON_SEVERITY_LOW: return "LOW";
    case MON_SEVERITY_MEDIUM: return "MEDIUM";
    case MON_SEVERITY_HIGH: return "HIGH";
    case MON_SEVERITY_CRITICAL: return "CRITICAL";
    default: return "NONE";
    }
}

static inline const char *mon_category_name(enum mon_category category)
{
    switch (category) {
    case MON_CATEGORY_PROCESS: return "process";
    case MON_CATEGORY_FILESYSTEM: return "filesystem";
    case MON_CATEGORY_NETWORK: return "network";
    case MON_CATEGORY_PRIVILEGE: return "privilege";
    default: return "unknown";
    }
}

static inline enum mon_category mon_category_for_event_type(mon_u16 event_type)
{
    switch (event_type) {
    case MON_EVENT_FILE_OPEN: return MON_CATEGORY_FILESYSTEM;
    case MON_EVENT_NET_CONNECT: return MON_CATEGORY_NETWORK;
    case MON_EVENT_CRED_CHANGE: return MON_CATEGORY_PRIVILEGE;
    default: return MON_CATEGORY_PROCESS;
    }
}

/*
 * A reference to one observed event. event_id is the event processor's
 * arrival-order ID and can expire from the bounded history, so the summary is
 * a self-contained copy that an alert can always show.
 */
struct mon_evidence {
    mon_event_id event_id;
    mon_u64 timestamp_ns; /* kernel CLOCK_MONOTONIC */
    mon_u16 event_type;
    char summary[MON_SUMMARY_MAX];
};

/*
 * One distinct detection signal: "rule R fired for process P". Repeats of the
 * same rule for the same process raise `count`; they are not new signals, which
 * is how the scorer avoids counting the same underlying evidence twice.
 * `rule` points into the rule engine and is valid until it is destroyed.
 */
struct mon_signal {
    const struct mon_rule *rule;
    struct mon_process_id process;
    mon_u32 count;
    mon_u64 first_ns;
    mon_u64 last_ns;
    mon_event_id last_event_id;
    struct mon_evidence first;
};

/*
 * Resolves a process's parent. Detection does not keep its own process tree
 * (the process tracker owns that); it asks through this callback. Returns false
 * when the parent is unknown.
 */
typedef bool (*mon_parent_fn)(void *context, struct mon_process_id child,
                              struct mon_process_id *parent);

#endif
