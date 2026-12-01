#ifndef MON_RULES_H
#define MON_RULES_H

#include <stdbool.h>
#include <stddef.h>

#include "monitor/event_processor.h"

/* Bounded sizes for deterministic rule storage and validation diagnostics. */
#define MON_RULE_ID_MAX          64
#define MON_RULE_NAME_MAX        128
#define MON_RULE_DESC_MAX        256
#define MON_RULE_TAG_MAX         48
#define MON_RULE_MAX_TAGS        16
#define MON_RULE_MAX_VALUES      32
#define MON_RULE_ERROR_MSG_MAX   256
#define MON_RULE_ERROR_PATH_MAX  256

/* Severity tiers ordered from lowest to highest impact. */
enum mon_severity {
    MON_SEVERITY_LOW = 0,
    MON_SEVERITY_MEDIUM = 1,
    MON_SEVERITY_HIGH = 2,
    MON_SEVERITY_CRITICAL = 3,
    MON_SEVERITY_COUNT,
};

/* How multiple populated condition clauses inside one rule combine. */
enum mon_rule_match_mode {
    MON_RULE_MATCH_ALL = 0, /* Every populated condition clause must match (AND). */
    MON_RULE_MATCH_ANY = 1, /* Any populated condition clause may match (OR). */
};

/* Bitmask of populated condition clauses in struct mon_rule_conditions. */
enum mon_rule_condition_flag {
    MON_RULE_COND_PATH_PREFIX        = 1u << 0,
    MON_RULE_COND_COMM               = 1u << 1,
    MON_RULE_COND_DST_PORT           = 1u << 2,
    MON_RULE_COND_DST_ADDR           = 1u << 3,
    MON_RULE_COND_CRED_OP            = 1u << 4,
    MON_RULE_COND_PARENT_COMM        = 1u << 5,
    MON_RULE_COND_PARENT_PATH_PREFIX = 1u << 6,
    MON_RULE_COND_TARGET_UID         = 1u << 7,
    MON_RULE_COND_NET_RATE           = 1u << 8,
    MON_RULE_COND_PATH_EXACT         = 1u << 9,
    MON_RULE_COND_IMAGE_EXACT        = 1u << 10,
};

/* Network-order IPv4/IPv6 address or CIDR match target. */
struct mon_rule_addr {
    mon_u16 family;    /* MON_AF_INET or MON_AF_INET6 */
    mon_u8 prefix_len; /* 0..32 for IPv4, 0..128 for IPv6 (32/128 = exact host) */
    mon_u8 _pad0;
    mon_u8 addr[16];   /* Network-order bytes (IPv4 in bytes 0..3) */
};

/* Parsed rule match clauses derived from YAML rule files in rules/. */
struct mon_rule_conditions {
    mon_u32 present_mask; /* Bitwise OR of enum mon_rule_condition_flag */

    char path_prefixes[MON_RULE_MAX_VALUES][MON_MAX_PATH_LEN];
    size_t path_prefix_count;

    char exact_paths[MON_RULE_MAX_VALUES][MON_MAX_PATH_LEN];
    size_t exact_path_count;

    char exact_images[MON_RULE_MAX_VALUES][MON_MAX_PATH_LEN];
    size_t exact_image_count;

    char comms[MON_RULE_MAX_VALUES][MON_TASK_COMM_LEN];
    size_t comm_count;

    mon_u16 destination_ports[MON_RULE_MAX_VALUES];
    size_t destination_port_count;

    struct mon_rule_addr destination_addrs[MON_RULE_MAX_VALUES];
    size_t destination_addr_count;

    mon_u32 cred_operations[MON_RULE_MAX_VALUES]; /* MON_CRED_OP_* */
    size_t cred_operation_count;

    char parent_comms[MON_RULE_MAX_VALUES][MON_TASK_COMM_LEN];
    size_t parent_comm_count;

    char parent_path_prefixes[MON_RULE_MAX_VALUES][MON_MAX_PATH_LEN];
    size_t parent_path_prefix_count;

    mon_u32 target_uids[MON_RULE_MAX_VALUES];
    size_t target_uid_count;

    /* Per-process connect attempts required in the configured rolling window. */
    mon_u32 connection_attempt_limit;
    mon_u64 connection_window_ns;
    bool connection_exclude_loopback;
};

struct mon_rule {
    char id[MON_RULE_ID_MAX];
    char name[MON_RULE_NAME_MAX];
    char description[MON_RULE_DESC_MAX];
    enum mon_event_type event_type;
    enum mon_severity severity;
    enum mon_rule_match_mode match_mode;
    bool enabled;
    mon_u32 weight;                /* Score contribution per match (0 = derive from severity). */
    mon_u64 correlation_window_ns; /* Optional ancestry/sequence window (0 = stateless/default). */
    struct mon_rule_conditions conditions;
    char tags[MON_RULE_MAX_TAGS][MON_RULE_TAG_MAX];
    size_t tag_count;
};

struct mon_rule_set {
    struct mon_rule *rules;
    size_t count;
    size_t capacity;
};

struct mon_rule_error {
    char path[MON_RULE_ERROR_PATH_MAX];
    size_t line;
    size_t column;
    char message[MON_RULE_ERROR_MSG_MAX];
};

/* Lifecycle and YAML loading/validation (uses libyaml in implementation). */
struct mon_rule_set *mon_rule_set_create(void);
void mon_rule_set_destroy(struct mon_rule_set *set);

/* Load and validate rules from a single YAML file or all .yaml/.yml files in a directory.
 * Returns 0 on success, -1 on I/O, parse, or schema validation failure (populating err if non-NULL). */
int mon_rule_set_load_file(struct mon_rule_set *set, const char *path, struct mon_rule_error *err);
int mon_rule_set_load_dir(struct mon_rule_set *set, const char *dir_path, struct mon_rule_error *err);
int mon_rule_set_validate(const struct mon_rule_set *set, struct mon_rule_error *err);

const struct mon_rule *mon_rule_find_by_id(const struct mon_rule_set *set, const char *id);

/* Evaluate all configured stateless clauses (the connection_attempts clause is ignored).
 * Stateful connection_attempts rules are evaluated by monitor/rule_engine.h, which
 * owns their bounded time-window state. */
bool mon_rule_matches_event(const struct mon_rule *rule,
                            const struct mon_enriched_event *event,
                            const struct mon_process_snapshot *parent_snapshot);

/* Canonical string <-> enum helpers for YAML parsing and alert formatting. */
const char *mon_severity_name(enum mon_severity severity);
bool mon_severity_from_string(const char *text, enum mon_severity *severity);
bool mon_event_type_from_name(const char *name, enum mon_event_type *event_type);
bool mon_credential_op_from_name(const char *name, mon_u32 *operation);

#endif /* MON_RULES_H */
