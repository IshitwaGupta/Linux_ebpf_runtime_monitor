#ifndef MON_RULE_ENGINE_H
#define MON_RULE_ENGINE_H

/*
 * rule_engine - loads YAML rules, validates them strictly and matches one
 * normalised event at a time.
 *
 * YAML: a deliberately small subset (block mappings, block sequences, flow
 * lists of scalars, quoted/plain scalars, # comments). Anything else is an
 * error with a file:line message, never silently skipped. Unknown rule keys,
 * unknown condition operators, operators that do not apply to the rule's
 * event_type and malformed values are all load errors.
 *
 * Condition semantics: every condition in a rule must match (AND). The values
 * listed under one condition are alternatives (OR). A condition whose event
 * field is unavailable (flag not set by the kernel side, truncated path for an
 * exact match, ...) does not match: missing data never produces an alert.
 *
 * Supported conditions and the event types they apply to:
 *   path_prefix / path_exact / path_contains  PROCESS_EXEC, PROCESS_EXEC_ATTEMPT, FILE_OPEN
 *   comm                                      any (task name, max 15 chars)
 *   image_prefix                              any (executable of the acting process)
 *   uid                                       any (real uid)
 *   destination_port / destination_address    NETWORK_CONNECT (address: IP or CIDR)
 *   operation / requested_id                  CREDENTIAL_CHANGE
 *   open_for_write                            FILE_OPEN (true | false)
 *
 * Paths are compared exactly as the process passed them: not canonicalised,
 * not resolved against dirfd/cwd. "/etc/../etc/shadow" will not match
 * "/etc/shadow". Absolute prefixes only for path_prefix/path_exact.
 *
 * Single-threaded. After loading, the engine is read-only.
 */

#include "detection/detection_types.h"

#define MON_RULE_MAX_RULES       512
#define MON_RULE_MAX_VALUES      64
#define MON_RULE_MAX_STRING      (MON_MAX_PATH_LEN - 1)
#define MON_RULE_MAX_FILE_BYTES  (1024 * 1024)

enum mon_cond_op {
    MON_COND_PATH_PREFIX,
    MON_COND_PATH_EXACT,
    MON_COND_PATH_CONTAINS,
    MON_COND_COMM,
    MON_COND_IMAGE_PREFIX,
    MON_COND_UID,
    MON_COND_DEST_PORT,
    MON_COND_DEST_ADDRESS,
    MON_COND_OPERATION,
    MON_COND_REQUESTED_ID,
    MON_COND_OPEN_FOR_WRITE,
    MON_COND_COUNT,
};

struct mon_addr_match {
    mon_u8 family;      /* MON_AF_INET or MON_AF_INET6 */
    mon_u8 prefix_bits; /* full length when no /N was given */
    mon_u8 bytes[16];   /* network order */
};

struct mon_condition {
    enum mon_cond_op op;
    char **strings;     size_t string_count;
    mon_u32 *numbers;   size_t number_count; /* ports, ids, uids, operation codes */
    struct mon_addr_match *addresses; size_t address_count;
    bool flag;          /* open_for_write */
};

struct mon_rule {
    char id[MON_RULE_ID_MAX];
    char name[MON_RULE_NAME_MAX];
    char description[MON_RULE_DESC_MAX];
    mon_u16 event_type; /* enum mon_event_type */
    enum mon_severity severity;
    bool enabled;
    struct mon_condition *conditions;
    size_t condition_count;
    char tags[MON_RULE_MAX_TAGS][MON_TAG_MAX];
    size_t tag_count;
};

struct mon_rule_match {
    const struct mon_rule *rule; /* owned by the engine */
};

struct mon_rule_engine;

struct mon_rule_engine *mon_rule_engine_create(void);
void mon_rule_engine_destroy(struct mon_rule_engine *engine);

/*
 * Loaders return 0 on success and -1 on error with a "source:line: message"
 * text in `error` (may be NULL). load_buffer/load_file are all-or-nothing: on
 * error the engine is unchanged. load_path accepts a file, or a directory whose
 * *.yaml / *.yml files are loaded in name order; if one file of a directory
 * fails, discard the engine. Rule IDs must be unique across everything loaded.
 */
int mon_rule_engine_load_buffer(struct mon_rule_engine *engine, const char *source_name,
                                const char *text, size_t length, char *error, size_t error_len);
int mon_rule_engine_load_file(struct mon_rule_engine *engine, const char *path,
                              char *error, size_t error_len);
int mon_rule_engine_load_path(struct mon_rule_engine *engine, const char *path,
                              char *error, size_t error_len);

size_t mon_rule_engine_rule_count(const struct mon_rule_engine *engine);
size_t mon_rule_engine_enabled_count(const struct mon_rule_engine *engine);
const struct mon_rule *mon_rule_engine_rule_at(const struct mon_rule_engine *engine, size_t index);
const struct mon_rule *mon_rule_engine_find(const struct mon_rule_engine *engine, const char *id);

/*
 * Evaluates every enabled rule for the event's type. Writes up to `capacity`
 * matches to `out` and returns the TOTAL number of matches, which can exceed
 * capacity; clamp before indexing.
 */
size_t mon_rule_engine_evaluate(const struct mon_rule_engine *engine,
                                const struct mon_enriched_event *event,
                                struct mon_rule_match *out, size_t capacity);

/*
 * One-line, terminal-safe description of an event for evidence and alerts
 * (non-printable bytes are written as \xNN). Always NUL-terminated.
 */
void mon_event_summary(const struct mon_enriched_event *event, char *out, size_t out_len);

/* Maps the YAML event_type name (e.g. "FILE_OPEN") to an event ID. 0 if unknown. */
mon_u16 mon_event_type_from_name(const char *name);

#endif
