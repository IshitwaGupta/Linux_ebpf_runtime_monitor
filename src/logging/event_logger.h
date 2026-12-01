#ifndef MON_LOGGING_EVENT_LOGGER_H
#define MON_LOGGING_EVENT_LOGGER_H

#include "jsonl_writer.h"

struct mon_enriched_event;

#define MON_EVENT_JSON_SCHEMA_VERSION 1u

/* Accepts a decoder-validated event snapshot from the processor. Use the same
 * nonzero run ID as the alert manager. Initialize *out to NULL and destroy the
 * returned record with mon_json_record_destroy. Returns zero or negative errno. */
int mon_event_to_json(struct mon_json_record **out, uint64_t run_id,
                      const struct mon_enriched_event *event);
int mon_log_structured_event(struct mon_log_outputs *outputs, uint64_t run_id,
                              const struct mon_enriched_event *event);

#endif
