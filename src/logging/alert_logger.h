#ifndef MON_LOGGING_ALERT_LOGGER_H
#define MON_LOGGING_ALERT_LOGGER_H

#include "alert_types.h"
#include "jsonl_writer.h"

#define MON_ALERT_JSON_SCHEMA_VERSION 1u

/* Initialize *out to NULL. The caller owns the record on success. */
int mon_alert_to_json(struct mon_json_record **out, const struct mon_dispatched_alert *alert);
/* Append an emitted alert. Call only for MON_ALERT_EMITTED submissions. */
int mon_log_structured_alert(struct mon_log_outputs *outputs, const struct mon_dispatched_alert *alert);

#endif
