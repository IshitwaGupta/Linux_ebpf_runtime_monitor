#ifndef MON_LOGGER_ADAPTER_H
#define MON_LOGGER_ADAPTER_H

#include <stdint.h>

#include "monitor/logger.h"

struct mon_dispatched_alert;

/* Provisional entry points for the run-ID and dispatched-alert contracts.
 * The output pointer must start NULL. Paths must use trusted private directories. */
int mon_logger_open_for_run(struct mon_logger **out, const struct mon_logger_config *config, uint64_t run_id);
int mon_logger_log_dispatched_alert(struct mon_logger *logger, const struct mon_dispatched_alert *alert);

#endif
