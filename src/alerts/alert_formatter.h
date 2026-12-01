#ifndef MON_ALERT_FORMATTER_H
#define MON_ALERT_FORMATTER_H

#include <stdio.h>

#include "alert_types.h"

/* Writes one terminal line. Returns zero or a negative errno. Caller owns the stream. */
int mon_alert_print(FILE *stream, const struct mon_dispatched_alert *alert);

#endif
