#ifndef MON_TERMINAL_H
#define MON_TERMINAL_H

#include <stdio.h>

#include "monitor/event_decoder.h"

struct mon_enriched_event;
struct mon_alert;
struct mon_dispatched_alert;

int mon_print_event(FILE *stream, const struct mon_decoded_event *event);
int mon_print_process_context(FILE *stream, const struct mon_enriched_event *event);
/* Present the validated, run-scoped alert supplied by the alert manager. */
int mon_alert_print(FILE *stream, const struct mon_dispatched_alert *alert);
/* Older finding-only signature. Use mon_alert_print for runtime alerts. */
int mon_print_alert(FILE *stream, const struct mon_alert *alert);

#endif /* MON_TERMINAL_H */
