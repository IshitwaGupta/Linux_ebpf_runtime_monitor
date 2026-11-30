#ifndef MON_TERMINAL_H
#define MON_TERMINAL_H

#include <stdio.h>

#include "event_decoder.h"

struct mon_enriched_event;

int mon_print_event(FILE *stream, const struct mon_decoded_event *event);
int mon_print_process_context(FILE *stream, const struct mon_enriched_event *event);

#endif
