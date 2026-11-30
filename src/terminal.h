#ifndef MON_TERMINAL_H
#define MON_TERMINAL_H

#include <stdio.h>

#include "event_decoder.h"

int mon_print_event(FILE *stream, const struct mon_decoded_event *event);

#endif
