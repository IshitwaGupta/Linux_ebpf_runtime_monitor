#ifndef MON_EVENT_DECODER_H
#define MON_EVENT_DECODER_H

#include <stddef.h>

#include "shared/event.h"

struct mon_decoded_event {
    struct mon_event_header header;
    union {
        struct mon_process_exec_event exec;
        struct mon_process_exec_attempt_event exec_attempt;
        struct mon_process_fork_event fork;
        struct mon_process_exit_event exit;
        struct mon_file_open_event file;
        struct mon_net_connect_event net;
        struct mon_cred_change_event credential;
    } wire;
};

enum mon_decode_status {
    MON_DECODE_OK,
    MON_DECODE_SIZE,
    MON_DECODE_VERSION,
    MON_DECODE_TYPE,
    MON_DECODE_PAYLOAD,
    MON_DECODE_STATUS_COUNT,
};

/* The decoded value owns its bytes and is usable only on MON_DECODE_OK. */
enum mon_decode_status mon_decode_event(const void *data, size_t size,
                                        struct mon_decoded_event *event);
const char *mon_event_name(mon_u16 event_type);
const char *mon_decode_status_name(enum mon_decode_status status);
const char *mon_credential_name(mon_u32 operation);

#endif /* MON_EVENT_DECODER_H */
