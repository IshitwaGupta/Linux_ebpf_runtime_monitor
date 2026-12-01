#ifndef MON_PROCESS_IDENTITY_H
#define MON_PROCESS_IDENTITY_H

#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#define MON_BOOT_ID_BYTES 37

struct mon_process_identity {
    pid_t pid;
    uint64_t start_ticks;
    char boot_id[MON_BOOT_ID_BYTES];
};

struct mon_process_handle {
    int pidfd;
    int procfd;
};

struct mon_process_clock_anchor {
    uint64_t monotonic_ns;
    uint64_t boottime_ns;
};

int mon_containment_host_context(char boot_id[MON_BOOT_ID_BYTES]);
int mon_containment_admin_context(char boot_id[MON_BOOT_ID_BYTES]);
int mon_process_clock_anchor(struct mon_process_clock_anchor *anchor);
int mon_process_capture(pid_t pid, uint64_t start_ns, uint64_t event_ns,
                        const struct mon_process_clock_anchor *anchor, const char *boot_id,
                        struct mon_process_identity *out);
int mon_process_open(pid_t pid, struct mon_process_handle *handle);
void mon_process_close(struct mon_process_handle *handle);
int mon_process_verify(const struct mon_process_handle *handle,
                       uint64_t start_ticks, bool check_policy, char *state, const char **check);
int mon_process_check_target(pid_t pid, const char **check);
int mon_process_signal(const struct mon_process_handle *handle, int signal_number);

#endif
