#ifndef MON_ALERT_MANAGER_H
#define MON_ALERT_MANAGER_H

#include "alert_types.h"

struct mon_alert_manager;

#define MON_ALERT_DEFAULT_CAPACITY 256u
#define MON_ALERT_MAX_CAPACITY 4096u
#define MON_ALERT_DEFAULT_WINDOW_NS UINT64_C(10000000000)

struct mon_alert_manager_config {
    uint64_t run_id; /* Nonzero and unique across runs sharing a log. */
    uint64_t window_ns;
    size_t capacity;
};

enum mon_alert_result {
    MON_ALERT_EMITTED = 0,
    MON_ALERT_SUPPRESSED_DUPLICATE,
    MON_ALERT_THROTTLED_CAPACITY,
};

/* Initialize *out to NULL. Calls return zero, a suppression result, or negative errno.
 * Calls on a manager must be serialized. */
int mon_alert_manager_create(struct mon_alert_manager **out, struct mon_alert_manager_config config);
void mon_alert_manager_destroy(struct mon_alert_manager **manager);

/* Supply nondecreasing CLOCK_MONOTONIC receipt times. Only EMITTED writes *out.
 * The output is caller-owned and contains no pointers into the input or manager. */
int mon_alert_manager_submit(struct mon_alert_manager *manager,
                             const struct mon_alert_details *details,
                             uint64_t now_monotonic_ns, struct mon_dispatched_alert *out);

#endif
