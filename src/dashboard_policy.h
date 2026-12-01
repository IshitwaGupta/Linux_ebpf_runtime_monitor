#ifndef MON_DASHBOARD_POLICY_H
#define MON_DASHBOARD_POLICY_H

#include <stdint.h>
#include "monitor/detector.h"

void mon_dashboard_policy_publish(const struct mon_rule_set *rules,
                                  const struct mon_detector_config *config, uint64_t run_id);

#endif
