#ifndef MON_LIVE_RISK_H
#define MON_LIVE_RISK_H

#include "prototype_output.h"

int mon_live_risk_descriptor(void);
int mon_live_risk_publish(int fd, const struct mon_prototype_output *output, mon_u64 now);

#endif
