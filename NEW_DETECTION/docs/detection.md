# Detection pipeline and how to consume it

Flow: `event_processor` (enriched event) -> `mon_detection_process()` -> rule_engine -> correlation_engine -> risk_scorer -> alert_manager -> sinks.

## Wiring in main.c (3 lines + sinks)
```c
#include "detection/detection.h"
struct mon_detection_config dc; mon_detection_config_default(&dc);
dc.rules_path = "rules";                       /* dir of *.yaml or one file */
char err[256];
struct mon_detection *det = mon_detection_create(&dc, err, sizeof err);   /* NULL -> print err, exit */
mon_detection_attach(det, collector.processor);                           /* after the processor is created */
mon_alert_manager_add_jsonl_sink(mon_detection_alerts(det), alert_log_file, MON_SEVERITY_LOW);
/* in collect_until_stopped(), next to mon_event_processor_advance(): */
mon_detection_advance(det, now_ns);
/* at shutdown, before destroying the processor: */
mon_detection_flush(det); mon_detection_report(det, stderr);
mon_detection_detach(det, collector.processor); mon_detection_destroy(det);
```
Link `runtime-monitor` against `monitor_detection` (done in CMakeLists.txt).
File/network/privilege rules only see events with `--scope all`; default `--scope process` only feeds process rules.

## Output / TUI
Alerts leave only through sinks. For a TUI:
1. Simplest: daemon writes JSON Lines (`--alert-log alerts.jsonl`, schema `mon.alert.v1`); the TUI tails the file.
2. In-process: `mon_alert_manager_add_sink(mgr, fn, ctx, min_sev)` gets a `struct mon_alert` per alert/update.
Daemon needs root; run the TUI unprivileged, reading the log. A web frontend uses the same JSONL.
