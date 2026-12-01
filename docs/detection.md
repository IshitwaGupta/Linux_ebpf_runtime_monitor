# Detection policy

The daemon loads YAML rules before BPF attachment. The Bash CLI accepts an optional detector policy with `bin/monitor start --scope all --config PATH --log-dir DIR`. `--check-object --config PATH` validates the detector policy and BPF object offline. `--rules-dir PATH` selects a rule directory or single YAML rule file.

Omitted settings keep the defaults below. Durations are in nanoseconds.

```yaml
detector:
  process_window_capacity: 4096
  correlation_window_ns: 30000000000
  alert_cooldown_ns: 10000000000
  threshold_low: 10
  threshold_medium: 25
  threshold_high: 50
  threshold_critical: 80
  per_rule_cap: 100
  ancestry_bonus: 15
  correlation_min_rule_severity: HIGH
  deduplicate_exec_pairs: true
```

Thresholds must be positive and strictly increasing. A finding below `threshold_low` produces no alert. Otherwise the highest reached threshold sets severity. Rule labels default to 10, 25, 50 and 80 points for LOW through CRITICAL. An optional positive rule `weight` overrides those points. `per_rule_cap` limits its contribution. An optional rule `correlation_window_ns` can shorten that stage's global window.

Each process generation retains up to 24 matched events and four per rule. An event credits its strongest matched rule in the aggregate. Each distinct rule contributes once while in the window. Qualifying single-rule findings still produce individual alerts. Cooldown applies by process generation and rule, or by correlation severity with immediate escalation. Zero cooldown permits immediate repeats within delivery capacity. An exact untruncated exec attempt followed by a matched success on the same thread within one second shares one aggregate contribution.

A correlated finding requires a rule-matched successful exec, followed by a matched file-open attempt and then a matched connect attempt. At least one stage must reach the configured minimum declared rule severity. A verified fork can link the parent's activity before child start to a later child connection. Missing generations, numeric PPIDs alone, unrelated processes, reused PIDs and expired evidence cannot complete a sequence. Delayed evidence can complete a same-process sequence when capture times prove the order. An ancestry sequence is evaluated on child connections. A leader-exit observation alone does not prove the entire thread group exited.

The correlated score includes the sequence's distinct rule contributions, any remaining eligible subject contributions at connection time and the configured ancestry bonus. It prioritizes investigation. File and connect attempts retain unknown outcomes.

## Tag-driven behavioral patterns

Enabled YAML rules supply the tags below. Each stage requires a separate event with a strictly later capture timestamp than the previous stage. Prefix stages can come from the subject generation or its verified direct parent before the child started. Same-process sequences can complete on delayed delivery. Parent–child sequences are evaluated when the child's terminal event arrives.

| Pattern | Ordered rule tags and event types | Bonus |
| --- | --- | --- |
| `CORR_001` | `exec-from-temp` execution → `sensitive-data` file open → `unusual-endpoint` or `local-connection` connect | 30 |
| `CORR_002` | `exec-from-temp` execution → `shell` execution | 20 |
| `CORR_003` | `sensitive-data` file open → `credentials` request | 25 |
| `CORR_004` | `sensitive-data` file open → `unusual-endpoint` or `local-connection` connect | 25 |

The maximum span is 60 seconds, shortened by the global correlation window and applicable rule overrides. The shipped configuration allows 30 seconds. The same minimum stage severity applies to all sequences. `NETWORK_002`, which supplies `local-connection`, remains disabled by default.

Named patterns score their distinct stage rules, the configured ancestry bonus when applicable, 5 points for each additional telemetry category in the sequence, and the pattern bonus. The score is capped at 100 points or the configured CRITICAL threshold, whichever is higher. Each awarded contribution links to evidence, and contributions reduced by the ceiling carry a cap marker. Named patterns use the same configured thresholds as individual findings and the generic sequence.

For a matching connection, the detector prefers `CORR_001`, then the generic exec/file/network sequence, then `CORR_004`. Only one correlated finding can be emitted for a terminal observation. Cooldown is tracked by process generation and terminal event type, with immediate escalation for a higher severity finding on a new terminal observation. Individual YAML findings retain their existing cooldown.

Use `path_exact` for an absolute file or execution path that must match the entire observed string. It accepts one path or a list of alternatives. Missing and truncated paths cannot satisfy it. Matching uses the captured path and does not resolve links or relative paths.

Managed dashboards receive a read-only descriptor for the daemon's current ranking. It refreshes every 500 milliseconds and carries up to 64 active, scored process generations ordered by their current assessment. Each assessment includes its score factors and evidence IDs. An unexpired correlation can raise a generation's rolling rule score. The dashboard polls every second by default and joins evidence to the current run. A dashboard opened on historical logs has no live ranking. The `image_exact` predicate matches a complete, known process image in the enriched event and lets the academic policy scope its file and network rules to the bundled workload.

## Alerts and verification

Alerts preserve the existing run and alert IDs and evidence join keys. Optional fields include `trigger_event_id`, `correlation`, `correlation_pattern`, `ancestor`, and `score_factors` with event ID, points, cap status and reason. Security Rules uses the daemon's startup snapshot to show named patterns and stages that have enabled rules. Threat Investigation uses the logged pattern, process relationship, evidence links and score factors. A correlated alert can carry the same boot-scoped containment identity used by the administrator CLI when its triggering generation can be verified. [Alert JSONL](logging.md#structured-alert-records) · [Containment](containment.md)

```bash
cmake -S . -B build/detection-native
cmake --build build/detection-native -j4
ctest --test-dir build/detection-native --output-on-failure
cmake -S . -B build/detection-release -DCMAKE_BUILD_TYPE=Release
cmake --build build/detection-release -j4
ctest --test-dir build/detection-release --output-on-failure
valgrind --leak-check=full --show-leak-kinds=all --errors-for-leak-kinds=all \
  --error-exitcode=99 build/detection-native/test_detector
```

The pipeline fixture feeds synthetic kernel records, checks JSONL and dashboard evidence joins, and verifies containment identity using its own live pidfd and procfs start tick. Live BPF attachment and host overhead require a separate authorized run.

## Integration from Japtej's `bbbb540`

The source was `NEW_DETECTION/` at `origin/Japtej` commit `bbbb540`, reviewed against `Ishitwa` baseline `ccade18`.

| Source in `NEW_DETECTION/` | Integrated on `Ishitwa` |
| --- | --- |
| `detection/rule_engine.c` | Ported `path_exact` to the existing libyaml loader and matcher. Retained the existing YAML grammar, network CIDR and rate policies, and parent and UID predicates. The custom YAML parser, `path_contains`, `image_prefix`, UID alias, `requested_id`, `open_for_write`, and IPv4-mapped destination normalization were outside the port. |
| `rules/process_rules.yaml` | Added the `exec-from-temp` tag to the existing `PROCESS_001`. Japtej's `PROCESS_001` path conditions and `PROCESS_002` shell conditions already matched the shipped policy, so each rule ID still has one definition. The other tags are supplied by the existing filesystem, network and privilege rules. |
| `detection/correlation_engine.c` | Adapted all four built-in patterns and the full-chain precedence rule into one matcher over the existing bounded uthash process windows. Every cross-process prefix requires a verified direct parent and pre-fork activity. Japtej's deeper lineage walk, relaxed timestamp ordering and separate signal store were outside the port. |
| `detection/risk_scorer.c` | Adapted named pattern bonuses, category diversity and the 100-point default ceiling. The detector retains configurable rule weights, per-rule caps, thresholds and ancestry scoring. The generic guided demo keeps its 85-point result. Decay, repeat bonuses and severity floors were outside the port. |
| `detection/alert_manager.c`, `detection/detection.c`, `src/event_processor.c` | Adapted duplicate suppression at the existing detector and dispatcher boundaries. The existing event processor, dispatcher, loggers and run-scoped IDs handle all findings. The branch's sink registry, update rows, alternate JSON format and consumer callback were outside the port. Alert JSONL version 1 has one additive field, `correlation_pattern`. The BPF event wire ABI and event JSONL are unchanged. |
| `tests/unit_tests/test_detection_pipeline.c` | Adapted its benign activity, temporary execution and shell-child chain, duplicate suppression, malformed YAML, and persisted evidence checks. Added credential and shorter network patterns, identity and expiry checks, and assertions against the dashboard policy snapshot and reader. All credential and sensitive-path inputs in the new suite are synthetic. |

### Integration verification

The default and Release builds each passed all 32 CTests on x86-64 Linux `7.0.0-44-generic`, with GCC 15.2.0, Clang 21.1.8, CMake 4.2.3, bpftool 7.7.0, libbpf 1.6.3, libyaml 0.2.5 and json-c 0.18. The managed dashboard fixture required unprivileged IPv4 loopback access. The BPF compile wrapper passed both offline ELF checks. The test `live_yaml_detection` feeds synthetic wire records despite its name. The standalone benign workload scripts completed without an attached monitor.

Valgrind 3.26.0 reported zero errors and zero bytes in use at exit for `test_rule_engine`, `test_detector` and `test_live_detection --patterns` using the full leak checks above. Give the pipeline fixture a private directory with mode 0700.

```bash
/usr/bin/time -f 'Wall=%e s User=%U s System=%S s MaxRSS=%M KiB' \
  ctest --test-dir build/japtej-integration-release \
  --repeat until-fail:50 -R '^japtej_detection_patterns$'
```

The 12-record synthetic end-to-end fixture passed all 50 runs in 3.02 seconds wall time, with 24,308 KiB maximum RSS for the timed command. This includes subprocess startup, JSONL writes and the dashboard reader. Live kernel attachment, host overhead and latency were outside this integration run.
