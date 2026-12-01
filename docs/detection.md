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

## Alerts and verification

Alerts preserve the existing run and alert IDs and evidence join keys. Optional fields include `trigger_event_id`, `correlation`, `ancestor`, and `score_factors` with event ID, points, cap status and reason. The dashboard shows the correlation type and exposes score factors in alert details. A correlated alert can carry the same boot-scoped containment identity used by the administrator CLI when its triggering generation can be verified. [Alert JSONL](logging.md#structured-alert-records) · [Containment](containment.md)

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
