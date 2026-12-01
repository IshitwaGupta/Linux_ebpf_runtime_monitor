# Requirements compliance

Final review of the `Ishitwa` prototype against the local `Project Idea.pdf` (proposal) and `ebpf_runtime_security_monitor_architecture_team_plan.pdf` (blueprint). Section numbers refer to those documents. The proposal governs the strict C11 implementation. The blueprint supplies the compatible module boundaries and acceptance criteria. The project brief also authorizes a read-only dashboard and separately approved administrator tools. The monitoring and detection pipeline remains observational.

**Live** refers to native Ubuntu verification. **Offline** refers to compile, object, unit, or controlled integration fixtures without live BPF attachment. **Partial** means evidence is limited to the stated scope. [Final test evidence](TEST_RESULTS.md) · [Historical milestones](implementation_plan.md)

## Core requirements

| ID | Requirement and origin | Status and evidence |
| --- | --- | --- |
| S01 | Strict C11 daemon and tests, proposal §§2, 5–6 | **Verified.** CMake enforces C11 with extensions disabled. Default and Release builds pass the suite. |
| S02 | Bounded restricted-C eBPF, proposal §§1, 4, 6 and blueprint §3 | **Verified live.** Four BPF source modules compile and link. All 13 programs loaded and attached on the tested kernel. |
| S03 | Bash CLI for configuration and live alerts, proposal §§2, 4, 6 and blueprint §§6, 10 | **Verified.** The CLI supports foreground and managed capture, status, shutdown, and event and alert readers. Native unified startup and shutdown passed. [CLI](cli.md) |
| S04 | From-scratch monitor, proposal §§2, 5 | **Verified.** Local capture, decode, tracking, rules, correlation, scoring, logging and presentation implement the pipeline. |
| S05 | Observational runtime, blueprint §§1.2, 3, 11 and project brief | **Verified.** Kernel hooks observe activity. Detection emits alerts. Process, network, and sandbox actions are separately requested and require explicit administrator approval. |
| S06 | Separate telemetry, normalization, detection and presentation, blueprint §§1–2, 5–6 | **Verified live.** The end-to-end fixture passed from eBPF capture through C11 normalization and scoring to persistent JSONL and dashboard delivery. |
| S07 | Linux 5.15+ target and BTF/CO-RE toolchain, proposal §6 and blueprint §9 | **Partial.** Native x86-64 Ubuntu `7.0.0-44-generic` verified. Linux 5.15, other kernels, and AArch64 have no equivalent native result. |
| K01 | Exec attempt and successful image replacement, proposal §§1, 4 and blueprint §§3–4 | **Verified live.** A typed syscall-entry hook filters for native `execve`. A failed exec generated an attempt, and a successful exec generated an attempt and a separate image replacement. Offline tests cover evidence deduplication. |
| K02 | Fork and exit context, blueprint §§3–4 | **Verified for the live fixture.** Parent and child identities were linked, and the child generation persisted through exec and leader exit. Worker-thread and final group-exit coverage is limited. |
| K03 | File open attempts, proposal §§1–2, 4 and blueprint §§3–4 | **Verified for live `openat`.** The raw syscall-entry hook captured a relative fixture path. `openat2` attached; partial-field handling has offline fixtures. |
| K04 | Network connect observation, proposal §§1–2, 4 and blueprint §§3–4 | **Verified for live IPv4.** The loopback address and port matched the fixture. IPv6 decoding and filtering have offline coverage. |
| K05 | Credential activity, blueprint §§1, 3–4 and project brief | **Partial.** All six UID/GID request hooks attached. Live smoke exercised an unchanged-ID `setresuid` request. Offline decoding covers all six operations. |
| K06 | Hook filtering and bounded capture, proposal §§1, 4 and blueprint §§2–3 | **Verified for current scope.** Includes daemon self-filtering, thread-related exclusions, and network address-family filtering. File-open capture is broad; high-volume effects remain unmeasured. |
| K07 | Shared ring buffer and counters, proposal §§1–2 and blueprint §§2–3 | **Verified live.** One collector received all seven event types through the shared ring buffer. Object tests check the linked programs and maps. |
| K08 | Loss, malformed and unsupported record accounting, blueprint §§3, 10 | **Partial.** Two harness captures report zero ring drops, malformed records, and output errors. Kernel submission and collector counts agree. Metadata read failures and unsupported network observations are reported separately. Sustained overload is unmeasured. [Counter totals](TEST_RESULTS.md#observed-counters) |
| A01 | Versioned fixed-layout ABI, blueprint §4 | **Verified offline.** Shared schema 2 headers assert record offsets and sizes in C11 and BPF builds. [Wire ABI](event_schema.md) |
| A02 | Loader lifecycle, blueprint §§2, 5–6 | **Verified for native startup and shutdown.** Required-only fallback and partial-attach rollback were exercised through offline fault injection. Native fault paths remain untested. |
| A03 | Decoder and normalized event interface, blueprint §§2, 4–5 | **Verified.** All seven types decoded live. Fixtures reject invalid sizes, versions, IDs, strings and payloads. |
| A04 | Process enrichment and bounded evidence history, blueprint §§2, 5–6, 11 | **Verified.** Live smoke matches records to enriched history, with persistent evidence keyed by run and event ID. Fixtures exercise eviction and expired references. |
| A05 | Active process tree using uthash, proposal §§1–2, 4–5 and blueprint §§5, 10–11 | **Verified.** Live smoke demonstrated stable fork/exec/exit identity and parent linkage. Offline coverage includes PID reuse, missing context, delayed data and expiry. |
| D01 | Validated YAML rules and policy, blueprint §§5, 10 and project brief | **Verified.** libyaml parses rules and configuration with schema and duplicate validation. The live correlation fixture uses a dedicated YAML rule set. |
| D02 | Five or more initial rule categories, blueprint §10.4 | **Met.** Shipped YAML covers temporary-path execution, shell execution, sensitive and temporary file access, credential requests, and network port, address and attempt-rate policies. Full native category-by-category validation remains open. [Rules](../rules/) |
| D03 | Process-aware temporal correlation, proposal §§1–2, 4 and blueprint §§5, 10 | **Verified.** A native same-process sequence generated a correlated alert. Fixtures cover parent–child correlation, timeouts, reordering, unrelated processes, and ambiguous or reused identities. |
| D04 | Explainable scoring and four severities, proposal §4 and project brief | **Verified.** Live CRITICAL score was 85 with linked evidence. Fixtures cover thresholds, weights, caps, and duplicate suppression. [Detection policy](detection.md) |
| D05 | Real-time alert dispatch, proposal §§2, 4 and blueprint §§5, 10 | **Verified live for delivery.** Alert reached persistent JSONL and dashboard during the capture. End-to-end latency is unmeasured. |
| O01 | Persistent structured event and alert logs, proposal §2 and blueprint §§5, 11 | **Verified live.** Correlated alert and evidence persisted; event stream rolled over automatically at 16 MiB. Fixtures cover escaping, ownership, size caps, and write errors. |
| O02 | Local operational safeguards, blueprint §§1, 11 and project brief | **Met for prototype.** Private logs, bounded active event history, authenticated managed loopback dashboard and explicit administration. Alert retention and containment journal preservation require operation by an administrator. [Logging](logging.md) |
| T01 | Fresh build, offline tests and native load, blueprint §§6, 9–10, 12 | **Verified.** Default and Release passed 31 tests each. The separate native run attached all 13 hooks. |
| T02 | Repeatable harmless integration and negative controls, blueprint §§10, 12 and project brief | **Verified for controlled scenarios.** Native smoke and correlated harness are documented. Offline controls cover nonmatching and expired sequences, false-positive suppression, and approval rejection. Native labeled validation remains open. |
| T03 | Valgrind and memory profiling, proposal §§4, 7 and project brief | **Partial.** Memcheck reported zero errors and leaks in scoped offline fixtures. Full daemon Memcheck and peak heap profiling remain open. |
| T04 | Coverage, loss, latency, detection and overhead measurements, proposal §§3, 7 and blueprint §§10, 12 | **Partial.** Two captured counter summaries and six preliminary workload timings, lifetime-average CPU, and RSS are reported. Reproducible load testing, latency distributions, and labeled detection quality remain open. [Benchmark](TEST_RESULTS.md#preliminary-timing-and-resource-use) |
| T05 | Setup, schema, evidence and reproducible demonstration, blueprint §§6, 9, 12 | **Met for functional scope.** The setup and demo document the commands and expected output. The test report distinguishes observed results from evaluation gaps. |
| G01 | Branch, permissions and repository hygiene, project brief | **Met.** Documentation release uses local `Ishitwa`; reviewed paths exclude private logs, credentials, generated binaries, and PDFs. |
| X01 | Deferred instrumentation and deployment extensions, blueprint §11 | **Deferred.** Additional hooks, comprehensive container identity, ML, persistent database, remote forwarding, and fleet management are outside the verified prototype. The locally requested dashboard is implemented. |

The functional MVP passed on the reference kernel. The blueprint’s full evaluation criteria remain **partially met** because controlled overhead, alert latency, detection quality, and high-load loss measurements are incomplete.

## Optional incident response and administrator tools

The administrator tools are additions to the observational pipeline. [Containment](containment.md) · [Network controls](network-monitoring.md#restriction-controls) · [Sandbox profile](../sandbox/README.md)

| ID | Requirement | Status |
| --- | --- | --- |
| IR01 | Evidence-backed review | **Verified** for the correlated alert, evidence IDs and explanation. |
| IR02–IR03 | Eligible-process containment and stable identity | **Verified.** Approved quarantine and release passed on a disposable process. The CLI uses boot ID, start ticks and pidfd validation, with offline tests for stale PID and policy rejection. |
| IR04–IR05 | Evidence integrity manifests and secure artifact quarantine | **Deferred.** The prototype preserves structured telemetry and action records. It has no evidence hashing or artifact custody workflow. |
| IR06 | Isolated investigation environment | **Partial.** The native sandbox passed its bundled isolation, CPU and wall-clock profiles. It is a fixed benign-fixture runner. General artifact analysis remains deferred. |
| IR07 | Administrator disposition | **Verified for native stop and release.** The supported termination command is covered by disposable-process tests. The final native report covers quarantine and release. |
| IR08 | Persistent incident and action records | **Partial.** Alerts and action journals are persisted and viewable. There is no separate case-management workflow. |
| IR09–IR10 | Protected processes and explicit approvals | **Verified.** Eligibility checks protect critical or uncertain targets. Mutating process, network and sandbox commands require deliberate approval. |
| Admin network controls | Destination-based restriction and rollback | **Verified live.** A restriction blocked the test connection. Removing it restored connectivity. |

## Known limitations

- **Telemetry scope.** Syscall-entry file, connect and credential records report attempts with unknown outcomes. File paths may be relative, truncated or unavailable, and coverage excludes legacy `open`. The exec-attempt hook covers native `execve`. Leader exit is advisory for a multithreaded group. Six credential hooks do not establish committed credential changes.
- **Detection scope.** Rules are policy indicators. Routine shell, temporary-file, and network activity may match. Missing generations or evidence can prevent correlation. Live precision and recall remain unmeasured.
- **Evidence and retention.** Only the active and one archived event segment are kept automatically. Alerts have a separate 16 MiB cap and manual retention. The containment journal has no automatic rotation. Preserve it while any hold is active or uncertain. Older evidence and alert metadata can be unavailable in the dashboard.
- **Containment and networking.** A signal acknowledgment does not prove the process's present state. Use the identity-checked CLI status. Process containment does not cover descendants or existing independent network flows. Network restrictions match destinations and optional protocol/port across local processes.
- **Sandbox.** The runner supports bundled fixtures and depends on the required namespace and mount features. Limits include per-process resources and a mapped-UID process limit. The cgroup namespace isolates visibility without imposing aggregate cgroup resource limits.
- **Compatibility and evaluation.** Equivalent native coverage on other kernels or architectures, live loader fault paths, sustained-pressure loss, latency, full daemon memory profiling, and reproducible benchmark results remain open.

## Academic live response verification

The academic workflow adds the current detector ranking and an opt-in, identity-bound review path for the bundled workload. The `academic_live_ranking` CTest passes synthetic wire records through the actual detector and checks ranking, evidence joins, and expiry across successive snapshots. The `academic_review` CTest exercises authorization and confirmation, verified stop, keep, release, termination, and shutdown cleanup on disposable children using the real pidfd backend. Host administrator and initial namespace admission are wrapped only in its test executable. Native eBPF attachment and a full professor walkthrough require the authorized host run. [Demonstration commands](DEMO_GUIDE.md)
