# eBPF runtime security monitor

## Scope and specification

- Work from the root-level `bpf/`, `rules/`, and `tests/` trees. Ignore the duplicate `Cyber Project ` wrapper directory.
- Use `Project Idea.pdf` as the controlling academic specification. Apply the user's explicit requirements and preserve the compatible module boundaries in `ebpf_runtime_security_monitor_architecture_team_plan.pdf`. The project covers the entire pipeline with shared responsibility across modules.
- Implement the daemon and its tests in strict C11. Use restricted C for eBPF, Bash for the public CLI, uthash for PID and process relationships, and libbpf with BTF and CO-RE. Use configurable YAML rules and a from-scratch detection pipeline.
- Support process, filesystem, network, and privilege telemetry. Use process-aware behavioural correlation, explainable risk scores, LOW/MEDIUM/HIGH/CRITICAL severity, real-time alerts, and persistent JSON logging. Validate with Valgrind and reproducible performance benchmarks.
- Keep BPF capture bounded and observational. Keep loading, collection, ABI decoding, process tracking, detection, logging, and presentation in distinct modules. Detection consumes normalized events. The Bash CLI uses the daemon's documented interface.

## Git and repository hygiene

- Verify the current branch with `git branch --show-current` and inspect the working tree before making changes. Work exclusively on `Ishitwa`. If a different branch is active, stop and report it before editing.
- Never push directly to `main`, modify another teammate's branch, or force-push. Obtain explicit user approval before committing or pushing.
- Keep PDFs, duplicate source directories, credentials, sensitive logs, and generated artifacts out of commits. Keep generated BTF headers, BPF objects, binaries, and local evaluation output in ignored locations. Review staged paths before any authorized commit.
- Preserve existing work. Use a single canonical wire ABI. Document changes to IDs, record sizes and offsets, field meanings, clock domains, and versioning with matching producer and decoder tests.

## Safety and verification

- Monitoring and detection only. Use benign local workloads and synthetic fixtures. Do not run real malware, destructive tests, or tests that use real secrets or modify credentials.
- Ask the user before executing privileged commands, including BPF load/attach, privileged tracing, and changes to kernel settings. Keep privilege requirements visible in commands and scripts.
- Label attempts, observed outcomes, missing fields, and coverage gaps accurately. Distinguish source inspection, compile/link checks, verifier loading, live attachment, runtime assertions, and measurements in reports.
- Never fabricate results. Report blocked or skipped checks and their reason. Record the kernel, toolchain, inputs, and commands for reproducible results. Keep test data and logs free of sensitive host telemetry when sharing evidence.
- Use [requirements.md](docs/requirements.md) to trace verification and [implementation_plan.md](docs/implementation_plan.md) to sequence work. The initial audit is documentation-only. Begin source changes when implementation is requested.
