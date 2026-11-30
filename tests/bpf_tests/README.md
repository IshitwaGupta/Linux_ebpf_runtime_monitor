# BPF tests

Run `make bpf-check` or `bash tests/bpf_tests/test_bpf_compile.sh` from the repository. The build generates BTF types, compiles four objects and links them. The offline checks inspect all 13 program sections and the three shared map definitions using libbpf and LLVM's ELF tooling.

The filesystem and network scripts generate telemetry manually. They require a running monitor to confirm events. The bounded [live integration test](../integration_tests/README.md) records verifier loading, attachment and live assertions on the tested kernel.
