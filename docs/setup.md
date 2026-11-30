# Build and verification

Use native Linux with readable kernel BTF. The proposal targets Linux 5.15 or newer. Milestone 1 was verified on x86-64 Ubuntu 26.04 LTS, kernel `7.0.0-44-generic`. The build maps little-endian x86-64 and AArch64 to the corresponding libbpf architecture defines. AArch64 and Linux 5.15 still need runtime verification.

## Dependencies

| Use | Required tools |
| --- | --- |
| Configure and build | CMake 3.20 or newer, Make for the wrappers, a strict C11 compiler such as GCC or Clang, pkg-config and libbpf development headers/library |
| Compile kernel objects | Clang with the BPF backend, bpftool with BTF dump and static linking support, readable `/sys/kernel/btf/vmlinux` |
| Run offline tests | Bash, awk, LLVM's `llvm-readelf` |
| Later milestones | libyaml, uthash, Valgrind and tooling for reproducible performance measurements |

Package names on Ubuntu include `build-essential`, `cmake`, `pkg-config`, `libbpf-dev`, `clang`, `llvm` and `bpftool`. Some distributions supply bpftool through their kernel-tools packages. The milestone used GCC 15.2.0, Clang/LLVM 21.1.8, bpftool 7.7.0, CMake 4.2.3 and libbpf 1.6.3.

## Build commands

Run from the project root as a regular user.

```bash
make build
make test
make bpf-check
```

The equivalent full verification through CMake is:

```bash
cmake -S . -B build
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
```

Set `BUILD_DIR` for the Make wrappers or change the CMake build directory to keep separate configurations. CMake cache settings `BPF_CLANG`, `BPFTOOL` and `LLVM_READELF` select specific tools. `BPF_BTF_FILE` accepts an absolute path to a compatible BTF snapshot and defaults to the running kernel's BTF. Use `-DBUILD_TESTING=OFF` for an object-only build. Keep generated output inside an ignored directory.

The build runs `bpftool btf dump file <BTF> format c` to generate `build/generated/vmlinux.h`, compiles the four sources using Clang's `bpfel` target and BPF ISA v2 with debug and CO-RE relocation metadata, then links them in a fixed order with `bpftool gen object`. The combined object is `build/bpf/monitor.bpf.o`. There is one canonical [shared ABI](event_schema.md). The strict C11 targets contain only the offline tests during this milestone.

`make test` checks the C ABI fixtures, opens the linked ELF with libbpf to inspect its map and program definitions, and inspects ELF relocations for shared map references. `make bpf-check` runs the two ELF checks. Neither target loads BPF, creates kernel maps, attaches hooks, or runs workload scripts. The first live milestone requires approval and an environment that permits BPF loading and tracing. Confirm actual hook availability before reporting runtime compatibility.
