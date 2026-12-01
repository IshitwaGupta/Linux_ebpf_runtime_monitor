# Build and verification

Use native Linux with readable kernel BTF. The proposal targets Linux 5.15 or newer. The verified native environment is x86-64 Ubuntu 26.04 LTS, kernel `7.0.0-44-generic`. The build maps little-endian x86-64 and AArch64 to the corresponding libbpf architecture defines. Linux 5.15, other kernels, and AArch64 remain unverified. [Final results](TEST_RESULTS.md)

## Dependencies

| Use | Required tools |
| --- | --- |
| Configure and build | CMake 3.20 or newer, Make, a strict C11 compiler such as GCC or Clang, pkg-config, libbpf 0.8 or newer, uthash, json-c 0.15 or newer, libyaml, and static C library support for the bundled sandbox fixture |
| Compile kernel objects | Clang with the BPF backend, bpftool with BTF dump and static linking support, readable `/sys/kernel/btf/vmlinux` |
| Run offline tests | Bash, awk, Python 3, jq, LLVM's `llvm-readelf`, and loopback access for the dashboard integration fixture |
| Run approved live checks | Native Linux with permission to load and attach BPF, Bash, Python 3, GNU `timeout`, and authenticated `sudo` in the invoking terminal |
| Run the full demo | systemd for background service control, jq for network log filtering, nft for approved network restrictions, curl for the network fixture, and kernel support for the sandbox profile |
| Profile offline fixtures | Valgrind Memcheck |

Package names on Ubuntu include `build-essential`, `cmake`, `pkg-config`, `libbpf-dev`, `uthash-dev`, `libjson-c-dev`, `libyaml-dev`, `python3`, `clang`, `llvm`, `bpftool`, `jq`, `nftables`, and `curl`. Some distributions supply bpftool through their kernel-tools packages. The documented native environment used GCC 15.2.0, Clang/LLVM 21.1.8, bpftool 7.7.0, CMake 4.2.3 and libbpf 1.6.3.

## Build commands

Run from the project root as a regular user.

```bash
make build
make daemon
make test
make bpf-check
```

The equivalent full verification through CMake is:

```bash
cmake -S . -B build
cmake --build build --parallel 4
ctest --test-dir build --output-on-failure
```

Set `BUILD_DIR` for the Make wrappers or change the CMake build directory to keep separate configurations. CMake cache settings `BPF_CLANG`, `BPFTOOL` and `LLVM_READELF` select specific tools. `BPF_BTF_FILE` accepts an absolute path to a compatible BTF snapshot and defaults to the running kernel's BTF. Use `-DBUILD_TESTING=OFF` to build the daemon and BPF object without compiling tests. Keep generated output inside an ignored directory.

The build runs `bpftool btf dump file <BTF> format c` to generate `build/generated/vmlinux.h`, compiles the four sources using Clang's `bpfel` target and BPF ISA v2 with debug and CO-RE relocation metadata, then links them in a fixed order with `bpftool gen object`. The strict C11 daemon is `build/runtime-monitor`. It opens `build/bpf/monitor.bpf.o` by default and accepts another combined object through `--object PATH`. See the [shared ABI](event_schema.md).

`make test` runs the regression suite. `make bpf-check` selects the ELF checks. Use `build/runtime-monitor --check-object --scope all` for an offline daemon preflight. [Test results and reproduction](TEST_RESULTS.md)

## Live collection

Obtain approval before running code that loads or attaches BPF. Start with the four process hooks. Use the all-events scope after process verification. The [final demo guide](DEMO_GUIDE.md) uses the unified monitor and dashboard session.

```bash
sudo ./build/runtime-monitor --scope process --verbose
sudo ./build/runtime-monitor --scope all --verbose
```

Pass `--pid HOST_TGID` to limit terminal lines to one process. Kernel capture and aggregate counters still include other processes. Run in the host PID namespace so that `getpid()` configures the correct self-filter. The daemon writes events to stdout and startup diagnostics and counters to stderr. Press Ctrl+C or send SIGTERM to detach, drain the ring and report counters. Missing optional `openat2` or credential tracepoints are reported and skipped when attachment returns `ENOENT` or `EOPNOTSUPP`. Any other attachment failure rolls back links already attached.

With `--scope all`, selected load errors that can arise from program incompatibility trigger one retry with all seven optional programs disabled. The first error and the reduced coverage are reported on stderr. Any failure of the required-only retry stops startup. Direct permission errors and process-only load failures stop startup on the first attempt. This fallback policy has been verified with offline injected failures. Live fallback, attachment rollback and portability across kernels remain unverified.

The bounded smoke test runs the monitor as root and the fixtures as the invoking regular user. If the invoking terminal needs interactive authentication, establish sudo credentials there first.

```bash
sudo -v
bash tests/integration_tests/test_live_monitor.sh build/runtime-monitor
```

The script uses `sudo -n timeout --signal=TERM --kill-after=3s --preserve-status 8s` for each scope. Process scope attaches the native `execve` filter at `tp_btf/sys_enter` and the three scheduler hooks. It first checks a failed exec attempt, a successful exec attempt and replacement, fork and leader exit. It then checks a temporary file open, a local IPv4 connection and a `setresuid(-1, -1, -1)` request that leaves all IDs unchanged. The credential assertion is skipped if its hook was unavailable. The harness names any failed assertion and records monitor and workload exit statuses. Per-run output is kept in a private ignored directory under `build/`. To recheck just the process assertions against a captured run without sudo, use `bash tests/integration_tests/test_live_monitor.sh --check-process-evidence DIRECTORY`.
