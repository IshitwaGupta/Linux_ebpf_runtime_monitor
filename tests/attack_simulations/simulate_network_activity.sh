#!/bin/bash
set -euo pipefail

echo "Generating eight benign TCP connect attempts to IPv4 loopback port 1..."
echo "The local port is expected to refuse connections; no external host is contacted."

command -v timeout >/dev/null || { echo "Required command missing: timeout" >&2; exit 1; }
attempt_output=$(timeout 3 bash -c 'for ((attempt = 1; attempt <= 8; ++attempt)); do
    echo > /dev/tcp/127.0.0.1/1 || true
done' 2>&1) || true
if [[ $attempt_output == *"Operation not permitted"* ]]; then
    echo "Local socket creation is blocked by this environment; no connect attempts were verified." >&2
    exit 1
fi
if [[ $attempt_output == *"Connection refused"* ]]; then
    echo "Loopback returned connection refused as expected."
fi

echo "Expected: eight NETWORK_CONNECT attempts with no default loopback or rate alert."
echo "The connect hook observes syscall entry, so the logged outcome remains unknown."
