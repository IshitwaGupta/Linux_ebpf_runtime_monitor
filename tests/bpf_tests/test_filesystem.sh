#!/bin/bash

TEST_FILE="/tmp/ebpf_filesystem_test.txt"

echo "eBPF filesystem test" > "$TEST_FILE"

echo "Reading test file..."
cat "$TEST_FILE"

echo "Filesystem test action completed."
echo "Check the monitor for the expected file-open event."

rm -f "$TEST_FILE"
