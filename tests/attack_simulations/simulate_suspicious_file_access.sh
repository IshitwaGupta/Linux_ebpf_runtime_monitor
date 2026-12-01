#!/bin/bash

TEST_FILE="/tmp/ebpf_sensitive_test.txt"

echo "Controlled test data" > "$TEST_FILE"

echo "Simulating access to a designated test file..."
cat "$TEST_FILE"

echo "Expected behaviour: FILE_OPEN event."
echo "Check detection output."

rm -f "$TEST_FILE"
