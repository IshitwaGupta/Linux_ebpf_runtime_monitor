#!/bin/bash

TEST_FILE="/tmp/ebpf_integration_file.txt"

echo "Integration test data" > "$TEST_FILE"

echo "Opening filesystem test file..."
cat "$TEST_FILE"

echo "Expected event: FILE_OPEN"
echo "Verify receipt in the running C++ monitor."

rm -f "$TEST_FILE"
