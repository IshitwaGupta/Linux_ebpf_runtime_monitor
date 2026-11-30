#!/bin/bash

TEST_SCRIPT="/tmp/ebpf_test_execution.sh"

cat > "$TEST_SCRIPT" <<'SCRIPT'
#!/bin/bash
echo "Harmless execution test"
SCRIPT

chmod +x "$TEST_SCRIPT"

echo "Executing harmless script from /tmp..."
"$TEST_SCRIPT"

echo "Expected behaviour: PROCESS_EXEC event."
echo "Check process telemetry and detection output."

rm -f "$TEST_SCRIPT"
