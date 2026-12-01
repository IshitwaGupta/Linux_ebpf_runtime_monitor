#!/bin/bash

echo "Simulating a local TCP connection attempt..."

timeout 3 bash -c 'echo > /dev/tcp/127.0.0.1/1' 2>/dev/null

echo "Expected behaviour: NETWORK_CONNECT event."
echo "Check network telemetry and detection output."
