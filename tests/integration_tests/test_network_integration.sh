#!/bin/bash

echo "Generating a local TCP connection attempt..."

timeout 3 bash -c 'echo > /dev/tcp/127.0.0.1/1' 2>/dev/null

echo "Expected event: NETWORK_CONNECT"
echo "Verify receipt in the running C++ monitor."
