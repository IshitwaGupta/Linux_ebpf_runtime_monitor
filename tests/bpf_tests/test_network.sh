#!/bin/bash

echo "Testing a local TCP connection attempt..."

timeout 3 bash -c 'echo > /dev/tcp/127.0.0.1/1' 2>/dev/null

echo "Network connection attempt completed."
echo "Check the monitor for the expected connect event."
