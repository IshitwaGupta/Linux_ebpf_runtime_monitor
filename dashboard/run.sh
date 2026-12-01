#!/usr/bin/env bash
# Usage: dashboard/run.sh [--port N] [--events FILE] [--alerts FILE]
exec python3 "$(dirname "$(readlink -f "$0")")/server.py" "$@"
