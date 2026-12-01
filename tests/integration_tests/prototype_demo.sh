#!/usr/bin/env bash
set -euo pipefail

if (( $# != 2 )) || [[ $1 != prepare && $1 != run ]]; then
    printf 'Usage: %s prepare|run DIRECTORY\n' "$0" >&2
    exit 2
fi
directory=$(cd -- "$2" && pwd -P)
if [[ $1 == prepare ]]; then
    umask 077
    # Noclobber guards against replacing any existing demo files.
    (set -C; cat /bin/true >"$directory/exec-fixture")
    chmod 0700 -- "$directory/exec-fixture"
    (set -C; printf 'Benign monitor fixture\n' >"$directory/file-fixture")
    exit
fi

"$directory/exec-fixture"
python3 - "$directory/file-fixture" <<'PY'
import socket
import sys

with open(sys.argv[1], encoding="utf-8") as fixture:
    if fixture.read() != "Benign monitor fixture\n":
        raise SystemExit("Unexpected fixture contents")

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.settimeout(2)
    listener.bind(("127.0.0.1", 4444))
    listener.listen(1)
    with socket.create_connection(listener.getsockname(), timeout=2):
        accepted, _ = listener.accept()
        accepted.close()
PY
