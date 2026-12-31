#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
swiftc -O -parse-as-library "$ROOT/Sources/Helper/ClientUIDPolicy.swift" \
    "$ROOT/core/scripts/ClientUIDTest.swift" -o "$WORK/test"
"$WORK/test"
DONE=1
