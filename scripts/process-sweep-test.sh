#!/bin/bash
# Quit cleanup contract (DESIGN.md §23.11): listing and ending every
# descendant process, SIGTERM then SIGKILL. Local processes only.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
swiftc -O -parse-as-library "$ROOT/Sources/Shared/ProcessSweep.swift" \
    "$ROOT/core/scripts/ProcessSweepTest.swift" -o "$WORK/test"
"$WORK/test"
DONE=1
