#!/bin/bash
# Unit test for HelperUpdateCoordinator deferral, single-flight concurrency exclusion, and auto-resume (DESIGN §146.7).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

swiftc -target "$(uname -m)-apple-macos15.0" -parse-as-library \
  "$ROOT/Sources/Shared/HelperUpdateCoordinator.swift" \
  "$ROOT/core/scripts/HelperUpdateRaceTest.swift" \
  -o "$WORK/HelperUpdateRaceTest"
"$WORK/HelperUpdateRaceTest"
