#!/bin/bash
# Unit harness for Round-2 App fixes (R2-5A/5B, R2-8C/8D/8E, R2-10C, Low-1, Low-5).
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$work"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
python3 "$repo/core/scripts/round2-app-fixes-fixture.py" "$repo" "$work/Client.swift"
swiftc -target "$(uname -m)-apple-macos15.0" -parse-as-library -module-name Round2AppFixesHarness \
    "$work/Client.swift" "$repo/core/scripts/Round2AppFixesHarness.swift" -o "$work/check"
"$work/check"
DONE=1
