#!/bin/bash
# Approval card contract (DESIGN.md §29): Sources/App/ApprovalPromptTracker.swift
# with core/scripts/ApprovalPromptTest.swift. When the card shows, updates,
# finishes and hides, request counting, user hiding, the text. Touches
# nothing real; the window itself is Mac proof.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
swiftc -O -parse-as-library "$ROOT/Sources/App/ApprovalPromptTracker.swift" \
    "$ROOT/core/scripts/ApprovalPromptTest.swift" -o "$WORK/test"
"$WORK/test"
# The card counts down the engine's own limit.
engine=$(sed -n 's/.*const CHALLENGE_WAIT_SECS: f64 = \([0-9]*\)\.0;/\1/p' "$ROOT/core/src/oc_engine/challenge.rs")
card=$(sed -n 's/.*static let codeLimit: TimeInterval = \([0-9]*\)$/\1/p' "$ROOT/Sources/App/ApprovalPromptTracker.swift")
[ -n "$engine" ] && [ "$engine" = "$card" ] || { echo "FAIL the card counts $card s, the engine waits $engine s"; exit 1; }
echo "PASS the card and the engine agree on the time to answer"
DONE=1
