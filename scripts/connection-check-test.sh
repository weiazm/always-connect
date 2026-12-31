#!/bin/bash
# Whether sites answer, whatever the login says (DESIGN.md §134.5, §26.11):
# Sources/App/Reachability.swift with core/scripts/ReachabilityTest.swift and
# the rules in the Rust core. A stub web and clock: touches no network.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
(cd "$ROOT/core" && cargo build --release --quiet)
sources=("$ROOT/Sources/App/Reachability.swift" "$ROOT/Sources/App/OnDemand.swift")
swiftc -O -target "$(uname -m)-apple-macos15.0" -parse-as-library ${sources[@]+"${sources[@]}"} "$ROOT/core/scripts/ReachabilityTest.swift" \
    "$ROOT/core/target/release/libalwaysconnect_core.a" -o "$WORK/test"
"$WORK/test"
swiftc -O -parse-as-library "$ROOT/Sources/Shared/Models.swift" \
    "$ROOT/Sources/App/DiagnosticCheckupPolicy.swift" \
    "$ROOT/core/scripts/CheckupReplyTest.swift" -o "$WORK/checkup-reply-test"
"$WORK/checkup-reply-test"
DONE=1
