#!/bin/bash
# Two and three actions in any order around a login, on the App's real code
# and a virtual clock (DESIGN §175): what shows progress has somebody behind
# it, and a held network says why. No App, service, network or keychain.
#   ALL=1 runs every three actions from every start (576,000 orderings, some minutes).
#   --without 1..5|refusal|r1..r6|s1..s5|t1..t6|u1|v1   undo that part of the fix first; must fail
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
(cd "$ROOT/core" && cargo build --release --quiet)
python3 "$ROOT/core/scripts/login-continuity-fixture.py" "$ROOT" "$WORK/src" "$@"
swiftc -O -target "$(uname -m)-apple-macos15.0" -parse-as-library -module-name LoginContinuity "$WORK"/src/*.swift \
    "$ROOT/Sources/App/OnDemand.swift" "$ROOT/Sources/App/OnDemandDisconnect.swift" \
    "$ROOT/Sources/App/ProtectedLoginRetry.swift" "$ROOT/Sources/App/ServiceSync.swift" \
    "$ROOT/core/target/release/libalwaysconnect_core.a" -o "$WORK/check" >"$WORK/build.log" 2>&1 \
    || { grep -A3 "error:" "$WORK/build.log" | head -80; exit 1; }
# The one-by-one findings, then the orderings in four parts.
rc=0
"$WORK/check" 1 1000000 || rc=1
for part in 0 1 2 3; do
    "$WORK/check" orderings $part 4 ${ALL:+all} >"$WORK/part$part" 2>&1 &
done
for job in $(jobs -p); do wait "$job" || rc=1; done
cat "$WORK"/part[0-3]
[ "$rc" = 0 ] || exit 1
DONE=1
