#!/bin/bash
# C-06 Upgrade while connected + egress + mixed old-App/new-Helper compatibility (DESIGN.md §146.3).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

LIB="$ROOT/core/target/release/libalwaysconnect_core.a"
(cd "$ROOT/core" && cargo build --release --quiet)
SOURCES=()
for f in "$ROOT"/Sources/Helper/*.swift; do
    [ "$(basename "$f")" = HelperMain.swift ] || SOURCES+=("$f")
done
swiftc -O -parse-as-library -module-name UpgradeCompatHarness ${SOURCES[@]+"${SOURCES[@]}"} \
    "$ROOT"/Sources/Shared/*.swift "$ROOT/core/scripts/UpgradeCompatHarness.swift" "$LIB" \
    -o "$WORK/harness" 2>&1 | grep -v "was built for newer 'macOS' version" || true
[ -x "$WORK/harness" ] || { echo "FAIL build"; exit 1; }

SCENARIOS=(
    connected-egress-service-upgrade
    connected-egress-service-adopt
    connected-egress-app-upgrade-quit
    old-app-with-new-helper
)

FAILED=0
for s in ${SCENARIOS[@]+"${SCENARIOS[@]}"}; do
    T="$WORK/$s"
    mkdir -p "$T"
    cp "$ROOT/core/scripts/fake-pfctl.sh" "$T/pfctl"
    cp "$ROOT/core/scripts/fake-openconnect.sh" "$T/openconnect"
    chmod +x "$T/pfctl" "$T/openconnect"
    echo "== $s"
    if ! ALWAYSCONNECT_TEST_ROOT="$T" ALWAYSCONNECT_NO_ROUTES=1 ALWAYSCONNECT_TEST_GRACE=2 \
        FAKE_UP_SECONDS=600 "$WORK/harness" "$s" 2>"$T/stderr.log"; then
        FAILED=$((FAILED + 1))
        tail -10 "$T/stderr.log" | sed 's/^/    stderr: /'
    fi
done
echo "upgrade-compat-test failures: $FAILED"
[ "$FAILED" -eq 0 ]
DONE=1
