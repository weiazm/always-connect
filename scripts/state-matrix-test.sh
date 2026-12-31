#!/bin/bash
# C-04 Swift orchestration state × event matrix harness (DESIGN.md §146.1).
# Runs HelperSession + NetworkGuard + CLIOrchestrator against fake pfctl
# and state-specific stand-in openconnect scripts in isolated mktemp roots.
# Never touches real pf, routes, or network.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

LIB="$ROOT/core/target/release/libalwaysconnect_core.a"
(cd "$ROOT/core" && CARGO_BUILD_JOBS=4 nice -n 10 cargo build --release --quiet)
SOURCES=()
for f in "$ROOT"/Sources/Helper/*.swift; do
    [ "$(basename "$f")" = HelperMain.swift ] || SOURCES+=("$f")
done
swiftc -O -parse-as-library -module-name StateMatrixHarness ${SOURCES[@]+"${SOURCES[@]}"} \
    "$ROOT"/Sources/Shared/*.swift "$ROOT/core/scripts/StateMatrixHarness.swift" "$LIB" \
    -o "$WORK/harness" 2>&1 | grep -v "was built for newer 'macOS' version" || true
[ -x "$WORK/harness" ] || { echo "FAIL build"; exit 1; }

SCENARIOS=("$@")
[ ${#SCENARIOS[@]} -gt 0 ] || SCENARIOS=(
    disconnected-matrix
    login-preparing-matrix
    awaiting-phone-matrix
    awaiting-code-matrix
    updating-helper-matrix
    updating-helper-adopt
    stopped-rejected-kicked-matrix
    proxy-only-matrix
    quit-release-matrix
    xpc-surface-matrix
    app-notifications-matrix
)

FAILED=0
for s in ${SCENARIOS[@]+"${SCENARIOS[@]}"}; do
    if [ "$s" = "app-notifications-matrix" ]; then
        echo "== $s"
        python3 -I "$ROOT/core/scripts/app-notifications-wiring.py" "$ROOT" "$WORK/AppNotificationsWiring.swift"
        swiftc -O -parse-as-library -module-name AppNotificationsWiring "$WORK/AppNotificationsWiring.swift" \
            -o "$WORK/app-notifications-wiring" 2>&1 | grep -v "was built for newer 'macOS' version" || true
        if [ -x "$WORK/app-notifications-wiring" ] && "$WORK/app-notifications-wiring"; then
            :
        else
            FAILED=$((FAILED + 1))
        fi
        continue
    fi
    T="$WORK/$s"
    mkdir -p "$T"
    cp "$ROOT/core/scripts/fake-pfctl.sh" "$T/pfctl"
    cp "$ROOT/core/scripts/fake-openconnect.sh" "$T/openconnect"
    chmod +x "$T/pfctl" "$T/openconnect"
    echo "== $s"
    if ! ALWAYSCONNECT_TEST_ROOT="$T" ALWAYSCONNECT_NO_ROUTES=1 ALWAYSCONNECT_TEST_GRACE=2 \
        FAKE_UP_SECONDS=600 "$WORK/harness" "$s" 2>"$T/stderr.log"; then
        FAILED=$((FAILED + 1))
        echo "  pfctl calls:"; sed 's/^/    /' "$T/pfctl.log" 2>/dev/null || true
        tail -10 "$T/stderr.log" | sed 's/^/    stderr: /'
    fi
done
echo "state-matrix-test failures: $FAILED"
[ "$FAILED" -eq 0 ]
DONE=1
