#!/bin/bash
# Run Swift end-to-end harnesses under ThreadSanitizer (-sanitize=thread) (DESIGN §147.2).
# Covers HelperSession + NetworkGuard + ProxyOnlySession + ReadSnapshot (SessionHarness, all scenarios)
# without touching real pf, routes, keychain or host network.
# Usage: scripts/tsan-swift-test.sh [scenario ...]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

LIB="$ROOT/core/target/release/libalwaysconnect_core.a"
if [ ! -f "$LIB" ] || [ "${ALWAYSCONNECT_TSAN_REBUILD_RUST:-0}" = "1" ]; then
    (cd "$ROOT/core" && CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}" nice cargo build --release --quiet)
fi

SOURCES=()
for f in "$ROOT"/Sources/Helper/*.swift; do
    [ "$(basename "$f")" = HelperMain.swift ] || SOURCES+=("$f")
done

# Build with ThreadSanitizer enabled (unoptimized -Onone / -g for accurate stack traces).
swiftc -sanitize=thread -g -parse-as-library -module-name SessionHarness ${SOURCES[@]+"${SOURCES[@]}"} \
    "$ROOT"/Sources/Shared/*.swift "$ROOT/core/scripts/SessionHarness.swift" "$LIB" \
    -o "$WORK/harness" 2>&1 | grep -v "was built for newer 'macOS' version" || true
[ -x "$WORK/harness" ] || { echo "FAIL tsan-swift build"; exit 1; }

SCENARIOS=("$@")
[ ${#SCENARIOS[@]} -gt 0 ] || SCENARIOS=(cold-protected-login cached-protected-login stale-gateway-cache-drops-dead-peer credential-update-while-connected own-split-rules-keep-allowlist bounded-gateway-lookup own-disconnect
    held-login-network-update preconnect-stop preconnect-error
    own-protection-off own-protection-toggle own-reconnect-cause own-login-challenge egress-drop-dependency egress-on-while-connected direct-login-split-and-egress egress-after-late-protection proxy-only-egress-lifecycle
    proxy-only-warning-lifecycle own-disconnect-proxy-handover
    grace-expiry grace-cancelled quit-no-relaunch restart-same-boot restart-other-boot legacy-pf-state
    own-lan-direct own-replace own-replace-mid-load update-after-disconnect sigterm-releases-network sigterm-update-keeps-hold orphan-sweep journal-at-start direct-routes-journal
    takeover-adopted takeover-replace old-cisco-hold-takeover protection-off-adopted held-allow-update
    status-reads-never-wait-for-slow-pfctl drop-protection-off-flushes-before-egress-restart
    drop-protection-off-mid-load proxy-only-mid-load resolve-gateway-mid-load update-allow-networks-mid-load owner-gone-mid-load
    direct-table direct-before-hold direct-adopt old-record)

TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1:history_size=4"

scenario() {
    local s=$1 T="$WORK/$1"; mkdir -p "$T"
    cp "$ROOT/core/scripts/fake-pfctl.sh" "$T/pfctl"
    cp "$ROOT/core/scripts/fake-openconnect.sh" "$T/openconnect"
    chmod +x "$T/pfctl" "$T/openconnect"
    {
        echo "== [tsan] $s"
        local sleep_on_load=""
        [ "$s" = "own-replace-mid-load" ] && sleep_on_load="0.3"
        if ! TSAN_OPTIONS="$TSAN_OPTIONS" ALWAYSCONNECT_TEST_ROOT="$T" ALWAYSCONNECT_NO_ROUTES=1 \
            ALWAYSCONNECT_TEST_GRACE=2 FAKE_UP_SECONDS=600 FAKE_PFCTL_SLEEP_ON_LOAD="$sleep_on_load" \
            "$WORK/harness" "$s" 2> "$T/stderr.log"; then
            touch "$T/failed"
            cat "$T/stderr.log"
        elif grep -q "WARNING: ThreadSanitizer:" "$T/stderr.log" 2>/dev/null; then
            touch "$T/failed"
            cat "$T/stderr.log"
        fi
    } > "$WORK/$s.report" 2>&1
}

JOBS=${SESSION_JOBS:-4}
for s in ${SCENARIOS[@]+"${SCENARIOS[@]}"}; do
    while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do sleep 0.1; done
    scenario "$s" &
done
wait

FAILED=0
for s in ${SCENARIOS[@]+"${SCENARIOS[@]}"}; do
    cat "$WORK/$s.report"
    [ ! -e "$WORK/$s/failed" ] || FAILED=$((FAILED+1))
done
echo "tsan-swift failures: $FAILED / ${#SCENARIOS[@]}"
[ "$FAILED" -eq 0 ]
DONE=1
