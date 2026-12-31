#!/bin/bash
# Background-service lifecycle harness (DESIGN.md §二十五): HelperSession,
# the network gate and the openconnect engine driven directly, with
# a logging pfctl stand-in and core/scripts/fake-openconnect.sh under a
# scratch ALWAYSCONNECT_TEST_ROOT. Never touches real pf, routes or VPN.
# Usage: scripts/session-test.sh [scenario ...]   (default: all)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d /tmp/ac-sess.XXXXXX)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
LIB="$ROOT/core/target/release/libalwaysconnect_core.a"
(cd "$ROOT/core" && cargo build --release --quiet)
SOURCES=()
for f in "$ROOT"/Sources/Helper/*.swift; do
    [ "$(basename "$f")" = HelperMain.swift ] || SOURCES+=("$f")
done
swiftc -O -parse-as-library -module-name SessionHarness ${SOURCES[@]+"${SOURCES[@]}"} \
    "$ROOT"/Sources/Shared/*.swift "$ROOT/core/scripts/SessionHarness.swift" "$LIB" \
    -o "$WORK/harness" 2>&1 | grep -v "was built for newer 'macOS' version" || true
[ -x "$WORK/harness" ] || { echo "FAIL build"; exit 1; }

SCENARIOS=("$@")
[ ${#SCENARIOS[@]} -gt 0 ] || SCENARIOS=(cold-protected-login cached-protected-login stale-gateway-cache-drops-dead-peer credential-update-while-connected own-split-rules-keep-allowlist bounded-gateway-lookup own-disconnect
    held-login-network-update preconnect-stop preconnect-error
    own-protection-off own-protection-toggle own-reconnect-cause own-login-challenge egress-drop-dependency egress-on-while-connected direct-login-split-and-egress egress-after-late-protection proxy-only-egress-lifecycle
    proxy-only-warning-lifecycle own-disconnect-proxy-handover
    grace-expiry grace-cancelled quit-no-relaunch restart-same-boot restart-other-boot legacy-pf-state
    own-lan-direct own-replace own-replace-mid-load update-after-disconnect sigterm-releases-network sigterm-update-keeps-hold sigterm-update-leftover-active sigterm-update-leftover-handover sigterm-update-leftover-disconnect orphan-sweep journal-at-start direct-routes-journal
    takeover-adopted takeover-replace old-cisco-hold-takeover protection-off-adopted held-allow-update
    status-reads-never-wait-for-slow-pfctl drop-protection-off-flushes-before-egress-restart
    drop-protection-off-mid-load proxy-only-mid-load resolve-gateway-mid-load update-allow-networks-mid-load owner-gone-mid-load
    drop-off-queued-no-ghost-reload drop-off-then-proxy-only drop-off-crash-restart-clean drop-protection-rapid-toggles
    disconnect-reconnect-same-server disconnect-reconnect-switch-server disconnect-connect-disconnect disconnect-stuck-engine-becomes-idle disconnect-stuck-engine-restores-and-unconfirmed-notice replace-stuck-engine-kills-child-before-new-start disconnect-reconnect-stuck-engine-restores-routes-keeping-guard disconnect-pushes-disconnecting-immediately double-disconnect-during-kill-restores-and-notifies replace-timeout-kill-then-disconnect-completes r2-6a-approval-toggle drop-off-right-after-egress-on-still-connects sigterm-during-disconnecting-releases-cleanly service-stop-forgets-passwords sh1-handover-disconnect sh3-start-fail-proxy handover-reentrant-order owner-gone-during-connect-handover-arms-grace drop-off-after-failed-cold-login-resets-deadline-recovery drop-off-on-restores-identical-rules unconfirmed-pf-still-holds-and-recovers drop-on-mid-connect-no-relay-starts-new-engine drop-off-on-with-egress-keeps-session-cookie prepare-restart-refreshes-relay-and-interface prelogin-stops-proxy-only-and-distinguishes-pf-hold prelogin-defers-direct-prep-while-stopping
    xpc-matrix-coverage
    direct-table direct-before-hold direct-adopt old-record)
# Each scenario has its own scratch root, stubs and harness process, so
# they run in parallel (SESSION_JOBS at a time); reports print in order.
scenario() {
    local s=$1 T="$WORK/$1"; mkdir -p "$T"
    cp "$ROOT/core/scripts/fake-pfctl.sh" "$T/pfctl"
    cp "$ROOT/core/scripts/fake-openconnect.sh" "$T/openconnect"
    chmod +x "$T/pfctl" "$T/openconnect"
    {
        echo "== $s"
        local sleep_on_load=""
        [ "$s" = "own-replace-mid-load" ] && sleep_on_load="0.3"
        if ! ALWAYSCONNECT_TEST_ROOT="$T" ALWAYSCONNECT_NO_ROUTES=1 ALWAYSCONNECT_TEST_GRACE=2 FAKE_UP_SECONDS=600 \
            FAKE_PFCTL_SLEEP_ON_LOAD="$sleep_on_load" "$WORK/harness" "$s" 2> "$T/stderr.log"; then
            touch "$T/failed"; echo "  pfctl calls:"; sed 's/^/    /' "$T/pfctl.log" 2>/dev/null || true
            tail -5 "$T/stderr.log" | sed 's/^/    stderr: /'
        fi
    } > "$WORK/$s.report" 2>&1
}
NCPU=$(sysctl -n hw.ncpu 2>/dev/null || echo 2)
DEFAULT_JOBS=$(( NCPU > 6 ? 6 : NCPU ))
JOBS=${SESSION_JOBS:-$DEFAULT_JOBS}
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
echo "session-test failures: $FAILED"
[ $FAILED -eq 0 ]
DONE=1
