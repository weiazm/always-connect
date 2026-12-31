#!/bin/bash
# C-04 Rest state × event matrix harness (STA-10, DESIGN.md §146.1):
#   1. Swift HelperSession / NetworkGuard / ClientUIDPolicy scenarios
#      (c04-rest-user-matrix, c04-rest-recover-matrix, c04-rest-uid-switch-matrix,
#       c04-rest-app-crash-matrix) — 31 cells
#   2. Isolated reset-network.sh anchor & route-ledger cleanup across 9 states — 9 cells
#   3. Isolated uninstall.sh teardown across 10 active states — 10 cells
# Total: 50 cells (paired with STA-09's 109 Rust cells = 159/159 remaining C-04 cells).
# Never touches real pf, routes, network, or installed App files.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

LIB="$ROOT/core/target/release/libalwaysconnect_core.a"
(cd "$ROOT/core" && CARGO_BUILD_JOBS=4 nice -n 10 cargo build --release --quiet)
SOURCES=()
for f in "$ROOT"/Sources/Helper/*.swift; do
    [ "$(basename "$f")" = HelperMain.swift ] || SOURCES+=("$f")
done
swiftc -O -parse-as-library -module-name StateMatrixRestHarness ${SOURCES[@]+"${SOURCES[@]}"} \
    "$ROOT"/Sources/Shared/*.swift "$ROOT/core/scripts/StateMatrixRestHarness.swift" "$LIB" \
    -o "$WORK/harness" 2>&1 | grep -v "was built for newer 'macOS' version" || true
[ -x "$WORK/harness" ] || { echo "FAIL build StateMatrixRestHarness"; exit 1; }

SCENARIOS=("$@")
[ ${#SCENARIOS[@]} -gt 0 ] || SCENARIOS=(
    c04-rest-user-matrix
    c04-rest-recover-matrix
    c04-rest-uid-switch-matrix
    c04-rest-app-crash-matrix
    c04-rest-reset-and-uninstall
)

FAILED=0
for s in ${SCENARIOS[@]+"${SCENARIOS[@]}"}; do
    if [ "$s" = "c04-rest-reset-and-uninstall" ]; then
        echo "== $s"
        # Part A: user.emergency_reset_script across 9 states (isolated reset-network.sh extraction).
        python3 - "$ROOT/scripts/reset-network.sh" "$WORK/reset-funcs.sh" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
anchor = s.index('clear_our_anchor() {'); anchor_end = s.index('\n}', anchor) + 2
native = s.index('native_route_entry() {'); native_end = s.index('\n}', native) + 2
retire = s.index('direct_route_table() {'); retire_fn = s.index('retire_direct_routes() {'); retire_end = s.index('\n}', retire_fn) + 2
scope = s.index('scope_interface_identity() {'); reader = s.index('restore_scoped_routes_from_journal() {'); scope_end = s.index('\n}', reader) + 2
fallback = s.index('restore_ledger_without_helper() {'); fallback_end = s.index('\n}', fallback) + 2
Path(sys.argv[2]).write_text(
    s[anchor:anchor_end] + '\n' + s[native:native_end] + '\n' + s[retire:retire_end] + '\n' +
    s[scope:scope_end] + '\n' + s[fallback:fallback_end] + '\n'
)
PY
        (
            source "$WORK/reset-funcs.sh"
            DRY=0
            say() { :; }
            collect_direct_addresses() { own_known=1; own_addresses=""; }
            scope_interface_identity() { printf '107 10.8.0.2\n'; }
            direct_route_table() {
                printf 'Destination Gateway Flags Netif Expire\ndefault 10.8.0.2 UGScg utun8\ndefault link#8 UScIg utun8\n203.0.113.5 192.0.2.1 UGHS en0\n'
            }
            for st in login_preparing logging_in awaiting_phone awaiting_code connected paused_no_network stopped_rejected stopped_kicked updating_helper; do
                RDIR="$WORK/reset-$st"
                mkdir -p "$RDIR"
                : > "$RDIR/calls"
                run() { printf '%s\n' "$*" >> "$RDIR/calls"; }
                # Without this the extracted function falls back to the real /usr/sbin/scutil.
                scutil_run_script() { printf '%s\n' "$1" >> "$RDIR/calls"; }
                printf '%s\n' 'boot boot-1' 'tunnel {"tunnel":{"name":"utun8","index":107,"address":"10.8.0.2"},"gateway":"203.0.113.5","gateway_owners":[{"interface":"en0","router":"192.0.2.1"}]}' > "$RDIR/ledger"
                restore_ledger_without_helper "$RDIR/ledger" boot-1
                grep -Fxq '/sbin/route -n delete default' "$RDIR/calls" || { echo "FAIL reset[$st] default route not restored"; exit 1; }
                grep -Fxq '/sbin/route -n delete -host 203.0.113.5' "$RDIR/calls" || { echo "FAIL reset[$st] gateway route not restored"; exit 1; }
                grep -Fxq 'remove State:/Network/Service/utun8/DNS' "$RDIR/calls" || { echo "FAIL reset[$st] tunnel DNS entry not removed"; exit 1; }
                ! grep -q 'pfctl -d' "$RDIR/calls" || { echo "FAIL reset[$st] disabled shared pf"; exit 1; }
                echo "ok   reset-network[$st]: V2 owned routes restored cleanly without pfctl -d"
            done
        ) || FAILED=$((FAILED + 1))

        # Part B: user.uninstall across 10 active states (isolated ALWAYSCONNECT_UNINSTALL_ROOT).
        for st in login_preparing logging_in awaiting_phone awaiting_code connected reconnecting_held paused_no_network stopped_rejected stopped_kicked updating_helper; do
            UR="$WORK/uninstall-$st"
            UH="$UR/Users/someone"
            US="$UR/Library/Application Support/AlwaysConnect"
            mkdir -p "$UR/Library/LaunchDaemons" "$UR/Library/PrivilegedHelperTools" "$US/relay" \
                "$UR/Library/Logs/AlwaysConnect" "$UH/Library/Preferences" "$UH/Desktop" \
                "$UR/Applications/AlwaysConnect.app/Contents/MacOS" \
                "$UR/Applications/Cisco/Cisco Secure Client.app/Contents/MacOS"
            cat > "$UR/Applications/AlwaysConnect.app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>com.alwaysconnect.app</string></dict></plist>
PLIST
            touch "$UR/Applications/AlwaysConnect.app/Contents/MacOS/AlwaysConnect"
            touch "$UR/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist" \
                  "$UR/Library/LaunchDaemons/com.cisco.secureclient.vpnagentd.plist" \
                  "$UR/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper" \
                  "$US/guard.json" "$US/session.json" "$US/route-ledger"
            printf '{"state":"%s","bootSession":"boot-1","holder":"own:1","connected":false}\n' "$st" > "$US/guard.json"
            OUT=$(ALWAYSCONNECT_UNINSTALL_ROOT="$UR" ALWAYSCONNECT_UNINSTALL_HOME="$UH" bash "$ROOT/scripts/uninstall.sh" 2>&1)
            if echo "$OUT" | grep -q "^== AlwaysConnect 已卸载" \
                && [ ! -e "$US/guard.json" ] && [ ! -e "$US/session.json" ] && [ ! -e "$US/route-ledger" ] \
                && [ ! -e "$UR/Applications/AlwaysConnect.app" ] \
                && [ -e "$UR/Library/LaunchDaemons/com.cisco.secureclient.vpnagentd.plist" ] \
                && grep -qF "reset-network --keep-unloaded" "$UR/commands.log"; then
                echo "ok   uninstall[$st]: V2 released network & removed all AlwaysConnect artifacts, Cisco untouched"
            else
                echo "FAIL uninstall[$st]: $OUT"
                FAILED=$((FAILED + 1))
            fi
        done
        continue
    fi

    T="$WORK/$s"
    mkdir -p "$T"
    cp "$ROOT/core/scripts/fake-pfctl.sh" "$T/pfctl"
    cp "$ROOT/core/scripts/fake-openconnect.sh" "$T/openconnect"
    chmod +x "$T/pfctl" "$T/openconnect"
    echo "== $s"
    if ! ALWAYSCONNECT_TEST_ROOT="$T" ALWAYSCONNECT_NO_ROUTES=1 ALWAYSCONNECT_TEST_GRACE=1 \
        FAKE_UP_SECONDS=600 "$WORK/harness" "$s" 2>"$T/stderr.log"; then
        FAILED=$((FAILED + 1))
        echo "  pfctl calls:"; sed 's/^/    /' "$T/pfctl.log" 2>/dev/null || true
        tail -10 "$T/stderr.log" | sed 's/^/    stderr: /'
    fi
done
echo "state-matrix-rest-test failures: $FAILED"
[ "$FAILED" -eq 0 ]
DONE=1
