#!/bin/bash
# The macOS CI job's runtime checks, run against scripts/build-local.sh
# output (.local-build/). Same assertions as .github/workflows/ci.yml:
# engine smoke (no server), mock-gateway auth + cookie reuse, pf text
# generation, vpnc-script branches (test mode, no routes touched),
# harnesses. Needs Homebrew openconnect; touches no routes and no pf.
# Verification level: CI harness, run locally (AGENTS.md).
#
# Independent checks run side by side (DESIGN.md §八十二): each uses its own
# mktemp directory and no fixed port, and most of their time is compiling a
# small Swift harness. Checks that share a fixed port or /tmp path, or that
# measure time, run one after another afterwards on a quiet machine.
# ALWAYSCONNECT_CHECK_JOBS=1 runs everything in order, as before.
set -u
REPO=$(cd "$(dirname "$0")/.." && pwd)
HELPER=$REPO/.local-build/AlwaysConnectHelper
# Parallel workers create their scratch directories inside the parent run.
TMP_ROOT=/tmp
if [ "${1:-}" = "--one" ]; then TMP_ROOT=${3:-/tmp}; fi
WORK=$(mktemp -d "$TMP_ROOT/ac-local-checks.XXXXXX") || exit 1
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
pass(){ echo "PASS $1"; }; fail(){ echo "FAIL $1"; }

# Side by side: own mktemp directory, no fixed port, no timing assertion.
PARALLEL="ffi-abi arch-guard ci-shell-guard test-jail feature-coverage test-cases test-matrix state-matrix-check signal-notify-matrix vm-regression mock-cstp-gateway egress-notification on-demand reset-network recovery-shortcut gateway-resolution
login-gateway system-roots egress-peer-probe egress-proxy-bridge connectivity-sample private-descriptors helper-client helper-installer admin-parent diagnostics-redaction boot-session drop-history approval-prompt
list-rules config-share secret-vault geo-update neighbors connections connections-ui display-consistency uninstall
privileged-bundle service-swap network-fallback sleep-wake connection-check quit settings-transport settings-recovery persisted-files upgrade-migration update-check env-isolation install-script
install-policy dns-forwarder dns-picker credential-input helper-update-race round2-app-fixes login-continuity service-restart-sync rust-notices app-notices"
# In this order, alone: port 4444 (gateway), the engine and pf checks,
# the dumped vpnc-script, ports 4463/4464 (relay), and the harnesses that
# measure waits (process sweep, session, approval wait).
SERIAL="gateway drop-episode internal-reconnect pf pfctl-parse vpnc-script vpnc-route-plan process-sweep
session state-matrix state-matrix-rest upgrade-compat helper-uid relay approval-wait ocserv-parity gateway-profiles control proxy-engine"

check_proxy-engine() {
  PROXY_ENGINE_RUN_TESTS=1 "$REPO/scripts/proxy-engine-interop-test.sh" > "$WORK/ac-proxy-engine.log" 2>&1 \
    && pass proxy-engine \
    || { fail proxy-engine; tail -40 "$WORK/ac-proxy-engine.log" || true; }
}
check_dns-picker() { "$REPO/scripts/dns-picker-test.sh" && pass dns-picker || fail dns-picker; }
check_credential-input() { "$REPO/scripts/credential-input-test.sh" && pass credential-input || fail credential-input; }
check_helper-update-race() { "$REPO/scripts/helper-update-race-test.sh" && pass helper-update-race || fail helper-update-race; }
check_round2-app-fixes() { "$REPO/scripts/round2-app-fixes-test.sh" && pass round2-app-fixes || fail round2-app-fixes; }
check_login-continuity() { "$REPO/scripts/login-continuity-test.sh" && pass login-continuity || fail login-continuity; }
check_service-restart-sync() { "$REPO/scripts/service-restart-sync-test.sh" && pass service-restart-sync || fail service-restart-sync; }
check_control() { "$REPO/scripts/control-test.sh" && pass control || fail control; }
check_ffi-abi() { python3 -I "$REPO/scripts/ffi-abi-check.py" && pass ffi-abi || fail ffi-abi; }
check_arch-guard() {
    python3 -I "$REPO/scripts/arch-guard-check.py" &&
        python3 -I "$REPO/scripts/arch-guard-check-test.py" && pass arch-guard || fail arch-guard
}
check_ci-shell-guard() {
    python3 -I "$REPO/scripts/ci-shell-guard.py" &&
        python3 -I "$REPO/scripts/ci-shell-guard-test.py" && pass ci-shell-guard || fail ci-shell-guard
}
check_test-jail() {
    python3 -I "$REPO/scripts/test-jail-guard.py" && python3 -I "$REPO/scripts/test-jail-guard-test.py" &&
        python3 -I "$REPO/scripts/test-jail-test.py" && pass test-jail || fail test-jail
}
check_test-cases() { python3 -I "$REPO/scripts/test-cases-check-test.py" && pass test-cases || fail test-cases; }
check_test-matrix() {
    python3 -I "$REPO/scripts/test-matrix-check.py" --summary &&
        python3 -I "$REPO/scripts/test-matrix-check-test.py" && pass test-matrix || fail test-matrix
}
check_state-matrix-check() { python3 -I "$REPO/scripts/state-matrix-check.py" && pass state-matrix-check || fail state-matrix-check; }
check_signal-notify-matrix() { "$REPO/scripts/signal-and-notify-matrix-test.sh" > "$WORK/ac-signal-notify-matrix.log" 2>&1 && pass signal-notify-matrix || { fail signal-notify-matrix; tail -30 "$WORK/ac-signal-notify-matrix.log" || true; }; }
check_mock-cstp-gateway() {
    python3 -I "$REPO/scripts/mock-cstp-gateway-test.py" && pass mock-cstp-gateway || fail mock-cstp-gateway
}
check_vm-regression() {
    # Discovery includes test_scheduled.py. The schedule tests stub all guest starts.
    # Discovery includes the change selector and read-only plan tests.
    python3 -B -m unittest discover -s "$REPO/scripts/vm-tests" -p 'test_*.py' &&
        ruby "$REPO/scripts/vm-tests/test_guest_batch_worker.rb" &&
        ruby "$REPO/scripts/tun-crash-measurement-test.rb" &&
        ruby "$REPO/scripts/tun-checkup-id-test.rb" &&
        ruby "$REPO/scripts/proxy-perf-samples-test.rb" && pass vm-regression || fail vm-regression
}
check_feature-coverage() { "$REPO/scripts/feature-coverage-check-test.sh" && pass feature-coverage || fail feature-coverage; }
check_egress-notification() { "$REPO/scripts/egress-notification-test.sh" && pass egress-notification || fail egress-notification; }
check_on-demand() { "$REPO/scripts/on-demand-test.sh" && pass on-demand || fail on-demand; }
# 1 smoke, 2 mock gateway
check_gateway() {
local smoke="$WORK/smoke" gateway="$WORK/gateway"
mkdir "$smoke" "$gateway"
OUT=$(printf 'x\n' | "$HELPER" run-once --server https://127.0.0.1:9 --user nobody --script /usr/bin/true --max-attempts 2 --no-routes --cookie-store "$smoke/session.json" --support-dir "$smoke" 2>&1); E=$?
[ $E -eq 3 ] && echo "$OUT" | grep -q "STATE authenticating" && echo "$OUT" | grep -q "TERMINAL attempts-exhausted" && pass smoke || { fail smoke; echo "$OUT" | tail -20; }
D="$WORK/ac-mock"; mkdir "$D"
openssl req -x509 -newkey rsa:2048 -keyout "$D/ca-key.pem" -out "$D/ca-cert.pem" -days 2 -nodes -subj "/CN=Mock Test CA" 2>/dev/null
openssl req -newkey rsa:2048 -keyout "$D/server-key.pem" -out "$D/server.csr" -nodes -subj "/CN=localhost" 2>/dev/null
printf "subjectAltName=IP:127.0.0.1,DNS:localhost" > "$D/server.ext"
openssl x509 -req -in "$D/server.csr" -CA "$D/ca-cert.pem" -CAkey "$D/ca-key.pem" -CAcreateserial -out "$D/server-cert.pem" -days 2 -extfile "$D/server.ext" 2>/dev/null
python3 "$REPO/core/scripts/mock-anyconnect.py" 4444 "$D/server-cert.pem" "$D/server-key.pem" "$D/ca-cert.pem" >"$D/mock.log" 2>&1 & MP=$!
for _ in $(seq 1 20); do nc -z 127.0.0.1 4444 2>/dev/null && break; sleep 0.5; done
O="$gateway/out.txt"
printf 'testpass\n' | "$HELPER" run-once --server https://127.0.0.1:4444 --user testuser --cafile "$D/ca-cert.pem" --script /usr/bin/true --max-attempts 3 --no-routes --debug-child-output --cookie-store "$gateway/session.json" --support-dir "$gateway" > "$O" 2>&1 & RP=$!
( sleep 120; kill $RP 2>/dev/null ) & WP=$!
wait $RP; E=$?; kill $WP 2>/dev/null; kill $MP 2>/dev/null
[ "$E" = 3 ] && grep -q "credential password" "$O" && grep -q "credential cookie" "$O" && grep -q "TERMINAL attempts-exhausted" "$O" && grep -q mockcookie123 "$gateway/session.json" && pass mock-gateway || { fail "mock-gateway exit=$E"; tail -30 "$O"; }
grep -q 'testpass' "$O" && fail "password leaked into output" || pass "no-password-in-output"
}
# 2b established tunnel: hook -> connected, drop -> reconnecting, cookie reuse
check_drop-episode() {
local drop="$WORK/drop"
mkdir "$drop"
OUT=$(printf 'pw\n' | "$REPO/core/scripts/with-mock-pf.sh" "$HELPER" run-once --server https://gw.invalid --user u --max-attempts 3 --no-routes --openconnect "$REPO/core/scripts/fake-openconnect.sh" --cookie-store "$drop/session.json" --support-dir "$drop" 2>&1); E=$?
[ $E -eq 3 ] && echo "$OUT" | grep -q "^STATE connected tunnel up" \
  && echo "$OUT" | grep -q "^STATE reconnecting dropped, retrying" \
  && echo "$OUT" | grep -q "^STATE reconnecting spawning openconnect (attempt 2, credential cookie)" \
  && grep -q fakecookie42 "$drop/session.json" && pass drop-episode || { fail drop-episode; echo "$OUT" | grep -E "^(STATE|TERMINAL)"; }
}
# 2b an internal reconnect is reported as reconnecting, then connected (§28.1)
check_internal-reconnect() {
local reconnect="$WORK/internal-reconnect"
OUT=$(printf 'pw\n' | FAKE_INTERNAL_RECONNECT=1 "$REPO/core/scripts/with-mock-pf.sh" "$HELPER" run-once --server https://gw.invalid --user u --max-attempts 1 --no-routes --openconnect "$REPO/core/scripts/fake-openconnect.sh" --cookie-store "$reconnect/session.json" --support-dir "$reconnect" 2>&1)
echo "$OUT" | awk '/^STATE reconnecting 隧道断了，正在重连/ { waiting=1; next }
  waiting && /^STATE connected tunnel up/ { recovered=1; exit }
  END { exit !recovered }' \
  && echo "$OUT" | grep -q "^STATE reconnecting 隧道断了，正在重连" && pass internal-reconnect \
  || { fail internal-reconnect; echo "$OUT" | grep -E "^(STATE|TERMINAL)"; }
}
# 3 pf
check_pf() {
"$HELPER" generate-pf --phys en0 --tun utun5 --gateway 203.0.113.10 --allow 192.168.0.0/16 | grep -q "block drop out quick all" && \
"$HELPER" generate-pf --phys en0 --tun utun5 --gateway 203.0.113.10 --allow 192.168.0.0/16 --connected | grep -q "pass out quick on en0 all" && \
! "$HELPER" generate-pf --phys en0 --tun utun5 --allow 192.168.0.0/16 2>/dev/null && pass pf || fail pf
}
# 3b pfctl itself parses both sets under the real anchor (-n: no load, no root)
check_pfctl-parse() {
PFOK=1
for C in "" --connected "--dns 192.168.1.1,fd00::1 --direct-table"; do
  "$HELPER" generate-pf --phys en0 --tun utun5 --gateway 203.0.113.10 --allow 192.168.0.0/16 $C > "$WORK/ac-pf.conf"
  pfctl -n -a com.apple/300.AlwaysConnect -f "$WORK/ac-pf.conf" 2>/dev/null || PFOK=0
done
[ $PFOK = 1 ] && pass pfctl-parse || fail pfctl-parse
}
# 4 vpnc-script
S="$WORK/ac-vpnc-script.sh"
check_vpnc-script() {
"$HELPER" dump-script > "$S"; chmod +x "$S"
( export TUNDEV=utun9 VPNGATEWAY=10.0.0.1 ALWAYSCONNECT_NO_ROUTES=1
  head -1 "$S" | grep -q '#!/bin/sh' || exit 1
  env -u ALWAYSCONNECT_MANUAL_FLAG_PATH "$S" disconnect | grep -q 'AC_HOOK disconnect-held' || exit 2
  ALWAYSCONNECT_MANUAL_FLAG_PATH="$WORK/ac-manual-flag-missing" "$S" disconnect | grep -q 'AC_HOOK disconnect-held' || exit 3
  touch "$WORK/ac-manual-flag-present"
  ALWAYSCONNECT_MANUAL_FLAG_PATH="$WORK/ac-manual-flag-present" "$S" disconnect | grep -q 'AC_HOOK disconnect-manual' || exit 4
  rm -f "$WORK/ac-manual-flag-present"
  "$S" connect | grep -q 'AC_HOOK connect tun=utun9 gateway=10.0.0.1' || exit 5
  INTERNAL_IP4_DNS="8.8.8.8 1.1.1.1" "$S" connect | grep -q 'AC_HOOK connect tun=utun9 gateway=10.0.0.1 dns=8.8.8.8,1.1.1.1' || exit 6
  ALWAYSCONNECT_GATEWAY_IP=198.51.100.7 VPNGATEWAY=127.0.0.1 "$S" connect | grep -q 'gateway=198.51.100.7' || exit 8
  "$S" pre-init && "$S" attempt-reconnect && "$S" bogus-reason || exit 7 ) && pass vpnc-script || fail "vpnc-script rc=$?"
}
check_reset-network() { "$REPO/scripts/reset-network-test.sh" && pass reset-network || fail reset-network; }
check_recovery-shortcut() { "$REPO/scripts/recovery-shortcut-test.sh" && pass recovery-shortcut || fail recovery-shortcut; }
check_gateway-resolution() { "$REPO/scripts/gateway-resolution-test.sh" && pass gateway-resolution || fail gateway-resolution; }
check_login-gateway() { "$REPO/scripts/login-gateway-test.sh" && pass login-gateway || fail login-gateway; }
check_system-roots() { "$REPO/scripts/system-roots-test.sh" "$HELPER" && pass system-roots || fail system-roots; }
check_egress-peer-probe() { "$REPO/scripts/egress-peer-probe-test.sh" && pass egress-peer-probe || fail egress-peer-probe; }
check_egress-proxy-bridge() { "$REPO/scripts/egress-proxy-bridge-test.sh" && pass egress-proxy-bridge || fail egress-proxy-bridge; }
check_connectivity-sample() { python3 "$REPO/core/scripts/connectivity-sample-test.py" && pass connectivity-sample || fail connectivity-sample; }
check_private-descriptors() { "$REPO/scripts/private-descriptors-test.sh" && pass private-descriptors || fail private-descriptors; }
# 4b vpnc-script route plan (stubbed route/ifconfig/scutil, routes ON).
check_vpnc-route-plan() {
    if [ ! -x "$S" ]; then
        "$HELPER" dump-script > "$S" && chmod +x "$S" || { fail vpnc-route-plan; return; }
    fi
    "$REPO/core/scripts/vpnc-route-plan-test.sh" "$S" > "$WORK/ac-route-plan.log" 2>&1 &&
        pass vpnc-route-plan || { fail vpnc-route-plan; grep -v '^AC-SCRIPT' "$WORK/ac-route-plan.log"; }
}
# 4d2 quit cleanup: ending every descendant process (§23.11)
check_process-sweep() { "$REPO/scripts/process-sweep-test.sh" > "$WORK/ac-process-sweep.log" 2>&1 && pass process-sweep || { fail process-sweep; grep FAIL "$WORK/ac-process-sweep.log" || true; }; }
# 4d3a who may drive the root background service (§36.3)
check_helper-client() { "$REPO/scripts/helper-client-test.sh" > "$WORK/ac-helper-client.log" 2>&1 && pass helper-client || { fail helper-client; grep -E "FAIL" "$WORK/ac-helper-client.log" || tail -5 "$WORK/ac-helper-client.log"; }; }
check_helper-installer() { "$REPO/scripts/helper-installer-test.sh" && pass helper-installer || fail helper-installer; }
check_admin-parent() { "$REPO/scripts/admin-parent-test.sh" && pass admin-parent || fail admin-parent; }
check_diagnostics-redaction() { "$REPO/scripts/diagnostics-redaction-test.sh" > "$WORK/ac-diag-redaction.log" 2>&1 && pass diagnostics-redaction || { fail diagnostics-redaction; grep FAIL "$WORK/ac-diag-redaction.log" || true; }; }
# 4d3 boot staleness: no blocking set from an earlier boot (§23.12)
check_boot-session() { "$REPO/scripts/boot-session-test.sh" > "$WORK/ac-boot-session.log" 2>&1 && pass boot-session || { fail boot-session; grep FAIL "$WORK/ac-boot-session.log" || true; }; }
# 4d4 drop history: episodes, outcomes, retries, old records (§21.22)
check_drop-history() { "$REPO/scripts/drop-history-test.sh" > "$WORK/ac-drop-history.log" 2>&1 && pass drop-history || { fail drop-history; grep FAIL "$WORK/ac-drop-history.log" || true; }; }
# 4d5 approval card: when it shows, updates, finishes, hides (§29)
check_approval-prompt() { "$REPO/scripts/approval-prompt-test.sh" > "$WORK/ac-approval-prompt.log" 2>&1 && pass approval-prompt || { fail approval-prompt; grep FAIL "$WORK/ac-approval-prompt.log" || true; }; }
check_list-rules() { "$REPO/scripts/list-rules-test.sh" > "$WORK/ac-list-rules.log" 2>&1 && pass list-rules || { fail list-rules; grep FAIL "$WORK/ac-list-rules.log" || true; }; }
check_config-share() { "$REPO/scripts/config-share-test.sh" > "$WORK/ac-config-share.log" 2>&1 && pass config-share || { fail config-share; grep FAIL "$WORK/ac-config-share.log" || true; }; }
check_secret-vault() { "$REPO/scripts/secret-vault-test.sh" > "$WORK/ac-secret-vault.log" 2>&1 && pass secret-vault || { fail secret-vault; grep FAIL "$WORK/ac-secret-vault.log" || true; }; }
check_geo-update() { "$REPO/scripts/geo-update-test.sh" > "$WORK/ac-geo-update.log" 2>&1 && pass geo-update || { fail geo-update; grep FAIL "$WORK/ac-geo-update.log" || true; }; }
check_neighbors() { "$REPO/scripts/neighbors-test.sh" > "$WORK/ac-neighbors.log" 2>&1 && pass neighbors || { fail neighbors; grep FAIL "$WORK/ac-neighbors.log" || true; }; }
check_connections() { "$REPO/scripts/connections-test.sh" > "$WORK/ac-connections.log" 2>&1 && pass connections || { fail connections; grep FAIL "$WORK/ac-connections.log" || true; }; }
check_connections-ui() { "$REPO/scripts/connections-ui-test.sh" && pass connections-ui || fail connections-ui; }
check_display-consistency() { "$REPO/scripts/display-consistency-test.sh" && pass display-consistency || fail display-consistency; }
check_uninstall() { "$REPO/scripts/uninstall-test.sh" > "$WORK/ac-uninstall.log" 2>&1 && pass uninstall || { fail uninstall; grep FAIL "$WORK/ac-uninstall.log" || true; }; }
check_privileged-bundle() { "$REPO/scripts/privileged-bundle-test.sh" && pass privileged-bundle || fail privileged-bundle; }
check_service-swap() { "$REPO/scripts/service-swap-test.sh" > "$WORK/ac-service-swap.log" 2>&1 && pass service-swap || { fail service-swap; grep FAIL "$WORK/ac-service-swap.log" || true; }; }
check_network-fallback() { "$REPO/scripts/network-fallback-test.sh" && pass network-fallback || fail network-fallback; }
check_sleep-wake() { "$REPO/scripts/sleep-wake-test.sh" && pass sleep-wake || fail sleep-wake; }
check_connection-check() { "$REPO/scripts/connection-check-test.sh" > "$WORK/ac-connection-check.log" 2>&1 && pass connection-check || { fail connection-check; grep FAIL "$WORK/ac-connection-check.log" || true; }; }
check_quit() { "$REPO/scripts/quit-test.sh" > "$WORK/ac-quit.log" 2>&1 && pass quit || { fail quit; grep FAIL "$WORK/ac-quit.log" || true; }; }
check_settings-transport() { "$REPO/scripts/settings-transport-test.sh" && pass settings-transport || fail settings-transport; }
check_settings-recovery() { "$REPO/scripts/settings-recovery-test.sh" > "$WORK/ac-settings-recovery.log" 2>&1 && pass settings-recovery || { fail settings-recovery; grep FAIL "$WORK/ac-settings-recovery.log" || tail -20 "$WORK/ac-settings-recovery.log"; }; }
check_persisted-files() { "$REPO/scripts/persisted-files-test.sh" > "$WORK/ac-persisted-files.log" 2>&1 && pass persisted-files || { fail persisted-files; grep FAIL "$WORK/ac-persisted-files.log" || tail -20 "$WORK/ac-persisted-files.log"; }; }
check_upgrade-migration() { "$REPO/scripts/upgrade-migration-test.sh" > "$WORK/ac-upgrade-migration.log" 2>&1 && pass upgrade-migration || { fail upgrade-migration; grep FAIL "$WORK/ac-upgrade-migration.log" || tail -20 "$WORK/ac-upgrade-migration.log"; }; }
check_update-check() { "$REPO/scripts/update-check-test.sh" > "$WORK/ac-update-check.log" 2>&1 && pass update-check || { fail update-check; grep FAIL "$WORK/ac-update-check.log" || true; }; }
check_env-isolation() { "$REPO/scripts/env-isolation-test.sh" > "$WORK/ac-env-isolation.log" 2>&1 && pass env-isolation || { fail env-isolation; grep FAIL "$WORK/ac-env-isolation.log" || tail -20 "$WORK/ac-env-isolation.log"; }; }
check_install-script() { "$REPO/scripts/install-test.sh" > "$WORK/ac-install.log" 2>&1 && pass install-script || { fail install-script; grep FAIL "$WORK/ac-install.log" || true; }; }
check_install-policy() { "$REPO/scripts/install-policy-test.sh" && pass install-policy || fail install-policy; }
# 4d4 background-service lifecycle: disconnect / release paths (§二十五)
check_session() { "$REPO/scripts/session-test.sh" > "$WORK/ac-session.log" 2>&1 && pass session || { fail session; grep -E "^FAIL|^==" "$WORK/ac-session.log" || true; }; }
check_state-matrix() { "$REPO/scripts/state-matrix-test.sh" > "$WORK/ac-state-matrix.log" 2>&1 && pass state-matrix || { fail state-matrix; grep -E "^FAIL|^==" "$WORK/ac-state-matrix.log" || true; }; }
check_upgrade-compat() { "$REPO/scripts/upgrade-compat-test.sh" > "$WORK/ac-upgrade-compat.log" 2>&1 && pass upgrade-compat || { fail upgrade-compat; grep -E "^FAIL|^==" "$WORK/ac-upgrade-compat.log" || true; }; }
check_state-matrix-rest() { "$REPO/scripts/state-matrix-rest-test.sh" > "$WORK/ac-state-matrix-rest.log" 2>&1 && pass state-matrix-rest || { fail state-matrix-rest; grep -E "^FAIL|^==" "$WORK/ac-state-matrix-rest.log" || true; }; }
check_helper-uid() { "$REPO/scripts/helper-uid-test.sh" && pass helper-uid || fail helper-uid; }
# 4f DNS forwarder for the domain split (DESIGN.md §26.4), loopback fake upstreams
check_dns-forwarder() { "$REPO/scripts/dns-forwarder-test.sh" > "$WORK/ac-dns-forwarder.log" 2>&1 && pass dns-forwarder || { fail dns-forwarder; grep -E "^FAIL" "$WORK/ac-dns-forwarder.log"; }; }
# 4e certificate relay: framing, local mutual TLS, engine through the relay
check_relay() {
"$REPO/scripts/relay-test.sh" "$HELPER" > "$WORK/ac-relay.log" 2>&1 && pass relay || { fail relay; grep -E "^FAIL|SKIP" "$WORK/ac-relay.log"; }
grep -q "^SKIP" "$WORK/ac-relay.log" && echo "  (relay skipped: $(grep ^SKIP "$WORK/ac-relay.log"))" || true
}
check_approval-wait() { "$REPO/scripts/approval-wait-test.sh" "$HELPER" > "$WORK/ac-approval-wait.log" 2>&1 && pass approval-wait || { fail approval-wait; grep -E "^FAIL|SKIP|^(STATE|TERMINAL)" "$WORK/ac-approval-wait.log"; }; }
check_ocserv-parity() { python3 -I "$REPO/scripts/ocserv-parity-test.py" --mode mock-only > "$WORK/ac-ocserv-parity.log" 2>&1 && pass ocserv-parity || { fail ocserv-parity; tail -40 "$WORK/ac-ocserv-parity.log" || true; }; }
check_gateway-profiles() { "$REPO/scripts/gateway-profiles-test.sh" "$HELPER" > "$WORK/ac-gateway-profiles.log" 2>&1 && pass gateway-profiles || { fail gateway-profiles; grep -E "^FAIL|SKIP|^(STATE|TERMINAL)" "$WORK/ac-gateway-profiles.log"; }; }
# 4g third-party notices (DESIGN.md §三十四): Rust list matches Cargo.lock,
# and the built App carries the notices, licence texts and source list.
check_rust-notices() { "$REPO/scripts/make-rust-notices.sh" --check > "$WORK/ac-notices.log" 2>&1 && pass rust-notices || { fail rust-notices; cat "$WORK/ac-notices.log"; }; }
check_app-notices() {
RES=$REPO/.local-build/AlwaysConnect.app/Contents/Resources
NOK=1
for f in THIRD_PARTY_NOTICES.md RESPONSIBLE-USE.md LICENSE.txt third_party/rust-crates.txt third_party/licenses/LGPL-2.1.txt \
         third_party/licenses/v2fly-domain-list-community.txt third_party/licenses/sing-box-GPL-3.0.txt; do [ -s "$RES/$f" ] || { echo "  missing $f"; NOK=0; }; done
[ ! -e "$RES/hysteria" ] || { echo "  legacy hysteria directory must not exist in bundle"; NOK=0; }
[ -z "$(find "$REPO/.local-build/AlwaysConnect.app" -name 'sing-box-test-server' -print -quit)" ] || { echo "  test-only sing-box-test-server must not exist in bundle"; NOK=0; }
if [ -x "$RES/proxy-engine/bin/alwaysconnect-proxy" ]; then
  codesign --verify --strict "$RES/proxy-engine/bin/alwaysconnect-proxy" || { echo "  proxy-engine codesign verify failed"; NOK=0; }
  for f in VERSIONS SOURCES README-GPL.txt licenses/sing-box/LICENSE licenses/GPL-3.0.txt; do
    [ -s "$RES/proxy-engine/$f" ] || { echo "  missing proxy-engine/$f"; NOK=0; }; done
  for p in "$REPO"/third_party/sing-box/patches/*.patch; do
    [ -s "$RES/proxy-engine/patches/$(basename "$p")" ] || { echo "  missing proxy-engine/patches/$(basename "$p")"; NOK=0; }; done
  grep -q "^sing-box .* https://" "$RES/proxy-engine/SOURCES" || { echo "  no sing-box source line"; NOK=0; }
  ! grep -q "sudo /bin/bash.*dev-helper.sh" "$RES/proxy-engine/README-GPL.txt" || { echo "  unsafe sudo guidance in README-GPL.txt"; NOK=0; }
else
  echo "  missing proxy-engine/bin/alwaysconnect-proxy"; NOK=0
fi
[ -x "$RES/openconnect/bin/alwaysconnect-gate" ] &&
  codesign --verify --strict "$RES/openconnect/bin/alwaysconnect-gate" &&
  pass egress-gate-bundle || fail egress-gate-bundle
if [ -x "$RES/openconnect/bin/openconnect" ]; then
  for f in SOURCES README-LGPL.txt licenses/LGPL-2.1.txt licenses/LGPL-3.0.txt licenses/GPL-2.0.txt licenses/GPL-3.0.txt; do
    [ -s "$RES/openconnect/$f" ] || { echo "  missing openconnect/$f"; NOK=0; }; done
  # Every bundled library has a source line.
  grep -q "^openconnect .* https://" "$RES/openconnect/SOURCES" || { echo "  no openconnect source line"; NOK=0; }
  # Replaced LGPL components require deliberate Terminal installation;
  # automatic management correctly refuses a broken bundle seal.
  grep -Fq 'sudo /bin/bash "$APP/Contents/Resources/dev-helper.sh" install' "$RES/openconnect/README-LGPL.txt" \
    && ! grep -Eq 'and click|App settings, which copies' "$RES/openconnect/README-LGPL.txt" \
    || { echo "  obsolete LGPL component installation guidance"; NOK=0; }
fi
[ $NOK = 1 ] && pass app-notices || fail app-notices
}

# One check by name (the parallel workers call the script this way).
if [ "${1:-}" = "--one" ]; then
  "check_$2"
  DONE=1
  exit 0
fi

JOBS=${ALWAYSCONNECT_CHECK_JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || echo 2)}
[ "$JOBS" -ge 1 ] 2>/dev/null || JOBS=1
[ "$JOBS" -le 6 ] || JOBS=6   # each worker may compile a Swift harness
LOGS="$WORK/logs"
mkdir "$LOGS" || exit 1
STARTED=$(date +%s)
# The whole run must leave the installed App, its files and settings alone,
# also from the checks that do not run inside the test sandbox (DESIGN §168).
python3 -I "$REPO/scripts/test_jail.py" --snapshot "$WORK/real-paths.json" || exit 1
if [ "$JOBS" -gt 1 ]; then
  # shellcheck disable=SC2086
  printf '%s\n' $PARALLEL | xargs -P "$JOBS" -I{} sh -c 't0=$(date +%s); "$1" --one "$2" "$3" > "$3/logs/$2.log" 2>&1; [ "${GITHUB_ACTIONS:-}" = true ] && echo "  [parallel] $2 ($(( $(date +%s) - t0 ))s)" >&2; true' _ "$0" {} "$WORK"
  for name in $SERIAL; do
    t0=$(date +%s)
    "check_$name" > "$LOGS/$name.log" 2>&1
    [ "${GITHUB_ACTIONS:-}" = true ] && echo "  [serial] $name ($(( $(date +%s) - t0 ))s)" >&2 || true
  done
else
  for name in $PARALLEL $SERIAL; do "check_$name" > "$LOGS/$name.log" 2>&1; done
fi
# Results in a fixed order, whatever finished first.
EXPECTED_CHECKS=0
PASSED_CHECKS=0
for name in $PARALLEL $SERIAL; do
  EXPECTED_CHECKS=$((EXPECTED_CHECKS + 1))
  if [ ! -f "$LOGS/$name.log" ]; then
    echo "FAIL $name (did not run)"
  else
    cat "$LOGS/$name.log"
    if grep -q "^PASS " "$LOGS/$name.log" && ! grep -q "^FAIL " "$LOGS/$name.log"; then
      PASSED_CHECKS=$((PASSED_CHECKS + 1))
    elif ! grep -q "^FAIL " "$LOGS/$name.log"; then
      echo "FAIL $name (exited without PASS marker)"
    fi
  fi
done > "$LOGS/all.txt"
python3 -I "$REPO/scripts/test_jail.py" --compare "$WORK/real-paths.json" > "$LOGS/real-paths.txt" 2>&1 ||
  sed 's/^/FAIL real-installation: /' "$LOGS/real-paths.txt" >> "$LOGS/all.txt"
cat "$LOGS/all.txt"
FAILS=$(grep -c "^FAIL " "$LOGS/all.txt" || true)
echo "checks ran with $JOBS worker(s) in $(( $(date +%s) - STARTED ))s"
echo "FAILS=$FAILS"
if [ "$FAILS" -ne 0 ] || [ "$PASSED_CHECKS" -ne "$EXPECTED_CHECKS" ]; then
  echo "FAIL local-checks count mismatch: passed=$PASSED_CHECKS expected=$EXPECTED_CHECKS fails=$FAILS" >&2
  exit 1
fi
echo "LOCAL_CHECKS_COMPLETE expected=$EXPECTED_CHECKS passed=$PASSED_CHECKS failed=0"
DONE=1
