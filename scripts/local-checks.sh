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
pass(){ echo "PASS $1"; }; fail(){ echo "FAIL $1"; }

# Side by side: own mktemp directory, no fixed port, no timing assertion.
PARALLEL="ffi-abi feature-coverage test-cases vm-regression egress-notification on-demand reset-network-plan recovery-shortcut gateway-resolution
login-gateway egress-peer-probe egress-proxy-bridge connectivity-sample private-descriptors cisco-engine
cisco-traffic helper-client admin-parent diagnostics-redaction boot-session drop-history approval-prompt
list-rules config-share secret-vault geo-update neighbors connections connections-ui uninstall
privileged-bundle service-swap network-fallback connection-check quit settings-transport update-check install-script
install-policy dns-forwarder rust-notices app-notices"
# In this order, alone: port 4444 and /tmp/ac-engine-test (gateway),
# /tmp/ac-pf.conf, the dumped vpnc-script, ports 4463/4464 (relay), and
# the harnesses that measure waits (process sweep, session, approval wait).
SERIAL="gateway drop-episode internal-reconnect pf pfctl-parse vpnc-script vpnc-route-plan process-sweep
session helper-uid relay approval-wait control"

check_control() { "$REPO/scripts/control-test.sh" && pass control || fail control; }
check_ffi-abi() { python3 -I "$REPO/scripts/ffi-abi-check.py" && pass ffi-abi || fail ffi-abi; }
check_test-cases() { python3 -I "$REPO/scripts/test-cases-check-test.py" && pass test-cases || fail test-cases; }
check_vm-regression() {
    python3 -B -m unittest discover -s "$REPO/scripts/vm-tests" -p 'test_*.py' &&
        ruby "$REPO/scripts/vm-tests/test_guest_batch_worker.rb" && pass vm-regression || fail vm-regression
}
check_feature-coverage() { "$REPO/scripts/feature-coverage-check-test.sh" && pass feature-coverage || fail feature-coverage; }
check_egress-notification() { "$REPO/scripts/egress-notification-test.sh" && pass egress-notification || fail egress-notification; }
check_on-demand() { "$REPO/scripts/on-demand-test.sh" && pass on-demand || fail on-demand; }
# 1 smoke, 2 mock gateway
check_gateway() {
rm -rf /tmp/ac-engine-test && mkdir -p /tmp/ac-engine-test
OUT=$(printf 'x\n' | "$HELPER" run-once --server https://127.0.0.1:9 --user nobody --max-attempts 2 --no-routes --cookie-store /tmp/ac-engine-test/session.json --support-dir /tmp/ac-engine-test 2>&1); E=$?
[ $E -eq 3 ] && echo "$OUT" | grep -q "STATE authenticating" && echo "$OUT" | grep -q "TERMINAL attempts-exhausted" && pass smoke || { fail smoke; echo "$OUT" | tail -20; }
D=/tmp/ac-mock; rm -rf $D; mkdir -p $D
openssl req -x509 -newkey rsa:2048 -keyout $D/ca-key.pem -out $D/ca-cert.pem -days 2 -nodes -subj "/CN=Mock Test CA" 2>/dev/null
openssl req -newkey rsa:2048 -keyout $D/server-key.pem -out $D/server.csr -nodes -subj "/CN=localhost" 2>/dev/null
printf "subjectAltName=IP:127.0.0.1,DNS:localhost" > $D/server.ext
openssl x509 -req -in $D/server.csr -CA $D/ca-cert.pem -CAkey $D/ca-key.pem -CAcreateserial -out $D/server-cert.pem -days 2 -extfile $D/server.ext 2>/dev/null
python3 "$REPO/core/scripts/mock-anyconnect.py" 4444 $D/server-cert.pem $D/server-key.pem $D/ca-cert.pem >$D/mock.log 2>&1 & MP=$!
for _ in $(seq 1 20); do nc -z 127.0.0.1 4444 2>/dev/null && break; sleep 0.5; done
rm -rf /tmp/ac-engine-test && mkdir -p /tmp/ac-engine-test
printf 'testpass\n' | "$HELPER" run-once --server https://127.0.0.1:4444 --user testuser --cafile $D/ca-cert.pem --max-attempts 3 --no-routes --debug-child-output --cookie-store /tmp/ac-engine-test/session.json --support-dir /tmp/ac-engine-test > /tmp/ac-engine-test/out.txt 2>&1 & RP=$!
( sleep 120; kill $RP 2>/dev/null ) & WP=$!
wait $RP; E=$?; kill $WP 2>/dev/null; kill $MP 2>/dev/null
O=/tmp/ac-engine-test/out.txt
[ "$E" = 3 ] && grep -q "credential password" $O && grep -q "credential cookie" $O && grep -q "TERMINAL attempts-exhausted" $O && grep -q mockcookie123 /tmp/ac-engine-test/session.json && pass mock-gateway || { fail "mock-gateway exit=$E"; tail -30 $O; }
grep -q 'testpass' $O && fail "password leaked into output" || pass "no-password-in-output"
}
# 2b established tunnel: hook -> connected, drop -> reconnecting, cookie reuse
check_drop-episode() {
rm -rf /tmp/ac-drop && mkdir -p /tmp/ac-drop
OUT=$(printf 'pw\n' | "$REPO/core/scripts/with-mock-pf.sh" "$HELPER" run-once --server https://gw.invalid --user u --max-attempts 3 --no-routes --openconnect "$REPO/core/scripts/fake-openconnect.sh" --cookie-store /tmp/ac-drop/session.json --support-dir /tmp/ac-drop 2>&1); E=$?
[ $E -eq 3 ] && echo "$OUT" | grep -q "^STATE connected tunnel up" \
  && echo "$OUT" | grep -q "^STATE reconnecting dropped, retrying" \
  && echo "$OUT" | grep -q "^STATE reconnecting spawning openconnect (attempt 2, credential cookie)" \
  && grep -q fakecookie42 /tmp/ac-drop/session.json && pass drop-episode || { fail drop-episode; echo "$OUT" | grep -E "^(STATE|TERMINAL)"; }
}
# 2b an internal reconnect is reported as reconnecting, then connected (§28.1)
check_internal-reconnect() {
rm -rf /tmp/ac-irc; OUT=$(printf 'pw\n' | FAKE_INTERNAL_RECONNECT=1 "$REPO/core/scripts/with-mock-pf.sh" "$HELPER" run-once --server https://gw.invalid --user u --max-attempts 1 --no-routes --openconnect "$REPO/core/scripts/fake-openconnect.sh" --cookie-store /tmp/ac-irc/session.json --support-dir /tmp/ac-irc 2>&1)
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
for C in "" --connected --allow-dns "--dns 192.168.1.1,fd00::1 --direct-table"; do
  "$HELPER" generate-pf --phys en0 --tun utun5 --gateway 203.0.113.10 --allow 192.168.0.0/16 $C > /tmp/ac-pf.conf
  pfctl -n -a com.apple/300.AlwaysConnect -f /tmp/ac-pf.conf 2>/dev/null || PFOK=0
done
[ $PFOK = 1 ] && pass pfctl-parse || fail pfctl-parse
}
# 4 vpnc-script
S=/tmp/ac-vpnc-script.sh
check_vpnc-script() {
"$HELPER" dump-script > $S; chmod +x $S
( export TUNDEV=utun9 VPNGATEWAY=10.0.0.1 ALWAYSCONNECT_NO_ROUTES=1
  head -1 $S | grep -q '#!/bin/sh' || exit 1
  env -u ALWAYSCONNECT_MANUAL_FLAG_PATH $S disconnect | grep -q 'AC_HOOK disconnect-held' || exit 2
  ALWAYSCONNECT_MANUAL_FLAG_PATH=/tmp/ac-manual-flag-missing $S disconnect | grep -q 'AC_HOOK disconnect-held' || exit 3
  touch /tmp/ac-manual-flag-present
  ALWAYSCONNECT_MANUAL_FLAG_PATH=/tmp/ac-manual-flag-present $S disconnect | grep -q 'AC_HOOK disconnect-manual' || exit 4
  rm -f /tmp/ac-manual-flag-present
  $S connect | grep -q 'AC_HOOK connect tun=utun9 gateway=10.0.0.1' || exit 5
  INTERNAL_IP4_DNS="8.8.8.8 1.1.1.1" $S connect | grep -q 'AC_HOOK connect tun=utun9 gateway=10.0.0.1 dns=8.8.8.8,1.1.1.1' || exit 6
  ALWAYSCONNECT_GATEWAY_IP=198.51.100.7 VPNGATEWAY=127.0.0.1 $S connect | grep -q 'gateway=198.51.100.7' || exit 8
  $S pre-init && $S attempt-reconnect && $S bogus-reason || exit 7 ) && pass vpnc-script || fail "vpnc-script rc=$?"
}
check_reset-network-plan() { "$REPO/scripts/reset-network-test.sh" && pass reset-network-plan || fail reset-network-plan; }
check_recovery-shortcut() { "$REPO/scripts/recovery-shortcut-test.sh" && pass recovery-shortcut || fail recovery-shortcut; }
check_gateway-resolution() { "$REPO/scripts/gateway-resolution-test.sh" && pass gateway-resolution || fail gateway-resolution; }
check_login-gateway() { "$REPO/scripts/login-gateway-test.sh" && pass login-gateway || fail login-gateway; }
check_egress-peer-probe() { "$REPO/scripts/egress-peer-probe-test.sh" && pass egress-peer-probe || fail egress-peer-probe; }
check_egress-proxy-bridge() { "$REPO/scripts/egress-proxy-bridge-test.sh" && pass egress-proxy-bridge || fail egress-proxy-bridge; }
check_connectivity-sample() { python3 "$REPO/core/scripts/connectivity-sample-test.py" && pass connectivity-sample || fail connectivity-sample; }
check_private-descriptors() { "$REPO/scripts/private-descriptors-test.sh" && pass private-descriptors || fail private-descriptors; }
# 4b vpnc-script route plan (stubbed route/ifconfig/scutil, routes ON); after vpnc-script dumped $S
check_vpnc-route-plan() { "$REPO/core/scripts/vpnc-route-plan-test.sh" $S > /tmp/ac-route-plan.log 2>&1 && pass vpnc-route-plan || { fail vpnc-route-plan; grep -v '^AC-SCRIPT' /tmp/ac-route-plan.log; }; }
# 4c Cisco engine against a fake Cisco CLI
check_cisco-engine() { "$REPO/scripts/cisco-engine-test.sh" > /tmp/ac-cisco-engine.log 2>&1 && pass cisco-engine || { fail cisco-engine; grep -E "MISSING|UNEXPECTED|error" /tmp/ac-cisco-engine.log; }; }
# 4d Cisco session traffic parser (no live Cisco required)
check_cisco-traffic() { "$REPO/scripts/cisco-traffic-test.sh" && pass cisco-traffic || fail cisco-traffic; }
# 4d2 quit cleanup: ending every descendant process (§23.11)
check_process-sweep() { "$REPO/scripts/process-sweep-test.sh" > /tmp/ac-process-sweep.log 2>&1 && pass process-sweep || { fail process-sweep; grep FAIL /tmp/ac-process-sweep.log || true; }; }
# 4d3a who may drive the root background service (§36.3)
check_helper-client() { "$REPO/scripts/helper-client-test.sh" > /tmp/ac-helper-client.log 2>&1 && pass helper-client || { fail helper-client; grep -E "FAIL" /tmp/ac-helper-client.log || tail -5 /tmp/ac-helper-client.log; }; }
check_admin-parent() { "$REPO/scripts/admin-parent-test.sh" && pass admin-parent || fail admin-parent; }
check_diagnostics-redaction() { "$REPO/scripts/diagnostics-redaction-test.sh" > /tmp/ac-diag-redaction.log 2>&1 && pass diagnostics-redaction || { fail diagnostics-redaction; grep FAIL /tmp/ac-diag-redaction.log || true; }; }
# 4d3 boot staleness: no blocking set from an earlier boot (§23.12)
check_boot-session() { "$REPO/scripts/boot-session-test.sh" > /tmp/ac-boot-session.log 2>&1 && pass boot-session || { fail boot-session; grep FAIL /tmp/ac-boot-session.log || true; }; }
# 4d4 drop history: episodes, outcomes, retries, old records (§21.22)
check_drop-history() { "$REPO/scripts/drop-history-test.sh" > /tmp/ac-drop-history.log 2>&1 && pass drop-history || { fail drop-history; grep FAIL /tmp/ac-drop-history.log || true; }; }
# 4d5 approval card: when it shows, updates, finishes, hides (§29)
check_approval-prompt() { "$REPO/scripts/approval-prompt-test.sh" > /tmp/ac-approval-prompt.log 2>&1 && pass approval-prompt || { fail approval-prompt; grep FAIL /tmp/ac-approval-prompt.log || true; }; }
check_list-rules() { "$REPO/scripts/list-rules-test.sh" > /tmp/ac-list-rules.log 2>&1 && pass list-rules || { fail list-rules; grep FAIL /tmp/ac-list-rules.log || true; }; }
check_config-share() { "$REPO/scripts/config-share-test.sh" > /tmp/ac-config-share.log 2>&1 && pass config-share || { fail config-share; grep FAIL /tmp/ac-config-share.log || true; }; }
check_secret-vault() { "$REPO/scripts/secret-vault-test.sh" > /tmp/ac-secret-vault.log 2>&1 && pass secret-vault || { fail secret-vault; grep FAIL /tmp/ac-secret-vault.log || true; }; }
check_geo-update() { "$REPO/scripts/geo-update-test.sh" > /tmp/ac-geo-update.log 2>&1 && pass geo-update || { fail geo-update; grep FAIL /tmp/ac-geo-update.log || true; }; }
check_neighbors() { "$REPO/scripts/neighbors-test.sh" > /tmp/ac-neighbors.log 2>&1 && pass neighbors || { fail neighbors; grep FAIL /tmp/ac-neighbors.log || true; }; }
check_connections() { "$REPO/scripts/connections-test.sh" > /tmp/ac-connections.log 2>&1 && pass connections || { fail connections; grep FAIL /tmp/ac-connections.log || true; }; }
check_connections-ui() { "$REPO/scripts/connections-ui-test.sh" && pass connections-ui || fail connections-ui; }
check_uninstall() { "$REPO/scripts/uninstall-test.sh" > /tmp/ac-uninstall.log 2>&1 && pass uninstall || { fail uninstall; grep FAIL /tmp/ac-uninstall.log || true; }; }
check_privileged-bundle() { "$REPO/scripts/privileged-bundle-test.sh" && pass privileged-bundle || fail privileged-bundle; }
check_service-swap() { "$REPO/scripts/service-swap-test.sh" > /tmp/ac-service-swap.log 2>&1 && pass service-swap || { fail service-swap; grep FAIL /tmp/ac-service-swap.log || true; }; }
check_network-fallback() { "$REPO/scripts/network-fallback-test.sh" && pass network-fallback || fail network-fallback; }
check_connection-check() { "$REPO/scripts/connection-check-test.sh" > /tmp/ac-connection-check.log 2>&1 && pass connection-check || { fail connection-check; grep FAIL /tmp/ac-connection-check.log || true; }; }
check_quit() { "$REPO/scripts/quit-test.sh" > /tmp/ac-quit.log 2>&1 && pass quit || { fail quit; grep FAIL /tmp/ac-quit.log || true; }; }
check_settings-transport() { "$REPO/scripts/settings-transport-test.sh" && pass settings-transport || fail settings-transport; }
check_update-check() { "$REPO/scripts/update-check-test.sh" > /tmp/ac-update-check.log 2>&1 && pass update-check || { fail update-check; grep FAIL /tmp/ac-update-check.log || true; }; }
check_install-script() { "$REPO/scripts/install-test.sh" > /tmp/ac-install.log 2>&1 && pass install-script || { fail install-script; grep FAIL /tmp/ac-install.log || true; }; }
check_install-policy() { "$REPO/scripts/install-policy-test.sh" && pass install-policy || fail install-policy; }
# 4d4 background-service lifecycle: disconnect / release paths (§二十五)
check_session() { "$REPO/scripts/session-test.sh" > /tmp/ac-session.log 2>&1 && pass session || { fail session; grep -E "^FAIL|^==" /tmp/ac-session.log || true; }; }
check_helper-uid() { "$REPO/scripts/helper-uid-test.sh" && pass helper-uid || fail helper-uid; }
# 4f DNS forwarder for the domain split (DESIGN.md §26.4), loopback fake upstreams
check_dns-forwarder() { "$REPO/scripts/dns-forwarder-test.sh" > /tmp/ac-dns-forwarder.log 2>&1 && pass dns-forwarder || { fail dns-forwarder; grep -E "^FAIL" /tmp/ac-dns-forwarder.log; }; }
# 4e certificate relay: framing, local mutual TLS, engine through the relay
check_relay() {
"$REPO/scripts/relay-test.sh" "$HELPER" > /tmp/ac-relay.log 2>&1 && pass relay || { fail relay; grep -E "^FAIL|SKIP" /tmp/ac-relay.log; }
grep -q "^SKIP" /tmp/ac-relay.log && echo "  (relay skipped: $(grep ^SKIP /tmp/ac-relay.log))" || true
}
check_approval-wait() { "$REPO/scripts/approval-wait-test.sh" "$HELPER" > /tmp/ac-approval-wait.log 2>&1 && pass approval-wait || { fail approval-wait; grep -E "^FAIL|SKIP|^(STATE|TERMINAL)" /tmp/ac-approval-wait.log; }; }
# 4g third-party notices (DESIGN.md §三十四): Rust list matches Cargo.lock,
# and the built App carries the notices, licence texts and source list.
check_rust-notices() { "$REPO/scripts/make-rust-notices.sh" --check > /tmp/ac-notices.log 2>&1 && pass rust-notices || { fail rust-notices; cat /tmp/ac-notices.log; }; }
check_app-notices() {
RES=$REPO/.local-build/AlwaysConnect.app/Contents/Resources
NOK=1
for f in THIRD_PARTY_NOTICES.md RESPONSIBLE-USE.md LICENSE.txt third_party/rust-crates.txt third_party/licenses/LGPL-2.1.txt \
         third_party/licenses/v2fly-domain-list-community.txt third_party/licenses/hysteria-MIT.txt; do [ -s "$RES/$f" ] || { echo "  missing $f"; NOK=0; }; done
if [ -x "$RES/hysteria/bin/hysteria" ]; then
  codesign --verify --strict "$RES/hysteria/bin/hysteria" || { echo "  hysteria codesign verify failed"; NOK=0; }
  for f in VERSIONS licenses/hysteria/LICENSE.md; do
    [ -s "$RES/hysteria/$f" ] || { echo "  missing hysteria/$f"; NOK=0; }; done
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
  exit 0
fi

JOBS=${ALWAYSCONNECT_CHECK_JOBS:-$(sysctl -n hw.ncpu 2>/dev/null || echo 2)}
[ "$JOBS" -ge 1 ] 2>/dev/null || JOBS=1
[ "$JOBS" -le 6 ] || JOBS=6   # each worker may compile a Swift harness
LOGS=$(mktemp -d /tmp/ac-local-checks.XXXXXX)
STARTED=$(date +%s)
if [ "$JOBS" -gt 1 ]; then
  # shellcheck disable=SC2086
  printf '%s\n' $PARALLEL | xargs -P "$JOBS" -I{} sh -c '"$1" --one "$2" > "$3/$2.log" 2>&1' _ "$0" {} "$LOGS"
  for name in $SERIAL; do "check_$name" > "$LOGS/$name.log" 2>&1; done
else
  for name in $PARALLEL $SERIAL; do "check_$name" > "$LOGS/$name.log" 2>&1; done
fi
# Results in a fixed order, whatever finished first.
for name in $PARALLEL $SERIAL; do
  if [ -f "$LOGS/$name.log" ]; then cat "$LOGS/$name.log"; else echo "FAIL $name (did not run)"; fi
done > "$LOGS/all.txt"
cat "$LOGS/all.txt"
FAILS=$(grep -c "^FAIL" "$LOGS/all.txt" || true)
rm -rf "$LOGS"
echo "checks ran with $JOBS worker(s) in $(( $(date +%s) - STARTED ))s"
echo "FAILS=$FAILS"
[ "$FAILS" -eq 0 ]
