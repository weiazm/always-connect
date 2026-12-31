#!/bin/bash
# Certificate relay harness (DESIGN.md §二十三). Loopback and test
# certificates only: no keychain, no administrator, no real gateway.
#
#   1 framing      gateway address choice and URL unit checks (CSTP,
#                  CONNECT and login-trace units: cargo test, §32.7)
#   2 records      relay end to end: fragmented CONNECT, then one TLS
#                  record per CSTP packet in both directions; the fixture
#                  gateway demands the "company" client certificate
#   3 local mTLS   the relay refuses no certificate and a foreign one
#   3b DTLS        the CONNECT's DTLS offer loses PSK-NEGOTIATE, the
#                  answer's X-DTLS-Port points at the relay, datagrams
#                  go through both ways unchanged (§26.10)
#   3c renewal     an expired automatic choice is swapped for the newest
#                  valid certificate at the next connection; one still
#                  valid is kept (§45)
#   4 engine       the Helper's openconnect engine through the relay
#                  against the mock gateway that demands a client
#                  certificate: login, cookie capture and cookie reuse
#
# Usage: scripts/relay-test.sh [path/to/AlwaysConnectHelper]
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
HELPER=${1:-$ROOT/.local-build/AlwaysConnectHelper}
W=$(mktemp -d /tmp/ac-relay.XXXXXX)
# The relay's log goes here, not into the user's ~/Library/Logs.
export ALWAYSCONNECT_RELAY_LOG="$W/relay.log"
PIDS=()
DONE=0
cleanup() {
    local rc=$?
    set +e
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; done
    rm -rf "$W"
    [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1
    exit "$rc"
}
trap cleanup EXIT
FAILS=0
pass() { echo "PASS $1"; }
fail() { echo "FAIL $1"; FAILS=$((FAILS + 1)); }
ssl() { /usr/bin/openssl "$@" >/dev/null 2>&1; }

# The relay's plaintext side and DTLS channel are Rust (§32.7); their
# unit checks are cargo tests (core/src/relay.rs). Build with --features
# test-stubs into an isolated target dir so ALWAYSCONNECT_RELAY_LOG is
# enabled here without polluting core/target/release (DESIGN §149).
(cd "$ROOT/core" && CARGO_TARGET_DIR="$ROOT/core/target-test-stubs" cargo build --release --features test-stubs --quiet)
swiftc -parse-as-library -module-name RelayHarness \
    "$ROOT/Sources/App/CertificateRelay.swift" "$ROOT/Sources/App/CertificateRelay+Port.swift" \
    "$ROOT/Sources/Shared/GatewayAddress.swift" \
    "$ROOT/Sources/Shared/Observability.swift" "$ROOT/Sources/Shared/PhysicalConnectivity.swift" \
    "$ROOT/core/scripts/RelayHarness.swift" "$ROOT/core/target-test-stubs/release/libalwaysconnect_core.a" \
    -o "$W/RelayHarness" 2>&1 | grep -v -e warning -e "built for newer" || true
[ -x "$W/RelayHarness" ] || { echo "FAIL relay harness build"; exit 1; }

# 1
"$W/RelayHarness" framing || FAILS=$((FAILS + 1))

# Test PKI: a CA standing in for the company's, the gateway's server
# certificate, the "company" client identity (PKCS#12, as the keychain
# would hold it) and an unrelated client certificate.
D=$W/pki; mkdir -p "$D"; cd "$D" || exit 1
ssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Relay Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" \
    -keyout ca.key -out ca.pem
ssl x509 -in ca.pem -outform DER -out ca.der
issue() { # name usage
    ssl req -newkey rsa:2048 -nodes -subj "/CN=$1" -keyout "$1.key" -out "$1.csr"
    printf 'subjectAltName=%s\nextendedKeyUsage=%s\n' "${3:-DNS:localhost,IP:127.0.0.1}" "$2" > "$1.ext"
    ssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile "$1.ext" -out "$1.pem"
}
issue gateway serverAuth
issue wrong-name serverAuth DNS:other.example
ssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout untrusted.key -out untrusted.pem
issue company clientAuth
issue stranger clientAuth
for who in company stranger untrusted; do
    ssl pkcs12 -export -inkey "$who.key" -in "$who.pem" -out "$who.p12" -passout pass:test \
        -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1
done
# The certificate the Helper gives openconnect (and the App's relay).
"$HELPER" relay-client-cert --support-dir "$W/support" > relay-client.pem
cp "$W/support/relay/client.key" relay-client.key
[ -s relay-client.pem ] && [ -s relay-client.key ] || { echo "FAIL relay client identity"; exit 1; }

# 1b (§160): rapid stop->start on the same port, transient EADDRINUSE retry,
# genuine external port-in-use error, and stop() during retry wait.
"$W/RelayHarness" port-lifecycle company.p12 test ca.der relay-client.pem || FAILS=$((FAILS + 1))

start_relay() { # listen upstream [identity.p12 [renewal.p12 [mode]]] -> sets RELAY_IP RELAY_PIN RELAY_PID
    "$W/RelayHarness" relay "${3:-company.p12}" test ca.der "$1" "$2" relay-client.pem ${4:+"$4"} ${5:+"$5"} \
        > "$W/relay-$1.out" 2>&1 &
    RELAY_PID=$!
    PIDS+=($RELAY_PID)
    for _ in $(seq 1 40); do grep -q "^READY\|^SKIP" "$W/relay-$1.out" && break; sleep 0.25; done
    if grep -q "^SKIP" "$W/relay-$1.out"; then echo "SKIP relay: $(cat "$W/relay-$1.out")"; DONE=1; exit 0; fi
    read -r _ RELAY_IP RELAY_PIN < <(grep "^READY" "$W/relay-$1.out")
    [ -n "${RELAY_PIN:-}" ] || { echo "FAIL relay start: $(cat "$W/relay-$1.out")"; exit 1; }
}

# 2 + 3
start_relay 4461 4462
python3 -I "$ROOT/core/scripts/relay-framing-check.py" trust 4461 4462 "$D" || fail "gateway trust sequence"
if ! "$ROOT/scripts/gateway-status-test.sh" "$W/relay-4461.out"; then fail "certificate failure presentation"; fi
python3 -I "$ROOT/core/scripts/relay-framing-check.py" frames 4461 4462 "$D" || FAILS=$((FAILS + 1))
python3 -I "$ROOT/core/scripts/relay-framing-check.py" dtls 4461 4462 "$D" || FAILS=$((FAILS + 1))
for who in relay-client none stranger company; do
    python3 -I "$ROOT/core/scripts/relay-framing-check.py" access 4461 4462 "$D" "$who" || FAILS=$((FAILS + 1))
done

# 3c: the relay starts with "stranger" standing in for the certificate
# that has since expired; "company" is the renewal in the keychain.
start_relay 4465 4466 stranger.p12 company.p12
python3 -I "$ROOT/core/scripts/relay-framing-check.py" presents 4465 4466 "$D" company || FAILS=$((FAILS + 1))
grep -q "client certificate expired: switched" "$W/relay.log" &&
    pass "relay log records the switch" || fail "relay log: no switch recorded"
# Control: a certificate that has not expired is kept.
start_relay 4467 4468 stranger.p12
python3 -I "$ROOT/core/scripts/relay-framing-check.py" presents 4467 4468 "$D" stranger || FAILS=$((FAILS + 1))

# 3c-removed (F-15): an unexpired certificate removed from the keychain is re-picked at the next connection.
start_relay 4473 4474 stranger.p12 company.p12 removed
python3 -I "$ROOT/core/scripts/relay-framing-check.py" presents 4473 4474 "$D" company || FAILS=$((FAILS + 1))
grep -q "client certificate removed: switched" "$W/relay.log" &&
    pass "relay log records switch after certificate removal" || fail "relay log: no removal switch recorded"

# 3c-expired-no-renewal (TIME-04): an expired certificate with no valid renewal
# rejected at the TLS layer surfaces the dated expiry notice to the App.
start_relay 4485 4486 untrusted.p12 untrusted.p12 expired-no-renewal
python3 -I "$ROOT/core/scripts/relay-framing-check.py" presents 4485 4486 "$D" untrusted >/dev/null 2>&1 || true
sleep 0.2
grep -q "CLIENT_CERT_EXPIRED 公司登录证书已于 .* 过期" "$W/relay-4485.out" &&
    pass "expired client certificate TLS rejection surfaces dated expiry notice" ||
    { fail "expired client certificate TLS rejection did not emit CLIENT_CERT_EXPIRED notice"; cat "$W/relay-4485.out"; }

# Normal carried connections that never reported expiry must NOT emit CLIENT_CERT_EXPIRED cleared
# (otherwise a carried auth-rejection HTTP reply would wipe "账号或密码被拒绝").
! grep -q "^CLIENT_CERT_EXPIRED " "$W/relay-4461.out" && ! grep -q "^CLIENT_CERT_EXPIRED " "$W/relay-4467.out" &&
    pass "normal carried connections never emit spurious CLIENT_CERT_EXPIRED clear" ||
    { fail "normal carried connection emitted spurious CLIENT_CERT_EXPIRED"; cat "$W/relay-4461.out" "$W/relay-4467.out"; }

# 3c-expired-then-renewed: once expired notice is reported, switching to a valid renewal
# clears it exactly once and subsequent carried connections emit nothing more.
rm -f "$D/company.p12.renew-now"
start_relay 4487 4488 untrusted.p12 company.p12 expired-then-renewed
python3 -I "$ROOT/core/scripts/relay-framing-check.py" presents 4487 4488 "$D" untrusted >/dev/null 2>&1 || true
sleep 0.3
touch "$D/company.p12.renew-now"
python3 -I "$ROOT/core/scripts/relay-framing-check.py" presents 4487 4488 "$D" company || FAILS=$((FAILS + 1))
python3 -I "$ROOT/core/scripts/relay-framing-check.py" presents 4487 4488 "$D" company || FAILS=$((FAILS + 1))
sleep 0.2
EXPIRED_LINES=$(grep -c "^CLIENT_CERT_EXPIRED 公司登录证书已于 " "$W/relay-4487.out" || true)
CLEARED_LINES=$(grep -c "^CLIENT_CERT_EXPIRED cleared$" "$W/relay-4487.out" || true)
if [ "$EXPIRED_LINES" -ge 1 ] && [ "$CLEARED_LINES" -eq 1 ]; then
    pass "expired notice clears exactly once after switching to a valid certificate"
else
    fail "expected expired>=1 and cleared==1, got expired=$EXPIRED_LINES cleared=$CLEARED_LINES"
    cat "$W/relay-4487.out"
fi

# 3d (F-08): refused or reset gateway handshakes also count toward §30.6 failover;
# rejected gateway certificates never do.
start_relay 4469 4470
python3 -I "$ROOT/core/scripts/relay-framing-check.py" unreachable 4469 4470 "$D" refused || FAILS=$((FAILS + 1))
sleep 0.3
grep -q "^GATEWAY_UNREACHABLE 127.0.0.1$" "$W/relay-4469.out" &&
    pass "three refused gateway handshakes trigger failover" ||
    { fail "refused handshakes did not trigger failover"; cat "$W/relay-4469.out"; }

start_relay 4471 4472
python3 -I "$ROOT/core/scripts/relay-framing-check.py" unreachable 4471 4472 "$D" reset || FAILS=$((FAILS + 1))
sleep 0.3
grep -q "^GATEWAY_UNREACHABLE 127.0.0.1$" "$W/relay-4471.out" &&
    pass "three reset gateway handshakes trigger failover" ||
    { fail "reset handshakes did not trigger failover"; cat "$W/relay-4471.out"; }

grep -q "^GATEWAY_UNREACHABLE" "$W/relay-4461.out" &&
    fail "rejected gateway certificate must not trigger failover" ||
    pass "rejected gateway certificate does not trigger failover"

# §175.7: what the gateway did before it answered again does not count any more.
start_relay 4491 4492 company.p12 company.p12 ask-again
python3 -I "$ROOT/core/scripts/relay-framing-check.py" back_again 4491 4492 "$D" "$RELAY_PID" || FAILS=$((FAILS + 1))
sleep 0.2
[ "$(grep -c "^ASKED$" "$W/relay-4491.out")" = 2 ] && [ "$(grep -c "^GATEWAY_UNREACHABLE" "$W/relay-4491.out")" = 2 ] &&
    pass "a gateway that answers again, with its connection still open, is no longer called silent" ||
    { fail "silence from before the gateway came back still counts"; cat "$W/relay-4491.out"; }

# 3e (F-16): only relax the handshake deadline and show key-permission wait
# when positive evidence confirms SecurityAgent is on screen.
start_relay 4475 4476 company.p12 company.p12 key-prompt
python3 -I "$ROOT/core/scripts/relay-framing-check.py" presents 4475 4476 "$D" company || FAILS=$((FAILS + 1))
sleep 0.2
grep -q "^KEY_PERMISSION waiting$" "$W/relay-4475.out" &&
    grep -q "^KEY_PERMISSION done$" "$W/relay-4475.out" &&
    ! grep -q "^GATEWAY_UNREACHABLE" "$W/relay-4475.out" &&
    pass "visible SecurityAgent dialog relaxes handshake deadline, reports wait and never counts as silent gateway" ||
    { fail "visible SecurityAgent key permission wait behavior"; cat "$W/relay-4475.out"; }

# 3e-slow: slow gateway without SecurityAgent dialog must not claim key-permission wait.
start_relay 4477 4478 company.p12 company.p12 slow-no-prompt
python3 -I "$ROOT/core/scripts/relay-framing-check.py" presents 4477 4478 "$D" company || FAILS=$((FAILS + 1))
sleep 0.2
! grep -q "^KEY_PERMISSION" "$W/relay-4477.out" &&
    pass "slow gateway without SecurityAgent dialog never shows key-permission notice" ||
    { fail "slow gateway falsely showed key-permission notice"; cat "$W/relay-4477.out"; }

# 3e-dead: line stalling after CertificateRequest without SecurityAgent still times out on normal deadline and triggers failover.
start_relay 4479 4480 company.p12 company.p12 dead-after-cert
python3 -I "$ROOT/core/scripts/relay-framing-check.py" stall_cert 4479 4480 "$D" 3 || FAILS=$((FAILS + 1))
sleep 0.3
! grep -q "^KEY_PERMISSION" "$W/relay-4479.out" &&
    grep -q "^GATEWAY_UNREACHABLE 127.0.0.1$" "$W/relay-4479.out" &&
    pass "stall after CertificateRequest without SecurityAgent times out normally and counts as silent gateway" ||
    { fail "stall after CertificateRequest without SecurityAgent"; cat "$W/relay-4479.out"; }

# 3e-dismissed: once SecurityAgent disappears while the line is still dead, notice clears and normal timeout resumes.
start_relay 4481 4482 company.p12 company.p12 prompt-dismissed-dead
python3 -I "$ROOT/core/scripts/relay-framing-check.py" stall_cert 4481 4482 "$D" 1 || FAILS=$((FAILS + 1))
sleep 0.2
grep -q "^KEY_PERMISSION waiting$" "$W/relay-4481.out" &&
    grep -q "^KEY_PERMISSION done$" "$W/relay-4481.out" &&
    pass "dismissed SecurityAgent dialog clears notice and restores normal timeout" ||
    { fail "dismissed SecurityAgent dialog behavior"; cat "$W/relay-4481.out"; }

# 3f (§137.8 / OWN-TUN-28): pre-tunnel login keeps a still-viable connection open
# when a better path appears, closes promptly if it actually becomes unviable,
# and keeps the existing better-path close behavior once the tunnel is established.
start_relay 4483 4484 company.p12 company.p12 path-events
python3 -I "$ROOT/core/scripts/relay-framing-check.py" path_events 4483 4484 "$D" "$RELAY_PID" login-better-viable || FAILS=$((FAILS + 1))
python3 -I "$ROOT/core/scripts/relay-framing-check.py" path_events 4483 4484 "$D" "$RELAY_PID" login-better-unviable || FAILS=$((FAILS + 1))
python3 -I "$ROOT/core/scripts/relay-framing-check.py" path_events 4483 4484 "$D" "$RELAY_PID" tunnel-better || FAILS=$((FAILS + 1))
sleep 0.2
grep -q "keeping viable login connection" "$W/relay.log" &&
    grep -q "gateway path gone while another network is available" "$W/relay.log" &&
    grep -q "another network took over" "$W/relay.log" &&
    pass "relay log records pre-tunnel keep, unviable fast close, and in-tunnel takeover" ||
    { fail "relay log missing expected path-event records"; grep -E "better path|viable|took over|path gone" "$W/relay.log" || true; }

# 4
python3 -I "$ROOT/core/scripts/mock-anyconnect.py" 4464 gateway.pem gateway.key ca.pem \
    --require-client-cert > "$W/mock.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 1 20); do nc -z 127.0.0.1 4464 2>/dev/null && break; sleep 0.5; done
start_relay 4463 4464
[ "$RELAY_IP" = 127.0.0.1 ] && pass "relay pins the gateway's IPv4" || fail "relay gateway ip: $RELAY_IP"
# ALWAYSCONNECT_TEST_OPENCONNECT: run the engine with that openconnect
# (CI points it at the App's bundled copy, DESIGN.md §27.3).
OCARG=(); [ -n "${ALWAYSCONNECT_TEST_OPENCONNECT:-}" ] && OCARG=(--openconnect "$ALWAYSCONNECT_TEST_OPENCONNECT")
# Direct OpenConnect, using a test CA which did not sign this gateway.
printf 'testpass\n' | "$HELPER" run-once --server https://localhost:4464 --user testuser ${OCARG[@]+"${OCARG[@]}"} \
    --cafile untrusted.pem --script /usr/bin/true --max-attempts 1 --no-routes --cookie-store "$W/rejected.json" --support-dir "$W/direct-rejected" > "$W/rejected.out" 2>&1
if grep -q '^STATE .*Cisco 网关证书校验失败' "$W/rejected.out" && ! grep -q '^STATE connected ' "$W/rejected.out"; then
    pass "direct engine reports the gateway certificate failure before connection"
else
    fail "direct engine certificate failure status"
fi
printf 'testpass\n' | "$HELPER" run-once --server https://localhost:4463 --user testuser ${OCARG[@]+"${OCARG[@]}"} \
    --relay-ip "$RELAY_IP" --relay-pin "$RELAY_PIN" --script /usr/bin/true --max-attempts 3 --no-routes --debug-child-output \
    --cookie-store "$W/session.json" --support-dir "$W/support" > "$W/engine.out" 2>&1 &
RP=$!
( sleep 120; kill $RP 2>/dev/null ) & WP=$!
wait $RP; E=$?; kill $WP 2>/dev/null; wait $WP 2>/dev/null
O=$W/engine.out
[ "$E" = 3 ] && grep -q "credential password" "$O" && grep -q "credential cookie" "$O" &&
    grep -q mockcookie123 "$W/session.json" &&
    pass "engine logs in through the relay and reuses the cookie" ||
    { fail "engine through relay exit=$E"; tail -30 "$O"; tail -20 "$W/mock.log"; }
grep -q "MOCK client certificate verified" "$W/mock.log" &&
    pass "mock gateway saw the company certificate on the relayed connections" ||
    fail "mock gateway client certificate"
grep -q 'testpass' "$O" && fail "password leaked into output" || pass "no password in engine output"
# §30.9: the login's shape is in the relay log, nothing the user typed.
grep -q "login: POST with the password sent" "$W/relay.log" &&
    grep -qE "login: POST \(password\) answered after [0-9.]+s: 200 auth=success" "$W/relay.log" &&
    pass "relay log traces the login (password answered, auth=success)" ||
    { fail "relay login trace"; grep "login:" "$W/relay.log" | head; }
grep -qE 'testpass|mockcookie123|webvpn=' "$W/relay.log" && fail "relay log leaked a secret" ||
    pass "relay log carries no password or cookie"
# Straight to the mock without the relay: refused for want of a certificate.
printf 'testpass\n' | "$HELPER" run-once --server https://127.0.0.1:4464 --user testuser --cafile ca.pem \
    --script /usr/bin/true --max-attempts 1 --no-routes --cookie-store "$W/direct.json" --support-dir "$W/direct" > "$W/direct.out" 2>&1
grep -q "credential password" "$W/direct.out" && ! grep -q mockcookie123 "$W/direct.json" 2>/dev/null &&
    pass "without the relay the gateway refuses openconnect" || fail "direct login unexpectedly worked"

echo "relay FAILS=$FAILS"
[ "$FAILS" = 0 ] || exit 1
DONE=1
