#!/bin/bash
# Gateway behavior profiles end-to-end harness (DESIGN §149, SIM-02):
# exercises real openconnect + AlwaysConnectHelper across documented gateway
# observations AND unknown/unrecognized gateway variants so unrecognized
# responses fail closed without locking accounts, looping, or leaking secrets.
#
#   scripts/gateway-profiles-test.sh [AlwaysConnectHelper]
set -uo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
HELPER=${1:-$REPO/.local-build/AlwaysConnectHelper}
[ -x "$HELPER" ] || { echo "FAIL build first (scripts/build-local.sh)"; exit 1; }
REAL_OC=${ALWAYSCONNECT_TEST_OPENCONNECT:-$(command -v openconnect || true)}
[ -x "$REAL_OC" ] || { echo "SKIP no openconnect on PATH"; exit 0; }

W=$(mktemp -d)
DONE=0
trap 'rc=$?; kill $(jobs -p) 2>/dev/null || true; rm -rf "$W"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

openssl req -x509 -newkey rsa:2048 -keyout "$W/ca-key.pem" -out "$W/ca.pem" -days 2 -nodes -subj "/CN=Gateway Profiles CA" 2>/dev/null
openssl req -newkey rsa:2048 -keyout "$W/key.pem" -out "$W/csr" -nodes -subj "/CN=localhost" 2>/dev/null
printf "subjectAltName=IP:127.0.0.1,DNS:localhost\n" > "$W/ext"
openssl x509 -req -in "$W/csr" -CA "$W/ca.pem" -CAkey "$W/ca-key.pem" -CAcreateserial -out "$W/cert.pem" -days 2 -extfile "$W/ext" 2>/dev/null

FAILS=0
check() { if [ "$2" = yes ]; then echo "PASS $1"; else echo "FAIL $1"; FAILS=$((FAILS + 1)); fi; }
has() { grep -q -- "$1" "$W/$2.out" && echo yes || echo no; }
hasnt() { grep -q -- "$1" "$W/$2.out" && echo no || echo yes; }

start_mock() {
    local name=$1; shift
    python3 -I "$REPO/core/scripts/mock-anyconnect.py" 0 "$W/cert.pem" "$W/key.pem" "$W/ca.pem" "$@" \
        > "$W/$name.mock" 2>&1 &
    local mp=$!
    local port=""
    for _ in $(seq 1 30); do
        port=$(sed -n 's/^MOCK listening on 127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p' "$W/$name.mock")
        [ -n "$port" ] && break
        kill -0 "$mp" 2>/dev/null || break
        sleep 0.2
    done
    if [ -z "$port" ]; then
        echo "FAIL $name: mock gateway did not start" >&2
        cat "$W/$name.mock" >&2
        kill "$mp" 2>/dev/null || true
        return 1
    fi
    echo "$mp $port"
}

run_profile() {
    local name=$1 attempts=$2; shift 2
    local started_info mp port
    started_info=$(start_mock "$name" "$@") || return 1
    mp=${started_info%% *}
    port=${started_info##* }
    mkdir -p "$W/$name"
    local extra=()
    [ -n "${GROUP:-}" ] && extra+=(--group "$GROUP")
    local started=$SECONDS
    ( printf 'testpass\n' | ALWAYSCONNECT_TEST_APPROVAL_MIN=${APPROVAL_MIN:-2} ALWAYSCONNECT_TEST_PUSH_BACKOFF=1 \
        "$HELPER" run-once --server "https://127.0.0.1:$port" --user testuser "${extra[@]+"${extra[@]}"}" \
        --cafile "$W/ca.pem" --script /usr/bin/true --max-attempts "$attempts" --no-routes --debug-child-output \
        --cookie-store "$W/$name/session.json" --support-dir "$W/$name" \
        > "$W/$name.out" 2>&1 ) &
    local rp=$!
    ( sleep 50; kill "$rp" 2>/dev/null || true ) & local wp=$!
    wait "$rp" 2>/dev/null
    echo $((SECONDS - started)) > "$W/$name.seconds"
    kill "$wp" "$mp" 2>/dev/null || true
    wait "$mp" 2>/dev/null || true
}

# 1. Documented profiles: banner with misleading words, cert error 86, valid group, 302 redirect.
run_profile banner-ok 2 --banner-keywords & pids=("$!")
run_profile cert-expired 3 --cert-expired-form & pids+=("$!")
GROUP=Staff run_profile groups-ok 2 --groups & pids+=("$!")

# 2. Unknown / unrecognized gateway variants: instant non-standard English refusal,
#    delayed non-standard Chinese refusal, empty message reprompt, 503 HTML page, 200 HTML portal.
run_profile unknown-en-instant 3 --nonstandard-refusal "Access denied by corporate policy." & pids+=("$!")
APPROVAL_MIN=60 run_profile unknown-zh-slow 3 --approval-hold 4 --nonstandard-refusal "身份验证未通过，请联系管理员" & pids+=("$!")
run_profile empty-reprompt 3 --nonstandard-refusal "" & pids+=("$!")
run_profile html-503 2 --html-status 503 & pids+=("$!")
run_profile html-200-portal 2 --html-status 200 & pids+=("$!")

# 3. HTTPS 302 load-balancer redirect (DESIGN §123 / §128).
(
    land_info=$(start_mock redirect-land) || exit 1
    land_mp=${land_info%% *}; land_port=${land_info##* }
    entry_info=$(start_mock redirect-entry --redirect-port "$land_port") || { kill "$land_mp" 2>/dev/null || true; exit 1; }
    entry_mp=${entry_info%% *}; entry_port=${entry_info##* }
    mkdir -p "$W/redirect-302"
    ( printf 'testpass\n' | "$HELPER" run-once --server "https://127.0.0.1:$entry_port" --user testuser \
        --cafile "$W/ca.pem" --script /usr/bin/true --max-attempts 2 --no-routes --debug-child-output \
        --cookie-store "$W/redirect-302/session.json" --support-dir "$W/redirect-302" \
        > "$W/redirect-302.out" 2>&1 ) &
    rp=$!
    ( sleep 45; kill "$rp" 2>/dev/null || true ) & wp=$!
    wait "$rp" 2>/dev/null
    kill "$wp" "$entry_mp" "$land_mp" 2>/dev/null || true
    wait "$entry_mp" "$land_mp" 2>/dev/null || true
) & pids+=("$!")

# 4. Real openconnect + mock_cstp_gateway server kick with unrecognized reason text (DESIGN §136.4).
(
    ctrl="$W/kick-ctrl"
    mkdir -p "$ctrl" "$W/kicked-unknown"
    # Give openconnect DTLS setup + kick-hook.sh enough time under CPU contention
    # to emit AC_HOOK connect before the server sends its short-lived kick.
    printf '1.5\nCustom gateway policy disconnect #9942\n' > "$ctrl/kick-reason"
    python3 -B "$REPO/scripts/vm-tests/mock_cstp_gateway.py" \
        --listen 127.0.0.1 --port 0 --cert "$W/cert.pem" --key "$W/key.pem" --control-dir "$ctrl" \
        > "$W/kicked-unknown.mock" 2>&1 &
    gmp=$!
    gport=""
    for _ in $(seq 1 30); do
        if [ -f "$ctrl/ready.json" ]; then
            gport=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["port"])' "$ctrl/ready.json")
            break
        fi
        kill -0 "$gmp" 2>/dev/null || break
        sleep 0.2
    done
    if [ -z "$gport" ]; then
        echo "FAIL kicked-unknown: mock_cstp_gateway did not start" >&2
        kill "$gmp" 2>/dev/null || true
        exit 1
    fi
    cat > "$W/kick-hook.sh" <<'HOOK'
#!/bin/sh
echo "AC_HOOK connect tun=utun9 gateway=127.0.0.1"
exec >/dev/null 2>&1
exec cat >/dev/null
HOOK
    chmod +x "$W/kick-hook.sh"
    cat > "$W/oc-script-tun-wrapper.sh" <<WRAP
#!/bin/sh
exec python3 -c '
import os, sys
real_oc = sys.argv[1]
hook = sys.argv[2]
args = [a for a in sys.argv[3:] if not a.startswith("--script=")]
os.execv(real_oc, [real_oc, "--script-tun", f"--script={hook}", *args])
' "$REAL_OC" "$W/kick-hook.sh" "\$@"
WRAP
    chmod +x "$W/oc-script-tun-wrapper.sh"
    ( printf 'testpass\n' | "$REPO/core/scripts/with-mock-pf.sh" \
        "$HELPER" run-once --server "https://127.0.0.1:$gport" --user testuser \
        --cafile "$W/ca.pem" --max-attempts 6 --no-routes --debug-child-output \
        --openconnect "$W/oc-script-tun-wrapper.sh" \
        --cookie-store "$W/kicked-unknown/session.json" --support-dir "$W/kicked-unknown" \
        > "$W/kicked-unknown.out" 2>&1 ) &
    rp=$!
    ( sleep 50; kill "$rp" 2>/dev/null || true ) & wp=$!
    wait "$rp" 2>/dev/null
    kill "$wp" "$gmp" 2>/dev/null || true
    wait "$gmp" 2>/dev/null || true
) & pids+=("$!")

setup_failed=0
for pid in ${pids[@]+"${pids[@]}"}; do wait "$pid" || setup_failed=1; done
[ "$setup_failed" -eq 0 ] || exit 1

# Assertions: documented profiles.
check "banner-ok: misleading banner keywords do not trigger rejection" "$(hasnt 'TERMINAL credentials-rejected' banner-ok)"
check "banner-ok: auth completes and captures cookie" "$(has 'attempt 2, credential cookie' banner-ok)"

check "cert-expired: stops immediately as auth-failure" "$(has 'TERMINAL auth-failure' cert-expired)"
check "cert-expired: not misclassified as missing login group" "$(hasnt '网关没有这个登录组' cert-expired)"
check "cert-expired: no second try" "$(hasnt 'attempt 2' cert-expired)"

check "groups-ok: matching group authenticates without error" "$(has 'attempt 2, credential cookie' groups-ok)"
check "groups-ok: never shows approval wait or question" "$(grep -qE 'awaiting-approval|^QUESTION' "$W/groups-ok.out" && echo no || echo yes)"

check "redirect-302: follows redirect and captures cookie" "$(has 'attempt 2, credential cookie' redirect-302)"

# Assertions: unknown / unrecognized gateway variants.
check "unknown-en-instant: stops immediately as credentials-rejected" "$(has 'TERMINAL credentials-rejected' unknown-en-instant)"
check "unknown-en-instant: no second try (anti-lockout)" "$(hasnt 'attempt 2' unknown-en-instant)"
check "unknown-en-instant: not taken for a second-factor question" "$(hasnt '^QUESTION' unknown-en-instant)"

check "unknown-zh-slow: enters awaiting-approval before delayed refusal" "$(has '^STATE awaiting-approval' unknown-zh-slow)"
check "unknown-zh-slow: retries once then stops as approval-declined" "$(has 'TERMINAL approval-declined' unknown-zh-slow)"
check "unknown-zh-slow: never sends a third push" "$(hasnt 'attempt 3' unknown-zh-slow)"
check "unknown-zh-slow: never misclassified as credentials-rejected" "$(hasnt 'TERMINAL credentials-rejected' unknown-zh-slow)"

check "empty-reprompt: stops immediately as credentials-rejected" "$(has 'TERMINAL credentials-rejected' empty-reprompt)"
check "empty-reprompt: no second try" "$(hasnt 'attempt 2' empty-reprompt)"
check "empty-reprompt: not taken for a question" "$(hasnt '^QUESTION' empty-reprompt)"

check "html-503: never asks a question or misreports wrong password" "$(grep -qE '^QUESTION|TERMINAL credentials-rejected' "$W/html-503.out" && echo no || echo yes)"
check "html-503: exhausts retries cleanly" "$(has 'TERMINAL attempts-exhausted' html-503)"

check "html-200-portal: never asks a question or misreports wrong password" "$(grep -qE '^QUESTION|TERMINAL credentials-rejected' "$W/html-200-portal.out" && echo no || echo yes)"
check "html-200-portal: exhausts retries cleanly" "$(has 'TERMINAL attempts-exhausted' html-200-portal)"

check "kicked-unknown: establishes tunnel before server disconnect" "$(has '^STATE connected tunnel up' kicked-unknown)"
check "kicked-unknown: stops after repeated short kicks with server-disconnected" "$(has 'TERMINAL server-disconnected' kicked-unknown)"
check "kicked-unknown: does not loop to attempt 6" "$(hasnt 'attempt 6' kicked-unknown)"

# Secrets must never appear in engine output.
grep -qE 'testpass|mockcookie123' "$W"/*.out && check "secrets never leak to engine output" no || check "secrets never leak to engine output" yes

if [ "$FAILS" -ne 0 ]; then
    for f in "$W"/*.out; do
        echo "== $f"
        grep -E '^(STATE|QUESTION|TERMINAL)' "$f" | tail -20 || true
    done
fi
echo "gateway-profiles FAILS=$FAILS"
[ "$FAILS" -eq 0 ] || exit 1
DONE=1
