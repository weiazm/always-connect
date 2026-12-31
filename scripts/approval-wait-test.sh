#!/bin/bash
# Own connection: the phone-approval wait (DESIGN.md §30.9), with the
# REAL openconnect client against the mock gateway, which holds its
# answer to the password the way the company gateway does while it
# waits for the phone. Needs a built background service
# (.local-build/AlwaysConnectHelper) and openconnect on PATH (Homebrew,
# the same build the App bundles). Touches no routes, no pf, no tun.
#
#   scripts/approval-wait-test.sh [AlwaysConnectHelper]
#
#   approved  answer after 6 s           -> awaiting-approval, then on
#   quick     answer at once             -> never awaiting-approval
#   expired   "Login failed." after 4 s  -> asked again, not stopped
#   rejected  "Login failed." at once    -> stops (anti-lockout)
#   declined  "Login failed." 4 s after the held password, before an
#             approval could expire -> asked once more, then stops as a
#             failed phone confirmation, never as a wrong password (§43)
#   no-*      ways to sign in that need more than answers (§126.4): browser
#             sign-in, a posture check, a new password, a login group that
#             the account does not name. Each stops at once and says why.
#   code-*    the gateway wants a one-time code as well (§126): in a form of
#             its own of any shape, or in the password's form; the user is
#             asked in the gateway's words, the right code goes on, a wrong
#             one stops. A form that only asks for the password again stops
#             at once, however it is written.
set -uo pipefail
REPO=$(cd "$(dirname "$0")/.." && pwd)
HELPER=${1:-$REPO/.local-build/AlwaysConnectHelper}
[ -x "$HELPER" ] || { echo "FAIL build first (scripts/build-local.sh)"; exit 1; }
command -v openconnect >/dev/null || { echo "SKIP no openconnect on PATH"; exit 0; }
W=$(mktemp -d)
DONE=0
trap 'rc=$?; kill $(jobs -p) 2>/dev/null; rm -rf "$W"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
openssl req -x509 -newkey rsa:2048 -keyout "$W/ca-key.pem" -out "$W/ca.pem" -days 2 -nodes -subj "/CN=Mock Test CA" 2>/dev/null
openssl req -newkey rsa:2048 -keyout "$W/key.pem" -out "$W/csr" -nodes -subj "/CN=localhost" 2>/dev/null
printf "subjectAltName=IP:127.0.0.1,DNS:localhost" > "$W/ext"
openssl x509 -req -in "$W/csr" -CA "$W/ca.pem" -CAkey "$W/ca-key.pem" -CAcreateserial -out "$W/cert.pem" -days 2 -extfile "$W/ext" 2>/dev/null
FAILS=0
check() { if [ "$2" = yes ]; then echo "PASS $1"; else echo "FAIL $1"; FAILS=$((FAILS + 1)); fi; }
has() { grep -q -- "$1" "$W/$2.out" && echo yes || echo no; }
hasnt() { grep -q -- "$1" "$W/$2.out" && echo no || echo yes; }

# run <name> <attempts> <mock flags...>: engine output in $W/<name>.out.
# $ANSWERS: lines that answer the gateway's questions, in order.
run() {
    local name=$1 attempts=$2 port; shift 2
    # The mock keeps the OS-assigned port bound from launch through the test.
    python3 -I "$REPO/core/scripts/mock-anyconnect.py" 0 "$W/cert.pem" "$W/key.pem" "$W/ca.pem" "$@" \
        > "$W/$name.mock" 2>&1 &
    local mp=$!
    for _ in $(seq 1 20); do
        port=$(sed -n 's/^MOCK listening on 127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p' "$W/$name.mock")
        [ -n "$port" ] && break
        kill -0 "$mp" 2>/dev/null || break
        sleep 0.3
    done
    if [ -z "$port" ]; then
        echo "FAIL $name: mock gateway did not start"
        cat "$W/$name.mock"
        kill "$mp" 2>/dev/null || true
        wait "$mp" 2>/dev/null || true
        return 1
    fi
    mkdir -p "$W/$name"
    local extra=()
    [ -n "${GROUP:-}" ] && extra+=(--group "$GROUP")
    local started=$SECONDS
    ( printf 'testpass\n%s' "${ANSWERS:-}" | ALWAYSCONNECT_TEST_APPROVAL_MIN=${APPROVAL_MIN:-2} ALWAYSCONNECT_TEST_PUSH_BACKOFF=1 \
        ALWAYSCONNECT_TEST_APPROVAL_UNANSWERED="${APPROVAL_UNANSWERED:-}" \
        "$HELPER" run-once --server "https://127.0.0.1:$port" --user testuser "${extra[@]+"${extra[@]}"}" --cafile "$W/ca.pem" \
        --script /usr/bin/true --max-attempts "$attempts" --no-routes --debug-child-output --cookie-store "$W/$name/session.json" --support-dir "$W/$name" \
        > "$W/$name.out" 2>&1 ) &
    local rp=$!
    ( sleep 60; kill $rp 2>/dev/null ) & local wp=$!
    wait $rp 2>/dev/null
    echo $((SECONDS - started)) > "$W/$name.seconds"
    kill $wp $mp 2>/dev/null
    wait $mp 2>/dev/null || true
}

# The scenarios share nothing (own port, directory and output), so
# they run at once; the checks below read their outputs afterwards.
run approved 1 --approval-hold 6 & approval_pids=("$!")
run quick 1 & approval_pids+=("$!")
run expired 2 --approval-expire 4 & approval_pids+=("$!")
APPROVAL_UNANSWERED=7 APPROVAL_MIN=60 run unanswered 2 --approval-hold 60 & approval_pids+=("$!")
run rejected 3 --reject-password & approval_pids+=("$!")
APPROVAL_MIN=60 run declined 3 --approval-expire 4 & approval_pids+=("$!")
GROUP=WrongGroup run badgroup 3 --groups & approval_pids+=("$!")
WRONG=135790
ANSWERS=$'246810\n' run code-form 1 --question arrow & approval_pids+=("$!")
ANSWERS=$'246810\n' run code-other-names 1 --question other-names & approval_pids+=("$!")
ANSWERS=$'777001\n246810\n' run code-two-fields 1 --question two-fields & approval_pids+=("$!")
ANSWERS=$'246810\n' run code-beside 1 --otp & approval_pids+=("$!")
ANSWERS=$'246810\n' run code-slow 1 --question arrow --code-hold 5 & approval_pids+=("$!")
ANSWERS="$WRONG"$'\n' run code-wrong 3 --question arrow & approval_pids+=("$!")
ANSWERS="$WRONG"$'\n' run code-beside-wrong 3 --otp & approval_pids+=("$!")
ANSWERS=$'1\n' run code-menu-push 1 --question menu --code-hold 5 & approval_pids+=("$!")
ANSWERS=$'2\n246810\n' run code-menu-sms 1 --question menu & approval_pids+=("$!")
run code-unanswered 3 --question arrow & approval_pids+=("$!")
run no-sso 3 --first sso & approval_pids+=("$!")
run no-sso-external 3 --first sso-external & approval_pids+=("$!")
run no-posture 3 --first posture & approval_pids+=("$!")
run no-new-password 3 --question new-password & approval_pids+=("$!")
run no-group 3 --groups & approval_pids+=("$!")
run code-refusal 3 --question bare-refusal & approval_pids+=("$!")
APPROVAL_MIN=60 run slow-bare-refusal 3 --question bare-refusal --approval-hold 6 & approval_pids+=("$!")
setup_failed=0
for pid in ${approval_pids[@]+"${approval_pids[@]}"}; do wait "$pid" || setup_failed=1; done
[ "$setup_failed" -eq 0 ] || exit 1

check "approved: the held password shows as waiting for the phone" "$(has '^STATE awaiting-approval' approved)"
check "approved: the answer ends the wait" "$(grep '^STATE' "$W/approved.out" | grep -A1 '^STATE awaiting-approval' | grep -q 'approval answered' && echo yes || echo no)"
check "approved: not taken as a rejected password" "$(grep -qE 'TERMINAL (auth-failure|credentials-rejected)' "$W/approved.out" && echo no || echo yes)"

check "quick: an instant answer never shows as an approval wait" "$(hasnt 'awaiting-approval' quick)"

check "expired: shown as waiting first" "$(has '^STATE awaiting-approval' expired)"
check "expired: the approval is asked for again" "$(has '手机上的批准已超时' expired)"
check "expired: a second login follows" "$(has 'spawning openconnect (attempt 2' expired)"
check "expired: never stopped as a rejected password" "$(grep -qE 'TERMINAL (auth-failure|credentials-rejected)' "$W/expired.out" && echo no || echo yes)"

check "unanswered: shown as waiting first" "$(has '^STATE awaiting-approval' unanswered)"
check "unanswered: silent gateway expires and asks again" "$(has '手机上的批准已超时' unanswered)"
check "unanswered: a second login follows" "$(has 'spawning openconnect (attempt 2' unanswered)"
check "unanswered: never stopped as wrong password or declined" "$(grep -qE 'TERMINAL (auth-failure|approval-declined)' "$W/unanswered.out" && echo no || echo yes)"

check "rejected: a wrong password still stops at once" "$(has 'TERMINAL credentials-rejected' rejected)"
check "rejected: never shown as an approval wait" "$(hasnt 'awaiting-approval' rejected)"
check "rejected: no second try (anti-lockout)" "$(hasnt 'attempt 2' rejected)"

check "declined: shown as waiting first" "$(has '^STATE awaiting-approval' declined)"
check "declined: asked once more" "$(has '手机上的登录确认没有通过，' declined)"
check "declined: a second login follows" "$(has 'spawning openconnect (attempt 2' declined)"
check "declined: stops after the second failure" "$(has 'TERMINAL approval-declined' declined)"
check "declined: never called a wrong password" "$(grep -qE 'TERMINAL (auth-failure|credentials-rejected)' "$W/declined.out" && echo no || echo yes)"
check "declined: no third push" "$(hasnt 'attempt 3' declined)"

check "badgroup: stops cleanly with wrong-group message" "$(has '网关没有这个登录组' badgroup)"
check "badgroup: stops as auth-failure without retrying" "$(has 'TERMINAL auth-failure' badgroup)"
check "badgroup: never shows as an approval wait" "$(hasnt 'awaiting-approval' badgroup)"
check "badgroup: no second try" "$(hasnt 'attempt 2' badgroup)"

asks() { grep -Fxq -- "QUESTION $2" "$W/$1.out" && echo yes || echo no; }
check "code-form: asks in the gateway's own words" \
    "$(asks code-form '请打开手机上的验证 App -> 工作台 -> 动态口令，输入六位验证码.')"
check "code-other-names: asks whatever the form is called" "$(asks code-other-names 'Code sent -> check your phone')"
check "code-two-fields: asks for the first field" "$(asks code-two-fields 'Serial')"
check "code-two-fields: then for the second" "$(asks code-two-fields '序号后面的口令')"
check "code-beside: asks for the code in the password's own form" \
    "$(asks code-beside 'Please enter your credentials and OTP. | OTP')"
for name in code-form code-other-names code-two-fields code-beside code-slow code-menu-push code-menu-sms; do
    check "$name: the gateway took the code" "$(grep -q 'MOCK code accepted' "$W/$name.mock" && echo yes || echo no)"
    check "$name: the login went on to the tunnel" "$(grep -q 'MOCK CONNECT' "$W/$name.mock" && echo yes || echo no)"
done
check "code-menu-push: shows the choices" \
    "$(asks code-menu-push 'Choose how to verify: | 1 - Push to phone | 2 - Text message | Enter a number or a passcode')"
check "code-menu-sms: the choice leads to the next question" "$(asks code-menu-sms 'Enter the code from the text message')"
check "code-slow: checking the code is not shown as waiting for the phone" "$(hasnt 'awaiting-approval' code-slow)"
check "code-unanswered: stopping while it asks ends the login" "$(has 'TERMINAL manual-stop' code-unanswered)"
check "code-wrong: stops and says so" "$(has '二次验证没有通过' code-wrong)"
check "code-beside-wrong: says it may be the password or the code" "$(has '密码或验证码没有通过' code-beside-wrong)"
check "code-refusal: never taken for a question" "$(hasnt '^QUESTION' code-refusal)"
check "code-refusal: stops at once" "$([ "$(cat "$W/code-refusal.seconds")" -le 8 ] && echo yes || echo no)"
check "slow-bare-refusal: shown as waiting first" "$(has '^STATE awaiting-approval' slow-bare-refusal)"
check "slow-bare-refusal: follows declined one-more-try rule" "$(has '手机上的登录确认没有通过，' slow-bare-refusal)"
check "slow-bare-refusal: stops after the second failure" "$(has 'TERMINAL approval-declined' slow-bare-refusal)"
check "slow-bare-refusal: no third attempt (anti-lockout)" "$(hasnt 'attempt 3' slow-bare-refusal)"
for name in code-wrong code-beside-wrong; do
    check "$name: stops as auth-failure" "$(has 'TERMINAL auth-failure' $name)"
    check "$name: no second try (anti-lockout)" "$(hasnt 'attempt 2' $name)"
done
check "code-refusal: stops as credentials-rejected" "$(has 'TERMINAL credentials-rejected' code-refusal)"
check "code-refusal: no second try (anti-lockout)" "$(hasnt 'attempt 2' code-refusal)"
stops() {
    check "$1: says why" "$(has "^STATE disconnected $2" "$1")"
    check "$1: stops as auth-failure" "$(has 'TERMINAL auth-failure' "$1")"
    check "$1: no second try, no question" "$(grep -qE 'attempt 2|^QUESTION' "$W/$1.out" && echo no || echo yes)"
    check "$1: at once" "$([ "$(cat "$W/$1.seconds")" -le 8 ] && echo yes || echo no)"
}
stops no-sso '网关要求在浏览器里完成单点登录'
stops no-sso-external '网关要求在浏览器里完成单点登录'
stops no-posture '网关要求先检查这台 Mac 的安全状态'
stops no-new-password '网关要求先修改密码'
stops no-group '网关有多个登录组'
grep -qE "246810|$WRONG|777001" "$W"/*.out && check "codes never in the output" no || check "codes never in the output" yes

grep -q testpass "$W"/*.out && check "password never in the output" no || check "password never in the output" yes
# What the engine reported and openconnect's own last words, codes and password
# already masked (checked above): a rare failure on CI cannot be asked again.
[ $FAILS -eq 0 ] || for f in "$W"/*.out; do
    echo "== $(basename "$f" .out) ($(cat "${f%.out}.seconds" 2>/dev/null) s)"
    grep -E '^(STATE|QUESTION|TERMINAL|CHILD err|run-once:)|\[engine\]' "$f" | tail -40
done
DONE=1
echo "approval-wait FAILS=$FAILS"
[ $FAILS -eq 0 ]
