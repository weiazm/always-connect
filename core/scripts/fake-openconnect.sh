#!/bin/sh
# Stand-in for the openconnect CLI (DESIGN.md §20.8): exercises the
# engine's established-tunnel paths (connect hook, drop, reconnect)
# that a real gateway or tun device would be needed for otherwise.
# Reads the credential line from stdin like --passwd-on-stdin /
# --cookie-on-stdin, prints the CSTP CONNECT cookie header the engine
# captures, runs the given --script connect (the engine's env keeps
# test mode on), stays "up" for FAKE_UP_SECONDS, then runs the
# script's disconnect and exits non-zero: an unexpected drop.
# The script is run the way real openconnect runs it: --script is a
# shell command line for /bin/sh -c, the reason is in $reason (no
# argument). Running it as "$script" connect hid two bugs (§23.5).
script=""
group=""
using_cookie=0
for arg in "$@"; do
  case "$arg" in
    --script=*) script=${arg#--script=} ;;
    --authgroup=*) group=${arg#--authgroup=} ;;
    --cookie-on-stdin) using_cookie=1 ;;
  esac
done
read -r credential || true
if [ -n "${FAKE_CREDENTIAL_LOG:-}" ]; then
  printf '%s|%s|%s\n' "$using_cookie" "$group" "$credential" >> "$FAKE_CREDENTIAL_LOG"
fi
if [ "$using_cookie" = "1" ] && [ -n "${FAKE_REJECT_COOKIE_FILE:-}" ] && [ -f "$FAKE_REJECT_COOKIE_FILE" ]; then
  echo "Cookie is no longer valid, ending session" >&2
  exit 1
fi
if [ -n "${FAKE_CHALLENGE:-}" ]; then
  if [ "$using_cookie" = "1" ]; then
    echo "Cookie was rejected by server; exiting." >&2
    exit 2
  fi
  printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$credential"
  printf 'Got HTTP response: HTTP/1.1 200 OK\n'
  printf '< <?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request" aggregate-auth-version="2"><auth id="challenge"><message id="2" param1="Open token app -&#x3E; enter 6-digit code.">%%s</message><form><input type="password" name="answer" label="Response:"></input></form></auth></config-auth>\n'
  printf 'Response:' >&2
  if ! read -r answer; then
    printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
    exit 1
  fi
  printf '> <config-auth client="vpn" type="auth-reply"><auth><password>%s</password></auth></config-auth>\n' "$answer"
  printf 'Got HTTP response: HTTP/1.1 200 OK\n'
  if [ "$answer" != "$FAKE_CHALLENGE" ]; then
    printf '< <config-auth client="vpn" type="auth-request" aggregate-auth-version="2"><auth id="main"><error>Login failed.</error></auth></config-auth>\n'
    printf 'Login failed.\n' >&2
    printf 'Password:' >&2
    read -r _ || true
    printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
    exit 1
  fi
  printf '< <config-auth client="vpn" type="complete" aggregate-auth-version="2"></config-auth>\n'
fi
case "${FAKE_PRECONNECT:-}" in
  refused)
    echo "Failed to connect to vpn.example.test: Connection refused" >&2
    exit 1 ;;
  blocked)
    trap '' TERM
    printf '%s\n' "$$" > "$(dirname "$0")/preconnect.pid"
    while :; do sleep 0.05; done ;;
  blocked-slow-hup)
    trap '' TERM
    trap 'sleep 0.5; exit 129' HUP
    printf '%s\n' "$$" > "$(dirname "$0")/preconnect.pid"
    while :; do sleep 0.05; done ;;
  blocked-late-disconnect)
    if [ ! -f "$(dirname "$0")/preconnect.pid" ]; then
      echo "Cookie: webvpn=fakecookie42; webvpncontext=x"
      export TUNDEV=utun99 VPNGATEWAY=198.51.100.7 INTERNAL_IP4_ADDRESS=10.9.0.2
      reason=connect /bin/sh -c "$script" || exit 1
      trap '' TERM
      trap 'sleep 0.25; rm -f "$(dirname "$0")/new-session-routes" "$(dirname "$0")/new-session-dns"; echo "late-disconnect" >> "$(dirname "$0")/order.log"; exit 129' HUP
      printf '%s\n' "$$" > "$(dirname "$0")/preconnect.pid"
      while :; do sleep 0.05; done
    elif [ -n "${FAKE_CHECK_NO_LEDGER_ON_SECOND:-}" ]; then
      if [ -f "$FAKE_CHECK_NO_LEDGER_ON_SECOND" ]; then
        echo "ledger-present" > "$(dirname "$0")/ledger-at-start.log"
      else
        echo "ledger-clean" > "$(dirname "$0")/ledger-at-start.log"
      fi
    fi ;;
esac
# FAKE_SIGNAL_LOG: record how the engine ended this process (HUP keeps
# the session, TERM logs it off, DESIGN.md §30.1).
if [ -n "${FAKE_SIGNAL_LOG:-}" ]; then
  trap 'echo HUP >> "$FAKE_SIGNAL_LOG"; exit 129' HUP
fi
# FAKE_APPROVAL_GATE_FILE: simulate phone approval wait on password logins
# (emits password POST, waits silently until gate file exists so ApprovalProbe
# transitions to awaitingApproval, then emits 200 OK and connects).
if [ "$using_cookie" = "0" ] && [ -n "${FAKE_APPROVAL_GATE_FILE:-}" ]; then
  printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$credential"
  trap 'exit 143' TERM
  trap 'exit 129' HUP
  while [ ! -f "$FAKE_APPROVAL_GATE_FILE" ]; do
    sleep 0.05
  done
  printf 'Got HTTP response: HTTP/1.1 200 OK\n'
fi
# FAKE_CONNECT_DELAY: a login that takes a while (what happens before
# the tunnel is up).
[ -n "${FAKE_CONNECT_DELAY:-}" ] && sleep "$FAKE_CONNECT_DELAY"
echo "Cookie: webvpn=fakecookie42; webvpncontext=x"
export TUNDEV=utun99 VPNGATEWAY=198.51.100.7 INTERNAL_IP4_ADDRESS=10.9.0.2
# FAKE_CONNECT_HOOK: the connect hook line a real network would give
# (phys=, physgw=, lanex= are absent in test mode), sent instead of the
# script's own.
if [ -n "${FAKE_CONNECT_HOOK:-}" ]; then
  echo "AC_HOOK $FAKE_CONNECT_HOOK"
else
  reason=connect /bin/sh -c "$script" || exit 1
fi
if [ "${FAKE_PRECONNECT:-}" = "blocked-late-disconnect" ]; then
  echo "ok" > "$(dirname "$0")/new-session-routes"
  echo "ok" > "$(dirname "$0")/new-session-dns"
  echo "new-connect" >> "$(dirname "$0")/order.log"
fi
# SIGTERM (a manual stop) ends the stand-in and its sleep together: an
# orphaned sleep would keep the caller's output pipe open.
sleep "${FAKE_UP_SECONDS:-1}" &
up=$!
stop_on_term() {
  kill "$up" 2>/dev/null || true
  [ -n "${FAKE_SIGNAL_LOG:-}" ] && echo TERM >> "$FAKE_SIGNAL_LOG"
  [ -n "${FAKE_STOP_DELAY:-}" ] && sleep "$FAKE_STOP_DELAY"
  exit 143
}
trap stop_on_term TERM
stop_on_hup() {
  kill "$up" 2>/dev/null || true
  [ -n "${FAKE_SIGNAL_LOG:-}" ] && echo HUP >> "$FAKE_SIGNAL_LOG"
  [ -n "${FAKE_HUP_DELAY:-}" ] && sleep "$FAKE_HUP_DELAY"
  exit 129
}
if [ -n "${FAKE_SIGNAL_LOG:-}" ] || [ -n "${FAKE_HUP_DELAY:-}" ]; then
  trap stop_on_hup HUP
fi
wait $up
trap - TERM
# FAKE_INTERNAL_RECONNECT=1: lose the session once and get it back inside
# this process, as openconnect does after a network change (§28.1).
# FAKE_RECONNECT_CAUSE: what openconnect says before such a reconnect
# (e.g. its dead-peer line), said twice like a retry would (§114).
if [ -n "${FAKE_INTERNAL_RECONNECT:-}" ]; then
  if [ -n "${FAKE_RECONNECT_CAUSE:-}" ]; then
    echo "$FAKE_RECONNECT_CAUSE" >&2
    echo "$FAKE_RECONNECT_CAUSE" >&2
  fi
  reason=attempt-reconnect /bin/sh -c "$script"
  sleep 1
  reason=reconnect /bin/sh -c "$script"
  sleep 1
fi
reason=disconnect /bin/sh -c "$script"
exit 1
