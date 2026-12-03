#!/bin/bash
# Real drop test for the Cisco engine (DESIGN.md §21.17, mac-proof H2).
# With the VPN and AlwaysConnect running, drop Cisco's session and read
# the App's connection state through its command line. Then probe:
#   web  - HTTPS through the default route (must FAIL while down: a
#          success means traffic left over the local network = leak)
#   dns  - a lookup through the system resolver (allowed on purpose)
#   lan  - the local router (allowed: home LAN / allowlist)
# until Cisco is connected again (approve on the phone) or 150 s pass.
# `run` restores settings and verifies internet access after the test.
#
# Usage: scripts/drop-test.sh        (VPN connected, App running)
set -uo pipefail

LIMIT=${LIMIT:-150}
[[ "$LIMIT" =~ ^[1-9][0-9]{0,3}$ ]] || { echo 'LIMIT must be 1–9999 seconds' >&2; exit 2; }
AC=$(cd "$(dirname "$0")" && pwd)/alwaysconnect
exec "$AC" run --timeout "$((LIMIT + 25))" -- /bin/bash -s -- "$AC" "$LIMIT" <<'TEST'
set -uo pipefail
AC=$1
LIMIT=$2
VPN=/opt/cisco/secureclient/bin/vpn
field() { /usr/bin/plutil -extract "$1" raw -; }
state() { "$AC" status --json | field connection.state; }
web() { curl -q --noproxy '*' -s -m 4 -o /dev/null -w '%{http_code}' https://www.apple.com 2>/dev/null || true; }
reachable() { [[ $1 =~ ^[1-5][0-9][0-9]$ ]]; }
dns() { [ -n "$(dig +time=2 +tries=1 +short apple.com 2>/dev/null | head -1)" ] && echo ok || echo fail; }
ROUTER=$(ipconfig getoption en0 router 2>/dev/null || true)
lan() {
    [ -n "$ROUTER" ] || { echo none; return; }
    for port in 53 80 443; do
        nc -z -G 2 "$ROUTER" "$port" >/dev/null 2>&1 && { echo ok; return; }
    done
    ping -c 1 -t 2 "$ROUTER" >/dev/null 2>&1 && echo ok || echo fail
}

status=$("$AC" status --json) || exit $?
if [ "$(field connection.engine <<<"$status")" != cisco ] || \
   [ "$(field connection.state <<<"$status")" != connected ] || \
   [ "$(field drop_protection.on <<<"$status")" != true ]; then
    echo 'Connect with Cisco and enable drop protection in AlwaysConnect first.' >&2
    exit 2
fi
baseline=$(web)
reachable "$baseline" || { echo 'The baseline HTTPS probe failed. The Cisco session was not disconnected.' >&2; exit 1; }

START=$(date +%s)
t() { echo $(( $(date +%s) - START )); }
echo "t=0 baseline: cisco=connected web=$baseline dns=$(dns) lan=$(lan)"
"$VPN" disconnect >/dev/null 2>&1 || { echo 'Cisco could not drop the session.' >&2; exit 1; }
echo "t=$(t) dropped Cisco's session; approve the phone push when it arrives"

leaks=0; blocked=0; dns_ok=0; lan_ok=0; down=0; back=""
while [ "$(t)" -lt "$LIMIT" ]; do
    before=$(state) || exit $?
    w=$(web); d=$(dns); l=$(lan)
    after=$(state) || exit $?
    echo "t=$(t) cisco=$before/$after web=$w dns=$d lan=$l"
    if [ "$before" != connected ] && [ "$after" != connected ]; then
        down=$((down + 1))
        if reachable "$w"; then leaks=$((leaks + 1)); else blocked=$((blocked + 1)); fi
        [ "$d" = ok ] && dns_ok=$((dns_ok + 1))
        [ "$l" = ok ] && lan_ok=$((lan_ok + 1))
    elif [ "$before" = connected ] && [ "$after" = connected ] && [ "$down" -gt 0 ] && reachable "$w"; then
        back=$(t); break
    fi
    sleep 3
done

echo "== result"
echo "probes while down: $down  leaked: $leaks  blocked: $blocked  dns ok: $dns_ok  lan ok: $lan_ok"
[ -n "$back" ] && echo "reconnected after ${back}s" || echo "reconnection was not confirmed within ${LIMIT}s"
if [ "$down" -eq 0 ]; then
    echo 'No complete probe observed the VPN down.'
elif [ "$leaks" -eq 0 ]; then
    echo 'NO LEAK: none of the HTTPS probes succeeded while the VPN was down.'
else
    echo "LEAK: $leaks HTTPS probe(s) succeeded while the VPN was down."
fi
[ "$down" -gt 0 ] && [ "$leaks" -eq 0 ] && [ -n "$back" ]
TEST
