#!/bin/bash
# Test the installed hook text with stubs. The Rust tests own route decisions.
set -euo pipefail

SOURCE=${1:?pass the dumped vpnc script}
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
export HOOK_TEST_LOG="$WORK/commands"
if grep -En '(^|[[:space:]/])route[[:space:]]+-n|route-state' "$SOURCE"; then
    echo "the hook still writes its own routes or journal" >&2
    exit 1
fi
sed "s|^ROUTE_HELPER=.*|ROUTE_HELPER=$WORK/helper|" "$SOURCE" > "$WORK/hook"
cat > "$WORK/helper" <<'STUB'
#!/bin/sh
echo "$*" >> "$HOOK_TEST_LOG"
[ "${HOOK_TEST_FAIL:-0}" = 0 ] || exit 1
case "$*" in
    "routes connect "*) echo "en0 192.0.2.1" ;;
    "routes follow "*) echo "en1 198.51.100.1" ;;
    "routes restore") ;;
    *) exit 2 ;;
esac
STUB
cat > "$WORK/ifconfig" <<'STUB'
#!/bin/sh
echo "ifconfig $*" >> "$HOOK_TEST_LOG"
STUB
cat > "$WORK/scutil" <<'STUB'
#!/bin/sh
echo "scutil" >> "$HOOK_TEST_LOG"
cat >/dev/null
STUB
chmod +x "$WORK/"{hook,helper,ifconfig,scutil}
export PATH="$WORK:$PATH"
unset ALWAYSCONNECT_NO_ROUTES
export TUNDEV=utun7 VPNGATEWAY=203.0.113.5 INTERNAL_IP4_ADDRESS=198.51.100.10
export INTERNAL_IP4_DNS="198.51.100.53 198.51.100.54" ALWAYSCONNECT_MANUAL_FLAG_PATH="$WORK/manual"

"$WORK/hook" connect | grep -Fx 'AC_HOOK connect tun=utun7 gateway=203.0.113.5 dns=198.51.100.53,198.51.100.54 phys=en0 physgw=192.0.2.1'
diff -u <(printf '%s\n' 'ifconfig utun7 inet 198.51.100.10 198.51.100.10 netmask 255.255.255.255 mtu 1300 up' 'routes connect 203.0.113.5 utun7 198.51.100.10' scutil) "$HOOK_TEST_LOG"
: > "$HOOK_TEST_LOG"
"$WORK/hook" disconnect | grep -Fx 'AC_HOOK disconnect-held'
test ! -s "$HOOK_TEST_LOG"
"$WORK/hook" attempt-reconnect | grep -Fx 'AC_HOOK attempt-reconnect phys=en1 physgw=198.51.100.1'
grep -Fx 'routes follow utun7' "$HOOK_TEST_LOG"
"$WORK/hook" reconnect | grep -Fx 'AC_HOOK reconnect tun=utun7 dns=198.51.100.53,198.51.100.54'
CISCO_DEF_DOMAIN=office.example CISCO_SPLIT_DNS="svc.example, search.example" "$WORK/hook" reconnect |
    grep -Fx 'AC_HOOK reconnect tun=utun7 dns=198.51.100.53,198.51.100.54 dnsdomains=office.example,svc.example,search.example'
touch "$ALWAYSCONNECT_MANUAL_FLAG_PATH"
"$WORK/hook" disconnect | grep -Fx 'AC_HOOK disconnect-manual'
"$WORK/hook" restore | grep -Fx 'AC_HOOK restore'
test "$(grep -c '^routes restore$' "$HOOK_TEST_LOG")" = 2
: > "$HOOK_TEST_LOG"
if HOOK_TEST_FAIL=1 "$WORK/hook" connect > "$WORK/reply"; then
    echo "hook reported success after failed route setup" >&2
    exit 1
fi
test ! -s "$WORK/reply"
! grep -q '^scutil$' "$HOOK_TEST_LOG"
: > "$HOOK_TEST_LOG"
ALWAYSCONNECT_GATEWAY_IP=203.0.113.8 "$WORK/hook" connect | grep -F 'gateway=203.0.113.8'
grep -Fx 'routes connect 203.0.113.8 utun7 198.51.100.10' "$HOOK_TEST_LOG"
: > "$HOOK_TEST_LOG"
ALWAYSCONNECT_NO_ROUTES=1 "$WORK/hook" connect | grep -Fx 'AC_HOOK connect tun=utun7 gateway=203.0.113.5 dns=198.51.100.53,198.51.100.54'
test ! -s "$HOOK_TEST_LOG"
DONE=1
