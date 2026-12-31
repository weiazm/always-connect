#!/bin/bash
# Exercise journal cleanup and the final recovery check with command
# replacements; no launchctl, route, pfctl or live network state is touched.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
python3 - "$ROOT/scripts/reset-network.sh" "$WORK/reader.sh" <<'PY'
from pathlib import Path
import shlex, sys
s=Path(sys.argv[1]).read_text()
# Check before executing any extracted shell: an absolute path bypasses the
# harness's shell function. Keep newline/command boundaries, quoting and
# comments so both pfctl and /sbin/pfctl are checked without running either.
# This is a lexical guard, not a shell interpreter: it does not resolve
# variables such as PF=/sbin/pfctl followed by "$PF" -d.
lexer=shlex.shlex(s, posix=True, punctuation_chars=';&|()\n')
lexer.whitespace=' \t\r'; command=[]
for token in list(lexer)+['\n']:
    if token and all(c in ';&|()\n' for c in token):
        if any(Path(word).name=='pfctl' for word in command) and '-d' in command:
            raise SystemExit('FAIL recovery may disable shared PF (bare or absolute command)')
        command=[]
    else: command.append(token)
start=s.index('scope_interface_identity() {'); reader=s.index('restore_scoped_routes_from_journal() {'); end=s.index('\n}',reader)+2
native=s.index('native_route_entry() {'); native_end=s.index('\n}',native)+2
retire=s.index('direct_route_table() {'); retire_fn=s.index('retire_direct_routes() {'); retire_end=s.index('\n}',retire_fn)+2
fallback=s.index('restore_ledger_without_helper() {'); fallback_end=s.index('\n}',fallback)+2
Path(sys.argv[2]).write_text(s[native:native_end]+'\n'+s[retire:retire_end]+'\n'+s[start:end]+'\n'+s[fallback:fallback_end]+'\n')
Path(sys.argv[2]).with_name('verify.sh').write_text(s[s.index('# 6 verify'):])
anchor=s.index('clear_our_anchor() {'); anchor_end=s.index('\n}',anchor)+2
Path(sys.argv[2]).with_name('anchor.sh').write_text(s[anchor:anchor_end]+'\n')
start=s.index('DAEMON_PATTERN='); end=s.index('for p in $(pgrep', start)
Path(sys.argv[2]).with_name('stop.sh').write_text(s[start:end])
bounded_start=s.index('note_failed() {'); bounded_end=s.index('\nrun() {', bounded_start)
Path(sys.argv[2]).with_name('bounded.sh').write_text(s[bounded_start:bounded_end]+'\n')
start=s.index('# Sweep a launch already handed off'); end=s.index('# 6 verify', start)
Path(sys.argv[2]).with_name('restart.sh').write_text(s[start:end])
PY
source "$WORK/reader.sh"
for address in 0.0.0.0 127.0.0.1 127.0.0.0/8 169.254.1.2 224.0.0.1 240.0.0.1 255.255.255.255 203.0.113.8; do
  native_route_entry "$address" 1 '203.0.113.8' || { echo 'native/control entry not protected'; exit 1; }
done
for address in 10.0.0.1 172.16.0.1 192.168.1.2 203.0.113.9 10.20.0.0/16; do
  if native_route_entry "$address" 1 '203.0.113.8'; then echo 'ordinary private/unicast entry rejected'; exit 1; fi
done
native_route_entry '203.0.113.9' 0 ''
native_route_entry '203.0.113.8/32' 1 $'127.0.0.1\n203.0.113.8\n10.8.0.2'

run() { printf '%s\n' "$*" >> "$WORK/calls"; }
scope_interface_identity() { [ "${TEST_UNKNOWN:-}" != 1 ] || return 2; printf '%s\n' "${TEST_IDENTITY:-107 10.8.0.2}"; }
printf 'AC_BOOT=boot-1\nAC_TUN=utun8\nAC_TUNS="utun7 utun8"\nAC_SCOPED_TUN=utun8\nAC_SCOPED_INDEX=107\nAC_SCOPED_ADDR=10.8.0.2\n' > "$WORK/journal"
restore_scoped_routes_from_journal "$WORK/journal" boot-1
[ "$(wc -l < "$WORK/calls" | tr -d ' ')" = 1 ]
grep -qx '/sbin/route -n delete -ifscope utun8 default' "$WORK/calls"
: > "$WORK/calls"
if TEST_UNKNOWN=1 restore_scoped_routes_from_journal "$WORK/journal" boot-1; then
  echo "unknown interface identity must remain pending"; exit 1
fi
restore_scoped_routes_from_journal "$WORK/journal" new-boot
TEST_IDENTITY='999 10.8.0.2' restore_scoped_routes_from_journal "$WORK/journal" boot-1
TEST_IDENTITY='107 198.51.100.2' restore_scoped_routes_from_journal "$WORK/journal" boot-1
restore_scoped_routes_from_journal "$WORK/missing" boot-1
printf 'AC_BOOT=boot-1\nAC_SCOPED_TUN="utun5;evil"\nAC_SCOPED_INDEX=107\nAC_SCOPED_ADDR=10.8.0.2\n' > "$WORK/journal"
restore_scoped_routes_from_journal "$WORK/journal" boot-1
[ ! -s "$WORK/calls" ]
# Without the installed binary, the current ledger still protects a reused
# utun and removes only its confirmed gateway and default routes.
DRY=1
say() { :; }
collect_direct_addresses() { own_known=1; own_addresses=""; }
direct_route_table() {
  printf 'Destination Gateway Flags Netif Expire\ndefault 10.8.0.2 UGScg utun8\ndefault link#8 UScIg utun8\n203.0.113.5 192.0.2.1 UGHS en0\n'
}
printf '%s\n' 'boot boot-1' 'tunnel {"tunnel":{"name":"utun8","index":107,"address":"10.8.0.2"},"gateway":"203.0.113.5","gateway_owners":[{"interface":"en0","router":"192.0.2.1"}]}' > "$WORK/ledger"
restore_ledger_without_helper "$WORK/ledger" boot-1
grep -Fxq '/sbin/route -n delete default' "$WORK/calls"
grep -Fxq '/sbin/route -n delete -ifscope utun8 default' "$WORK/calls"
grep -Fxq '/sbin/route -n delete -host 203.0.113.5' "$WORK/calls"
: > "$WORK/calls"
TEST_IDENTITY='119 10.8.0.3' restore_ledger_without_helper "$WORK/ledger" boot-1
! grep -q 'delete.*default' "$WORK/calls"
test -f "$WORK/ledger"
# The TUN journal removes only the exact tagged entries of this boot.
(
  : > "$WORK/calls"
  direct_route_table() {
    printf '%s\n' 'Destination Gateway Flags Netif Expire' '203.0.113/24 127.0.0.1 URS12 lo0' \
      '203.0.113/25 link#42 US12 utun7' '203.0.113.128/25 link#42 US utun7'
  }
  printf '%s\n' 'boot boot-1' 'proxy-routes-v2' 'reject 203.0.113.0/24' \
    'tun 203.0.113.0/25 utun7 42' 'tun 203.0.113.128/25 utun7 42' > "$WORK/tun-routes"
  TEST_IDENTITY='42 198.19.255.249' retire_proxy_routes "$WORK/tun-routes" boot-1
  grep -xF '/sbin/route -n delete -net 203.0.113.0/25' "$WORK/calls"
  grep -xF '/sbin/route -n delete -net 203.0.113.0/24' "$WORK/calls"
  ! grep -q 'delete.*203.0.113.128' "$WORK/calls"
  : > "$WORK/calls"
  TEST_IDENTITY='99 198.19.255.249' retire_proxy_routes "$WORK/tun-routes" boot-1
  ! grep -q 'delete.*/25' "$WORK/calls"
  : > "$WORK/calls"
  if TEST_UNKNOWN=1 retire_proxy_routes "$WORK/tun-routes" boot-1; then exit 1; fi
  [ ! -s "$WORK/calls" ]
  test -f "$WORK/tun-routes"
  printf 'unknown\n' >> "$WORK/tun-routes"
  if retire_proxy_routes "$WORK/tun-routes" boot-1; then exit 1; fi
)
# Unknown facts and actual delete errors preserve only unfinished entries.
direct_route_table() {
 printf 'Destination Gateway Flags Netif Expire\n'
 for host in 203.0.113.9 203.0.113.10; do
   grep -Fxq "$host" "$WORK/retired-targets" || printf '%s 192.168.1.1 UGHS en0\n' "$host"
 done
}
: > "$WORK/retired-targets"
DRY=0
say() { :; }
run() {
  if [ "$1" = /sbin/route ]; then
    printf '%s\n' "$*" >> "$WORK/direct-calls"
    case "$*" in *"${FAILED_TARGET:-never-match}"*) return 1;; esac
    [ "${KEEP_KERNEL_ROW:-0}" = 1 ] || printf '%s\n' "${!#}" >> "$WORK/retired-targets"
    return 0
  fi
  "$@"
}
printf 'boot boot-1\n203.0.113.9 192.168.1.1\n203.0.113.10 192.168.1.1\n' > "$WORK/direct"
if retire_direct_routes "$WORK/direct" boot-1 0 ''; then echo 'unknown facts lost pending state'; exit 1; fi
[ -f "$WORK/direct" ]
[ ! -e "$WORK/direct-calls" ]
if FAILED_TARGET=203.0.113.10 retire_direct_routes "$WORK/direct" boot-1 1 ''; then echo 'failed delete was retired'; exit 1; fi
! grep -q '203.0.113.9 ' "$WORK/direct"
grep -q '203.0.113.10 ' "$WORK/direct"
retire_direct_routes "$WORK/direct" boot-1 1 ''
[ ! -e "$WORK/direct" ]
: > "$WORK/retired-targets"
printf 'boot boot-1\n203.0.113.9 192.168.1.1\n' > "$WORK/direct"
if KEEP_KERNEL_ROW=1 retire_direct_routes "$WORK/direct" boot-1 1 ''; then echo "unconfirmed removal reported success"; exit 1; fi
grep -qx 'retire 203.0.113.9 192.168.1.1' "$WORK/direct"
: > "$WORK/direct-calls"
printf 'boot previous-boot\n203.0.113.9 192.168.1.1\n' > "$WORK/direct"
retire_direct_routes "$WORK/direct" boot-1 1 ''
[ ! -e "$WORK/direct" ]
[ ! -s "$WORK/direct-calls" ]
: > "$WORK/direct-calls"
printf 'boot boot-1\nretire 203.0.113.9 192.168.1.1\n' > "$WORK/direct"
if retire_direct_routes "$WORK/direct" boot-1 1 '';then echo 'unconfirmed intent was replayed';exit 1;fi
[ ! -s "$WORK/direct-calls" ]
grep -q '^retire 203.0.113.9' "$WORK/direct"
direct_route_table() { printf 'Destination Gateway Flags Netif Expire\nunreadable-row\n'; }
if retire_direct_routes "$WORK/direct" boot-1 1 '';then echo 'unknown table was treated as absent';exit 1;fi
[ ! -s "$WORK/direct-calls" ]
grep -q '^retire 203.0.113.9' "$WORK/direct"
direct_route_table() { printf 'Destination Gateway Flags Netif Expire\n'; }
retire_direct_routes "$WORK/direct" boot-1 1 ''
[ ! -e "$WORK/direct" ]
# The proxied range's loopback route (DESIGN §69) is retired from its own
# journal by the same reader: deleted as a network, journal gone.
: > "$WORK/direct-calls"
direct_route_table() {
  printf 'Destination Gateway Flags Netif Expire\n'
  grep -Fxq '198.19.128.0/17' "$WORK/retired-targets" || printf '198.19.128/17 127.0.0.1 UGSc lo0\n'
}
printf 'boot boot-1\n198.19.128.0/17 127.0.0.1\n' > "$WORK/proxy-routes"
retire_direct_routes "$WORK/proxy-routes" boot-1 1 '127.0.0.1'
grep -qx '/sbin/route -n delete -net 198.19.128.0/17' "$WORK/direct-calls"
[ ! -e "$WORK/proxy-routes" ]
# §148.6: 4-column direct ledger rows (dst gw iface local_ip) and retire/install
# 5-column rows must still parse the gateway cleanly and delete owned routes.
: > "$WORK/direct-calls"
: > "$WORK/retired-targets"
direct_route_table() {
  printf 'Destination Gateway Flags Netif Expire\n'
  grep -Fxq '203.0.113.9' "$WORK/retired-targets" || printf '203.0.113.9 192.168.1.1 UGHS en0\n'
  grep -Fxq '203.0.113.10' "$WORK/retired-targets" || printf '203.0.113.10 192.168.1.1 UGHS en0\n'
}
printf 'boot boot-1\n203.0.113.9 192.168.1.1 en0 192.168.1.10\nretire 203.0.113.10 192.168.1.1 en0 192.168.1.10\n' > "$WORK/direct-v4"
if retire_direct_routes "$WORK/direct-v4" boot-1 1 ''; then echo '4-column retire row was dropped while kernel row still existed'; exit 1; fi
grep -qx '/sbin/route -n delete -host 203.0.113.9' "$WORK/direct-calls"
! grep -q '203.0.113.9 ' "$WORK/direct-v4"
grep -qx 'retire 203.0.113.10 192.168.1.1' "$WORK/direct-v4"
direct_route_table() { printf 'Destination Gateway Flags Netif Expire\n'; }
retire_direct_routes "$WORK/direct-v4" boot-1 1 ''
[ ! -e "$WORK/direct-v4" ]
grep -q 'PROXY_ANCHOR=com.apple/301.AlwaysConnectProxy' "$ROOT/scripts/reset-network.sh"
grep -q 'pfctl -a "$PROXY_ANCHOR" -F nat' "$ROOT/scripts/reset-network.sh"
grep -q 'proxy-routes proxy-pf-token' "$ROOT/scripts/reset-network.sh"
# §69.20: the proxy-only DNS entry is removed too, only ours (via bounded scutil_run_script).
grep -q 'PROXY_DNS_KEY=State:/Network/Service/AlwaysConnect-Proxy/DNS' "$ROOT/scripts/reset-network.sh"
grep -qF 'remove %s\nclose\n'\'' "$PROXY_DNS_KEY"' "$ROOT/scripts/reset-network.sh"
# Managed proxy engine + legacy Hysteria2 processes and runtime dir are cleaned too.
grep -q 'AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy' "$ROOT/scripts/reset-network.sh"
grep -q 'AlwaysConnect-hysteria/bin/hysteria' "$ROOT/scripts/reset-network.sh"
grep -q 'AlwaysConnect-hysteria-client/bin/hysteria' "$ROOT/scripts/reset-network.sh"
grep -q 'AlwaysConnect-hysteria' "$ROOT/scripts/reset-network.sh"
direct_route_table() { printf 'Destination Gateway Flags Netif Expire\n'; }
# Fail the final metadata write after one deletion completed and one failed.
# The durable intent must prevent another deletion after a process restart.
writer_definition=$(declare -f write_direct_journal)
eval "${writer_definition/write_direct_journal/real_write_direct_journal}"
JOURNAL_WRITES=0
write_direct_journal() {
  JOURNAL_WRITES=$((JOURNAL_WRITES+1))
  [ "$JOURNAL_WRITES" -eq 1 ] || return 1
  real_write_direct_journal "$@"
}
direct_route_table() {
 printf 'Destination Gateway Flags Netif Expire\n203.0.113.9 192.168.1.1 UGHS en0\n203.0.113.10 192.168.1.1 UGHS en0\n'
}
: > "$WORK/direct-calls"
printf 'boot boot-1\n203.0.113.9 192.168.1.1\n203.0.113.10 192.168.1.1\n' > "$WORK/direct"
if FAILED_TARGET=203.0.113.10 retire_direct_routes "$WORK/direct" boot-1 1 '';then echo 'metadata failure reported success';exit 1;fi
[ "$(wc -l < "$WORK/direct-calls" | tr -d ' ')" = 2 ]
grep -q '^retire 203.0.113.9' "$WORK/direct"
eval "$writer_definition"
if retire_direct_routes "$WORK/direct" boot-1 1 '';then echo 'interrupted deletion was replayed';exit 1;fi
[ "$(wc -l < "$WORK/direct-calls" | tr -d ' ')" = 2 ]
direct_route_table() { printf 'Destination Gateway Flags Netif Expire\n'; }
retire_direct_routes "$WORK/direct" boot-1 1 ''
[ ! -e "$WORK/direct" ]
# A failed system validator must keep its delete authority pending.
native_definition=$(declare -f native_route_entry)
printf '#!/bin/bash\nexit 2\n' > "$WORK/failed-awk"
chmod +x "$WORK/failed-awk"
failed_awk_command="\"$WORK/failed-awk\""
eval "${native_definition/\/usr\/bin\/awk/$failed_awk_command}"
direct_route_table() { printf 'Destination Gateway Flags Netif Expire\n203.0.113.9 192.168.1.1 UGHS en0\n'; }
: > "$WORK/direct-calls"
printf 'boot boot-1\n203.0.113.9 192.168.1.1\n' > "$WORK/direct"
if retire_direct_routes "$WORK/direct" boot-1 1 ''; then echo 'failed native validator authorized deletion'; exit 1; fi
[ ! -s "$WORK/direct-calls" ]
grep -q '203.0.113.9' "$WORK/direct"
eval "$native_definition"

# A failed website probe never authorizes disabling shared packet filtering.
# Execute the production tail in a child because it deliberately calls exit.
cat > "$WORK/verify-harness.sh" <<'SH'
#!/bin/bash
set -u
WORK=$1; DRY=$2; PROBE_STATUS=$3
CLEANUP_ONLY=${CLEANUP_ONLY:-0}
FROM_APP=1; PROCESSES_CONFIRMED=${PROCESSES_CONFIRMED:-1}
say() { printf '%s\n' "$*"; }
sleep() { :; }
route() { printf 'interface: en0\n'; }
pfctl() { printf '%s\n' "$*" >> "$WORK/pf-calls"; }
webok() { printf 'probe\n' >> "$WORK/probe-calls"; return "$PROBE_STATUS"; }
source "$WORK/verify.sh"
SH
# Our anchor is read back after the flush; a missing anchor counts as empty,
# leftover rules or an unreadable anchor do not (§61.4).
cat > "$WORK/anchor-harness.sh" <<'SH'
#!/bin/bash
set -u
WORK=$1; DRY=$2; MODE=$3; ANCHOR=com.apple/250.AlwaysConnect
run() { if [ "$DRY" = 1 ]; then echo "  [dry-run] $*"; else "$@" >/dev/null 2>&1; fi; }
pfctl() {
  printf '%s\n' "$*" >> "$WORK/anchor-calls"
  case "$*" in *-F*) return 0;; esac
  case "$MODE" in
    empty) return 0;;
    leftover) echo 'block drop out quick all'; return 0;;
    missing) echo 'pfctl: DIOCGETRULES: Invalid argument' >&2; return 1;;
    denied) echo 'pfctl: /dev/pf: Permission denied' >&2; return 1;;
  esac
}
source "$WORK/anchor.sh"
clear_our_anchor
SH
for case in empty:0 missing:0 leftover:1 denied:1; do
  mode=${case%%:*}; want=${case##*:}; : > "$WORK/anchor-calls"
  if bash "$WORK/anchor-harness.sh" "$WORK" 0 "$mode"; then got=0; else got=1; fi
  [ "$got" = "$want" ] || { echo "FAIL anchor read-back $mode: got $got want $want"; exit 1; }
  grep -q -- '-a com.apple/250.AlwaysConnect -F all' "$WORK/anchor-calls" || { echo 'FAIL anchor not flushed'; exit 1; }
  if grep -v -- '-a com.apple/250.AlwaysConnect' "$WORK/anchor-calls" | grep -q .; then echo 'FAIL touched PF outside our anchor'; exit 1; fi
done
: > "$WORK/anchor-calls"
bash "$WORK/anchor-harness.sh" "$WORK" 1 leftover > /dev/null
[ ! -s "$WORK/anchor-calls" ] || { echo 'FAIL dry-run touched PF'; exit 1; }
for confirmed in 1 0; do
  if ANCHOR_CONFIRMED=$confirmed bash "$WORK/verify-harness.sh" "$WORK" 0 1 > "$WORK/verify-output"; then
    echo 'FAIL failed probe reported success'; exit 1
  fi
  grep -q '重启电脑' "$WORK/verify-output" || { echo 'FAIL no next step after a failed probe'; exit 1; }
done
grep -q '没能确认' "$WORK/verify-output" || { echo 'FAIL unconfirmed anchor not reported'; exit 1; }
# A working page with leftover or unreadable anchor rules is not a recovery
# (leftover and read failure both leave ANCHOR_CONFIRMED=0).
for anchor_state in unset 0; do
  if [ "$anchor_state" = unset ]; then
    if bash "$WORK/verify-harness.sh" "$WORK" 0 0 > "$WORK/verify-output"; then echo 'FAIL success without anchor confirmation'; exit 1; fi
  elif ANCHOR_CONFIRMED=0 bash "$WORK/verify-harness.sh" "$WORK" 0 0 > "$WORK/verify-output"; then
    echo 'FAIL working page hid leftover anchor rules'; exit 1
  fi
  grep -q '没能确认' "$WORK/verify-output" && grep -q '重启电脑' "$WORK/verify-output" || { echo 'FAIL unconfirmed anchor not explained'; exit 1; }
  ! grep -q '网络已恢复' "$WORK/verify-output" || { echo 'FAIL claimed recovery with an unconfirmed anchor'; exit 1; }
done

for probe_status in 0 1; do
  : > "$WORK/pf-calls"
  if ANCHOR_CONFIRMED=1 bash "$WORK/verify-harness.sh" "$WORK" 0 "$probe_status" > "$WORK/verify-output"; then
    verify_status=0
  else
    verify_status=$?
  fi
  [ ! -s "$WORK/pf-calls" ] || { echo 'FAIL recovery changed shared PF after a website probe'; exit 1; }
  [ "$verify_status" = "$probe_status" ] || { echo 'FAIL recovery reported the wrong connectivity result'; exit 1; }
done
: > "$WORK/probe-calls"
bash "$WORK/verify-harness.sh" "$WORK" 1 1 > "$WORK/verify-output"
[ ! -s "$WORK/probe-calls" ]
[ ! -s "$WORK/pf-calls" ]
if PROCESSES_CONFIRMED=0 ANCHOR_CONFIRMED=1 bash "$WORK/verify-harness.sh" "$WORK" 0 0 > "$WORK/verify-output"; then
    echo 'FAIL a working page hid a process stop failure'; exit 1
fi
grep -q '没能确认 AlwaysConnect 已停止' "$WORK/verify-output"
# Surviving daemon after bootout: service is intentionally not re-registered,
# so user-facing output must explicitly advise restarting the Mac (§153.1).
if PROCESSES_CONFIRMED=0 UNLOADED=1 KEEP_UNLOADED=0 ANCHOR_CONFIRMED=1 bash "$WORK/verify-harness.sh" "$WORK" 0 0 > "$WORK/verify-output"; then
    echo 'FAIL surviving unloaded daemon reported success'; exit 1
fi
grep -q '未重新登记' "$WORK/verify-output" && grep -q '请重启电脑' "$WORK/verify-output" || {
    echo 'FAIL surviving daemon did not explain restart next step'; cat "$WORK/verify-output"; exit 1
}
if CLEANUP_ONLY=1 PROCESSES_CONFIRMED=0 UNLOADED=1 KEEP_UNLOADED=0 ANCHOR_CONFIRMED=1 bash "$WORK/verify-harness.sh" "$WORK" 0 0 > "$WORK/verify-output"; then
    echo 'FAIL cleanup-only accepted surviving unloaded daemon'; exit 1
fi
grep -q '未重新登记' "$WORK/verify-output" && grep -q '请重启电脑' "$WORK/verify-output" || {
    echo 'FAIL cleanup-only surviving daemon did not explain restart next step'; cat "$WORK/verify-output"; exit 1
}

: > "$WORK/probe-calls"
CLEANUP_ONLY=1 ANCHOR_CONFIRMED=1 bash "$WORK/verify-harness.sh" "$WORK" 0 1 > "$WORK/verify-output"
grep -q '网络状态已清理' "$WORK/verify-output"
[ ! -s "$WORK/probe-calls" ]
for pending in 'PROCESSES_CONFIRMED=0' 'ANCHOR_CONFIRMED=0' 'ROUTE_PENDING=1'; do
    if env CLEANUP_ONLY=1 ANCHOR_CONFIRMED=1 "$pending" bash "$WORK/verify-harness.sh" "$WORK" 0 0 > "$WORK/verify-output"; then
        echo "FAIL cleanup-only accepted $pending"; exit 1
    fi
    grep -q '未能确认 AlwaysConnect 网络状态已清理' "$WORK/verify-output"
done
[ ! -s "$WORK/probe-calls" ]

# Only the two extracted process blocks run here. Model bootout removing the
# job before its daemon exits, with both a crash relaunch and a queued launch.
cat > "$WORK/process-harness.sh" <<'SH'
#!/bin/bash
set -u
WORK=$1; MODE=$2; DRY=$3; FROM_APP=$4; KEEP_UNLOADED=$5
LABEL=com.alwaysconnect.app.helper
job=1; daemon=1; app=1; ticks=0
record() { printf '%s\n' "$*" >> "$WORK/process-calls"; }
say() { :; }
sleep() {
    ticks=$((ticks + 1))
    if [ "$MODE" = graceful ] && [ "$ticks" = 3 ]; then daemon=0; record daemon-exited; fi
}
launchctl() {
    case "$1" in
        print) [ "$job" = 1 ] ;;
        bootout) job=0; record bootout ;;
        kill) record term ;;
        bootstrap) job=1; record bootstrap ;;
        *) return 99 ;;
    esac
}
pgrep() {
    if [ "$*" = '-x AlwaysConnect' ]; then
        if [ "$app" = 1 ]; then echo 41; return 0; fi
        if [ "$app" = 2 ]; then echo 42; return 0; fi
        return 1
    fi
    [ "$1" = '-u' ] && [ "$2" = 0 ] && [ "$3" = '-fx' ] || return 2
    if [ "$daemon" = 1 ]; then echo 31; return 0; fi
    return 1
}
kill() {
    case "$2" in
        31) record force-daemon; if [ "$MODE" != stuck ]; then daemon=0; record daemon-exited; fi ;;
        41|42)
            record "kill-app-$2"
            if [ "$daemon" = 1 ]; then app=2; record relaunched; else app=0; fi ;;
        *) return 99 ;;
    esac
}
run() { [ "$DRY" = 1 ] || "$@"; }
source "$WORK/stop.sh"
case "$MODE" in
    graceful) [ "$ticks" = 3 ] && [ "$daemon" = 0 ] && [ "$app" = 0 ] || exit 1 ;;
    force) [ "$daemon" = 0 ] && { [ "$FROM_APP" = 1 ] || [ "$app" = 0 ]; } || exit 1 ;;
    stuck) [ "$daemon" = 1 ] && [ "$app" = 1 ] && [ "$PROCESSES_CONFIRMED" = 0 ] || exit 1 ;;
esac
record clear-network
# Simulate an earlier open request completing while routes are being cleared.
if [ "$MODE" = graceful ] && [ "$DRY" = 0 ]; then app=2; fi
PLIST="$WORK/daemon.plist"
source "$WORK/restart.sh"
if [ "$MODE" = graceful ]; then [ "$app" = 0 ] || exit 1; fi
if [ "$FROM_APP" = 1 ]; then [ "$app" = 1 ] && [ "$job" = 1 ] || exit 1; fi
if [ "$DRY" = 1 ]; then [ "$ticks$daemon$app$job" = 0111 ] || exit 1; fi
SH
touch "$WORK/daemon.plist"
assert_process_calls() {
    local mode=$1 dry=$2 from_app=$3 keep_unloaded=$4 expected=$5
    : > "$WORK/process-calls"
    bash "$WORK/process-harness.sh" "$WORK" "$mode" "$dry" "$from_app" "$keep_unloaded"
    if [ "$(cat "$WORK/process-calls")" != "$expected" ]; then
        echo "FAIL recovery process order ($mode)"; cat "$WORK/process-calls"; exit 1
    fi
}
assert_process_calls graceful 0 0 0 $'bootout\ndaemon-exited\nkill-app-41\nclear-network\nkill-app-42\nbootstrap'
assert_process_calls force 0 0 1 $'bootout\nforce-daemon\ndaemon-exited\nkill-app-41\nclear-network'
assert_process_calls stuck 0 0 0 $'bootout\nforce-daemon\nclear-network'
assert_process_calls force 0 1 0 $'bootout\nforce-daemon\ndaemon-exited\nclear-network\nbootstrap'
assert_process_calls preview 1 0 0 'clear-network'

# R2-12A/B (DESIGN §153.1): in --from-app mode, launchd must NOT respawn the
# daemon via KeepAlive.Crashed (on kill -9) or MachServices (from panel polling)
# during cleanup or before the Final safety pass; and after cleanup finishes
# (even if a cleanup step failed or bootstrap hits a transient error), the
# service must be re-registered idle so future connections keep working.
cat > "$WORK/from-app-race-harness.sh" <<'SH'
#!/bin/bash
set -u
WORK=$1; RACE_MODE=$2
LABEL=com.alwaysconnect.app.helper
SUPPORT="$WORK/support"
ANCHOR=com.apple/300.AlwaysConnect
PROXY_ANCHOR=com.apple/301.AlwaysConnectProxy
PLIST="$WORK/daemon.plist"
DRY=0; FROM_APP=1; KEEP_UNLOADED=0; CLEANUP_ONLY=0
FAILED_STEPS=""; CAP_OUT=""
mkdir -p "$SUPPORT"
printf '{"bootSession":"b1"}\n' > "$SUPPORT/guard.json"
job=1; daemon=1; anchor_blocked=1; respawn_count=0; bootstrap_fails=${BOOTSTRAP_FAILS:-0}
record() { printf '%s\n' "$*" >> "$WORK/race-calls"; }
say() { :; }
note_failed() { FAILED_STEPS="${FAILED_STEPS:+$FAILED_STEPS、}$1"; }
sleep() { :; }
capture_bounded() {
    shift 3
    if [ "$1" = pfctl ] && [ "${4:-}" = -s ]; then
        CAP_OUT=$([ "$anchor_blocked" = 1 ] && printf 'block drop out quick all' || true)
        return 0
    fi
    if [ "$1" = pgrep ]; then
        local rc=0
        CAP_OUT=$("$@" 2>/dev/null) || rc=$?
        return "$rc"
    fi
    CAP_OUT=""; return 0
}
capture_err_bounded() { shift 2; CAP_OUT=""; return 0; }
clear_our_anchor() { anchor_blocked=0; record clear-anchor; return 0; }
launchctl() {
    case "$1" in
        print) [ "$job" = 1 ] ;;
        bootout) job=0; record bootout ;;
        kill)
            record term
            if [ "$RACE_MODE" = panel-poll ]; then daemon=0; fi ;;
        bootstrap)
            record bootstrap
            if [ "$bootstrap_fails" -gt 0 ]; then
                bootstrap_fails=$((bootstrap_fails - 1))
                return 37
            fi
            job=1
            # Once re-bootstrapped while the panel is open, an immediate XPC poll
            # may wake the idle daemon; that must happen AFTER Final safety pass.
            if [ "$RACE_MODE" = panel-poll-after-reload ]; then daemon=1; fi
            return 0 ;;
        *) return 99 ;;
    esac
}
pgrep() {
    if [ "$1" = '-u' ] && [ "$2" = 0 ] && [ "$3" = '-fx' ]; then
        [ "$daemon" = 1 ] && { echo 31; return 0; }
        return 1
    fi
    return 1
}
kill() {
    if [ "$2" = 31 ]; then
        record force-daemon
        daemon=0
        # Real launchd KeepAlive.Crashed=true respawns immediately if still loaded.
        if [ "$job" = 1 ]; then
            daemon=1
            respawn_count=$((respawn_count + 1))
            record crashed-respawn
            # Real adopt_at_start() reloads PF if guard.json is still on disk!
            [ -f "$SUPPORT/guard.json" ] && { anchor_blocked=1; record adopt-reloaded-pf; }
        fi
    fi
}
pfctl() { :; }
run() { "$@"; }

source "$WORK/stop.sh"
PLIST="$WORK/daemon.plist"
# Simulate Step 2 clearing PF & guard.json, and panel 2s MachServices poll during cleanup.
rm -f "$SUPPORT/guard.json"
clear_our_anchor
ANCHOR_CONFIRMED=1
if [ "$RACE_MODE" = panel-poll ] && [ "$job" = 1 ]; then
    daemon=1
    respawn_count=$((respawn_count + 1))
    record mach-poll-respawn
fi
if [ "$RACE_MODE" = cleanup-failed ]; then
    ROUTE_PENDING=1
    ANCHOR_CONFIRMED=0
fi
source "$WORK/restart.sh"

[ "$respawn_count" = 0 ] || { echo "FAIL daemon respawned during --from-app recovery ($RACE_MODE: count=$respawn_count)"; exit 1; }
[ "$PROCESSES_CONFIRMED" = 1 ] || { echo "FAIL PROCESSES_CONFIRMED=$PROCESSES_CONFIRMED ($RACE_MODE)"; exit 1; }
[ "$ANCHOR_CONFIRMED" = 1 ] || { echo "FAIL ANCHOR_CONFIRMED=$ANCHOR_CONFIRMED ($RACE_MODE)"; exit 1; }
[ "$job" = 1 ] || { echo "FAIL service left unloaded after recovery ($RACE_MODE)"; exit 1; }
SH
for race_mode in keepalive-crash panel-poll panel-poll-after-reload cleanup-failed; do
    : > "$WORK/race-calls"
    BOOTSTRAP_FAILS=$([ "$race_mode" = cleanup-failed ] && echo 1 || echo 0) \
        bash "$WORK/from-app-race-harness.sh" "$WORK" "$race_mode"
done

# R2-12A/B follow-up (§153.1): if reset-network.sh is interrupted by TERM,
# HUP, INT during launchctl bootout or after bootout / on abnormal exit before
# normal reload, the EXIT trap must re-register the idle service (unless
# --keep-unloaded or the daemon process is still surviving).
sed "s|^PLIST=.*|PLIST=\"$WORK/daemon.plist\"|" "$WORK/stop.sh" > "$WORK/stop-interrupt.sh"
cat > "$WORK/interrupt-harness.sh" <<'SH'
#!/bin/bash
set -u
WORK=$1; SIGNAL_MODE=$2; KEEP_UNLOADED=$3; DAEMON_STUCK=$4; WHEN=${5:-after}
LABEL=com.alwaysconnect.app.helper
DRY=0; FROM_APP=1
job=1; daemon=1
RESET_TMP="$WORK/fake-reset-tmp"
mkdir -p "$RESET_TMP"
record() { printf '%s\n' "$*" >> "$WORK/interrupt-calls"; }
say() { :; }
sleep() { :; }
launchctl() {
    case "$1" in
        print) [ "$job" = 1 ] ;;
        bootout)
            job=0; record bootout
            if [ "$WHEN" = during-bootout ]; then
                [ "$DAEMON_STUCK" = 1 ] || daemon=0
                command kill -"$SIGNAL_MODE" $$
            fi ;;
        bootstrap) job=1; record bootstrap ;;
        *) return 99 ;;
    esac
}
pgrep() {
    if [ "$1" = '-u' ] && [ "$2" = 0 ] && [ "$3" = '-fx' ]; then
        [ "$daemon" = 1 ] && { echo 31; return 0; }
        return 1
    fi
    return 1
}
kill() {
    if [ "$2" = 31 ]; then
        record force-daemon
        [ "$DAEMON_STUCK" = 1 ] || daemon=0
        return 0
    fi
    command kill "$@"
}
run() { "$@"; }

source "$WORK/stop-interrupt.sh"
case "$SIGNAL_MODE" in
    TERM) command kill -TERM $$ ;;
    HUP) command kill -HUP $$ ;;
    INT) command kill -INT $$ ;;
    ABNORMAL) exit 1 ;;
esac
SH
run_interrupt_case() {
    python3 -c 'import signal, subprocess, sys
for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(sig, signal.SIG_DFL)
sys.exit(subprocess.call(sys.argv[1:]))' bash "$WORK/interrupt-harness.sh" "$@"
}
for sig in TERM HUP INT; do
    : > "$WORK/interrupt-calls"
    rc=0
    run_interrupt_case "$WORK" "$sig" 0 0 during-bootout || rc=$?
    [ "$rc" -ne 0 ] || { echo "FAIL interrupt $sig during-bootout exited 0"; exit 1; }
    grep -qx 'bootout' "$WORK/interrupt-calls" || { echo "FAIL interrupt $sig during-bootout did not bootout"; exit 1; }
    grep -qx 'bootstrap' "$WORK/interrupt-calls" || { echo "FAIL interrupt $sig during-bootout left service unloaded"; cat "$WORK/interrupt-calls"; exit 1; }
    [ ! -d "$WORK/fake-reset-tmp" ] || { echo "FAIL interrupt $sig during-bootout leaked RESET_TMP"; exit 1; }
done
for sig in TERM HUP INT ABNORMAL; do
    : > "$WORK/interrupt-calls"
    rc=0
    run_interrupt_case "$WORK" "$sig" 0 0 after || rc=$?
    [ "$rc" -ne 0 ] || { echo "FAIL interrupt $sig exited 0"; exit 1; }
    grep -qx 'bootout' "$WORK/interrupt-calls" || { echo "FAIL interrupt $sig did not bootout"; exit 1; }
    grep -qx 'bootstrap' "$WORK/interrupt-calls" || { echo "FAIL interrupt $sig left service unloaded"; cat "$WORK/interrupt-calls"; exit 1; }
    [ ! -d "$WORK/fake-reset-tmp" ] || { echo "FAIL interrupt $sig leaked RESET_TMP"; exit 1; }
done
# Interrupted with --keep-unloaded or a surviving daemon must NOT re-register.
for case in "TERM:1:0:during-bootout" "TERM:0:1:during-bootout" "TERM:1:0:after" "TERM:0:1:after"; do
    IFS=: read -r sig keep stuck when <<< "$case"
    : > "$WORK/interrupt-calls"
    rc=0
    run_interrupt_case "$WORK" "$sig" "$keep" "$stuck" "$when" || rc=$?
    [ "$rc" -ne 0 ] || { echo "FAIL interrupt $case exited 0"; exit 1; }
    if grep -qx 'bootstrap' "$WORK/interrupt-calls"; then
        echo "FAIL interrupt $case unexpectedly re-registered service"; cat "$WORK/interrupt-calls"; exit 1
    fi
    [ ! -d "$WORK/fake-reset-tmp" ] || { echo "FAIL interrupt $case leaked RESET_TMP"; exit 1; }
done

daemon_pattern=$(sed -n "s/^DAEMON_PATTERN='\(.*\)'$/\1/p" "$WORK/stop.sh")
[ -n "$daemon_pattern" ]
for command in '/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper daemon' \
               '/Applications/AlwaysConnect.app/Contents/Library/LaunchDaemons/AlwaysConnectHelper daemon' \
               'AlwaysConnectHelper daemon'; do
    printf '%s\n' "$command" | grep -Exq "$daemon_pattern"
done
for command in '/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper network-fallback' \
               'bash /Applications/AlwaysConnect.app/Contents/Library/LaunchDaemons/AlwaysConnectHelper daemon'; do
    if printf '%s\n' "$command" | grep -Exq "$daemon_pattern"; then
        echo 'FAIL recovery would stop an unrelated command'; exit 1
    fi
done
# Verify pure-shell bounded timeouts, no perl/python dependency, root-private temp
# dir (never $TMPDIR), safe timeout parsing, disk-full pipe mode, and PF+route-first ordering (§145.4).
for script_path in "$ROOT/scripts/reset-network.sh" "$ROOT/scripts/uninstall.sh"; do
    if grep -En '(^|[^A-Za-z0-9_])(perl|python|python3)([^A-Za-z0-9_]|$)' "$script_path" | grep -v '^[0-9]*:[[:space:]]*#'; then
        echo "FAIL emergency script depends on perl/python: $script_path"; exit 1
    fi
    if grep -En 'TMPDIR' "$script_path" | grep -v '^[0-9]*:[[:space:]]*#'; then
        echo "FAIL emergency script must never use TMPDIR: $script_path"; exit 1
    fi
    grep -q 'base=/private/var/root' "$script_path" || { echo "FAIL missing root-private tmp base in $script_path"; exit 1; }
    grep -q 'if \[ "\$(id -u)" != 0 \]; then' "$script_path" || { echo "FAIL root must ignore timeout env var in $script_path"; exit 1; }
    if grep -q '__AC_PID__' "$script_path"; then
        echo "FAIL diskless capture must not mix child PID into stdout stream: $script_path"; exit 1
    fi
done
python3 - "$ROOT/scripts/reset-network.sh" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
pf_pos = s.index('clear_our_anchor ||')
rt_pos = s.index('set_default_route() {')
dns_pos = s.index('dscacheutil -flushcache')
sc_pos = s.index('State:/Network/Service/utun')
assert pf_pos < rt_pos < sc_pos < dns_pos, f"wrong recovery order: pf={pf_pos} rt={rt_pos} sc={sc_pos} dns={dns_pos}"
# Verify timeout parsing rejects arbitrary shell/arithmetic payloads.
t_start = s.index('CMD_TIMEOUT=4')
t_end = s.index('FAILED_STEPS=""', t_start)
Path(sys.argv[1])  # sanity
PY
# Verify hostile ALWAYSCONNECT_RESET_CMD_TIMEOUT cannot inject code via $(( )).
python3 - "$ROOT/scripts/reset-network.sh" "$WORK/timeout-parse.sh" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
a = s.index('CMD_TIMEOUT=4'); b = s.index('FAILED_STEPS=""', a)
Path(sys.argv[2]).write_text(s[a:b])
PY
PWN="$WORK/pwn-timeout"
rm -f "$PWN"
GOT_TIMEOUT=$(ALWAYSCONNECT_RESET_CMD_TIMEOUT="a[\$(touch '$PWN')]" /bin/bash -c "set -u; source '$WORK/timeout-parse.sh'; echo \"\$CMD_TIMEOUT\"")
[ ! -e "$PWN" ] || { echo "FAIL hostile ALWAYSCONNECT_RESET_CMD_TIMEOUT executed code"; exit 1; }
[ "$GOT_TIMEOUT" = "4" ] || { echo "FAIL hostile timeout did not fall back to 4 (got $GOT_TIMEOUT)"; exit 1; }
(
    set -u
    FAILED_STEPS=""
    CAP_OUT=""
    RESET_TMP="$WORK"
    source "$WORK/bounded.sh"
    note_failed "步骤一"
    note_failed "步骤二"
    note_failed "步骤一"
    [ "$FAILED_STEPS" = "步骤一、步骤二" ] || { echo "FAIL note_failed got: $FAILED_STEPS"; exit 1; }
    t0=$(date +%s)
    # Child ignores SIGTERM and sleeps 20s; run_bounded(1) must return 124 within ~2s without hanging on wait.
    if run_bounded 1 /bin/bash -c 'trap "" TERM; sleep 20'; then
        echo 'FAIL run_bounded returned 0 on hung child'; exit 1
    else
        rc=$?
        [ "$rc" = 124 ] || { echo "FAIL run_bounded expected 124, got $rc"; exit 1; }
    fi
    elapsed=$(( $(date +%s) - t0 ))
    # Child sleeps 20s; 8s still distinguishes timeout from hang under 4-worker Intel CI load.
    [ "$elapsed" -le 8 ] || { echo "FAIL run_bounded took ${elapsed}s (>8s)"; exit 1; }
    # capture_bounded (with temp dir) must also return 124 promptly without blocking on an open pipe.
    t0=$(date +%s)
    if capture_bounded 1 cap "" /bin/bash -c 'trap "" TERM; sleep 20'; then
        echo 'FAIL capture_bounded returned 0 on hung child'; exit 1
    else
        rc=$?
        [ "$rc" = 124 ] || { echo "FAIL capture_bounded expected 124, got $rc"; exit 1; }
    fi
    elapsed=$(( $(date +%s) - t0 ))
    [ "$elapsed" -le 8 ] || { echo "FAIL capture_bounded took ${elapsed}s (>8s)"; exit 1; }
    # Disk-full simulation (RESET_TMP=""): pipe+read -t mode MUST stay strictly bounded too!
    RESET_TMP=""
    capture_bounded 2 echo-ok "" /bin/echo "diskless-ok"
    [ "$CAP_OUT" = "diskless-ok" ] || { echo "FAIL diskless capture_bounded stdout got [$CAP_OUT]"; exit 1; }
    capture_bounded 2 stdin-ok "from-stdin" /bin/cat
    [ "$CAP_OUT" = "from-stdin" ] || { echo "FAIL diskless capture_bounded stdin got [$CAP_OUT]"; exit 1; }
    t0=$(date +%s)
    if capture_bounded 2 pipe-hang "" /bin/bash -c 'trap "" TERM; sleep 20'; then
        echo 'FAIL diskless capture_bounded returned 0 on hung child'; exit 1
    else
        rc=$?
        [ "$rc" = 124 ] || { echo "FAIL diskless capture_bounded expected 124, got $rc"; exit 1; }
    fi
    elapsed=$(( $(date +%s) - t0 ))
    [ "$elapsed" -le 8 ] || { echo "FAIL diskless capture_bounded took ${elapsed}s (>8s)"; exit 1; }
    t0=$(date +%s)
    if capture_err_bounded 2 pipe-err-hang /bin/bash -c 'trap "" TERM; sleep 20'; then
        echo 'FAIL diskless capture_err_bounded returned 0 on hung child'; exit 1
    else
        rc=$?
        [ "$rc" = 124 ] || { echo "FAIL diskless capture_err_bounded expected 124, got $rc"; exit 1; }
    fi
    elapsed=$(( $(date +%s) - t0 ))
    [ "$elapsed" -le 8 ] || { echo "FAIL diskless capture_err_bounded took ${elapsed}s (>8s)"; exit 1; }
    # Review #6a: fast non-newline output (e.g. curl -w '%{http_code}' -> "200")
    # must NEVER interleave with PID control lines in diskless pipe mode.
    for iter in $(seq 1 20); do
        if ! capture_bounded 2 no-nl "" /bin/sh -c 'printf "200"'; then
            echo "FAIL diskless non-newline capture exited non-zero on iter $iter (CAP_OUT=[$CAP_OUT])"; exit 1
        fi
        [ "$CAP_OUT" = "200" ] || { echo "FAIL diskless non-newline output corrupted on iter $iter: [$CAP_OUT]"; exit 1; }
    done
    # Review2-a #7: ultra-short diskless commands must leave ZERO orphan `sleep` processes.
    for iter in $(seq 1 15); do
        capture_bounded 17 short-noleak "" /bin/sh -c 'printf "200"'
        [ "$CAP_OUT" = "200" ] || { echo "FAIL diskless short-noleak output got [$CAP_OUT]"; exit 1; }
    done
    orphan_sleeps=$(/bin/ps -axo pid=,command= 2>/dev/null | /usr/bin/awk '$2 ~ /(^|\/)sleep$/ && $3 == "17" { print $1 }' || true)
    if [ -n "$orphan_sleeps" ]; then
        kill -KILL $orphan_sleeps 2>/dev/null || true
        echo "FAIL diskless ultra-short command left orphan sleep 17 process(es): $orphan_sleeps"; exit 1
    fi
    # Review2-a #7: unkillable (D-state) child must return 124 within hard_limit (limit+1)
    # and leave ZERO orphan watch_diskless_child subshells.
    (
        rm -f "$WORK/dstate.pid" "$WORK/dstate.ppid"
        kill() {
            if [ "${1:-}" = "-0" ]; then
                command kill "$@"
                return $?
            fi
            if [ -f "$WORK/dstate.pid" ]; then
                local dpid
                dpid=$(cat "$WORK/dstate.pid" 2>/dev/null || true)
                case " $* " in *" $dpid "*) return 0 ;; esac
            fi
            command kill "$@"
        }
        t0=$(date +%s)
        rc=0
        capture_bounded 1 dstate-hang "" /bin/bash -c "printf '%s\n' \$\$ > '$WORK/dstate.pid'; printf '%s\n' \$PPID > '$WORK/dstate.ppid'; exec /bin/sleep 20" || rc=$?
        elapsed=$(( $(date +%s) - t0 ))
        dpid=$(cat "$WORK/dstate.pid" 2>/dev/null || true)
        sub_pid=$(cat "$WORK/dstate.ppid" 2>/dev/null || true)
        # Allow watch_diskless_child's terminate_tree (2x ps+awk+0.1s) to finish
        # on slow runners while dpid stays alive for 20s; a blocked wait would
        # remain alive far past 3s.
        sub_alive=0
        if [ -n "$sub_pid" ]; then
            for _ in $(seq 1 30); do
                command kill -0 "$sub_pid" 2>/dev/null || break
                /bin/sleep 0.1
            done
            command kill -0 "$sub_pid" 2>/dev/null && sub_alive=1
        fi
        [ -n "$dpid" ] && command kill -KILL "$dpid" 2>/dev/null || true
        [ "$rc" = 124 ] || { echo "FAIL diskless D-state expected rc=124, got $rc"; exit 1; }
        # Child sleeps 20s; 8s still distinguishes non-blocking D-state return from wait hang.
        [ "$elapsed" -le 8 ] || { echo "FAIL diskless D-state took ${elapsed}s (>8s)"; exit 1; }
        [ "$sub_alive" = 0 ] || { echo "FAIL diskless D-state left orphan subshell pid=$sub_pid"; exit 1; }
    )
    # Wall-clock ($SECONDS) ceiling under slow/loaded ticks: even when every 0.1s/0.02s
    # sleep drifts to 0.5s on a busy Mac, all 4 bounded helpers must fire within <= 3s
    # for limit=1 instead of drifting to 10*0.5=5s+.
    (
        RESET_TMP="$WORK"
        sleep() {
            case "${1:-}" in 0.1|0.05|0.04|0.02) /bin/sleep 0.5 ;; *) /bin/sleep "$@" ;; esac
        }
        for fn in run_bounded cap_file cap_err_file cap_diskless; do
            t0=$SECONDS; rc=0
            case "$fn" in
                run_bounded) run_bounded 1 /bin/sleep 20 || rc=$? ;;
                cap_file) capture_bounded 1 slow "" /bin/sleep 20 || rc=$? ;;
                cap_err_file) capture_err_bounded 1 slowe /bin/sleep 20 || rc=$? ;;
                cap_diskless) RESET_TMP=""; capture_bounded 1 slowd "" /bin/sleep 20 || rc=$? ;;
            esac
            dt=$(( SECONDS - t0 ))
            [ "$rc" = 124 ] || { echo "FAIL slow-tick $fn expected rc=124, got $rc"; exit 1; }
            # wall_limit=2s + stretched terminate_tree sleep (0.5s) + 2x ps/awk can round
            # up to 4s on loaded runners; an uncapped 10-tick loop still takes >=5.5s.
            [ "$dt" -le 4 ] || { echo "FAIL slow-tick $fn drifted to ${dt}s (>4s)"; exit 1; }
        done
    )
)
# Merged audit checks: single unified EXIT trap in reset-network.sh covering RESET_TMP,
# service reload, and signal handling; plus reload still runs after bootout when daemon
# stopped cleanly even if a later step timed out (PROCESSES_CONFIRMED=0, FROM_APP=0).
python3 - "$ROOT/scripts/reset-network.sh" <<'PY'
from pathlib import Path
import re, sys
s = Path(sys.argv[1]).read_text()
exit_traps = [
    m.group(0) for m in re.finditer(r'(?m)^[^#\n]*\btrap[ \t]+[^\n]*\bEXIT\b', s)
    if not re.search(r'\btrap[ \t]+-[ \t]+', m.group(0))
]
assert len(exit_traps) == 1 and 'on_recovery_exit' in exit_traps[0], (
    f"reset-network.sh must register exactly one EXIT trap (on_recovery_exit), found: {exit_traps}"
)
PY
(
    set -u
    LABEL=com.alwaysconnect.app.helper
    PLIST="$WORK/daemon.plist"
    DRY=0; FROM_APP=0; KEEP_UNLOADED=0; UNLOADED=1; PROCESSES_CONFIRMED=0; RELOAD_ATTEMPTED=0
    : > "$WORK/reload-after-timeout-calls"
    say() { :; }
    sleep() { :; }
    APP_ALIVE=0
    pgrep() {
        if [ "$*" = '-x AlwaysConnect' ]; then
            [ "$APP_ALIVE" = 1 ] && { echo 41; return 0; }
            return 1
        fi
        return 1
    }
    launchctl() {
        case "$1" in
            print) return 1 ;;
            bootstrap) printf 'bootstrap\n' >> "$WORK/reload-after-timeout-calls"; return 0 ;;
            *) return 99 ;;
        esac
    }
    run() { "$@"; }
    # Extract only helper function definitions from stop.sh (up to `# 1 Stop the daemon`).
    sed '/^# 1 Stop the daemon/,$d' "$WORK/stop.sh" > "$WORK/stop-fns.sh"
    source "$WORK/stop-fns.sh"
    # Case 1: Only proxy engine / openconnect / gate survived (daemon + App both absent):
    # reload_background_service MUST still re-register the idle daemon.
    APP_ALIVE=0; UNLOADED=1; PROCESSES_CONFIRMED=0; RELOAD_ATTEMPTED=0
    : > "$WORK/reload-after-timeout-calls"
    reload_background_service
    grep -qx 'bootstrap' "$WORK/reload-after-timeout-calls" || {
        echo "FAIL reload_background_service skipped bootstrap when only proxy/helper child survived"; exit 1
    }
    [ "$UNLOADED" = 0 ] || { echo "FAIL UNLOADED not cleared after bootstrap"; exit 1; }
    # Case 2 (RCV-02): Standalone recovery (FROM_APP=0) with surviving App process:
    # MUST NOT re-register the daemon (otherwise the surviving App can immediately reconnect
    # and re-arm PF), and verify output must advise restarting the Mac.
    APP_ALIVE=1; FROM_APP=0; UNLOADED=1; PROCESSES_CONFIRMED=0; RELOAD_ATTEMPTED=0
    : > "$WORK/reload-after-timeout-calls"
    reload_background_service
    if grep -qx 'bootstrap' "$WORK/reload-after-timeout-calls"; then
        echo "FAIL reload_background_service bootstrapped daemon while App still survived in FROM_APP=0"; exit 1
    fi
    [ "$UNLOADED" = 1 ] || { echo "FAIL UNLOADED cleared despite skipped bootstrap"; exit 1; }
    if PROCESSES_CONFIRMED=0 UNLOADED=1 KEEP_UNLOADED=0 ANCHOR_CONFIRMED=1 bash "$WORK/verify-harness.sh" "$WORK" 0 1 > "$WORK/verify-output"; then
        echo "FAIL verify accepted surviving App with unloaded daemon"; exit 1
    fi
    grep -q '未重新登记' "$WORK/verify-output" && grep -q '请重启电脑' "$WORK/verify-output" || {
        echo "FAIL verify did not advise restart when App survived and daemon stayed unloaded"; cat "$WORK/verify-output"; exit 1
    }
    # wait_for_stop must honor wall-clock ceiling so a hung check does not loop 11 times.
    hung_calls=0
    hung_check() { hung_calls=$((hung_calls + 1)); SECONDS=$((SECONDS + 4)); return 1; }
    if wait_for_stop hung_check; then echo "FAIL wait_for_stop succeeded on hung_check"; exit 1; fi
    [ "$hung_calls" -le 2 ] || { echo "FAIL wait_for_stop looped $hung_calls times on hung check (>2)"; exit 1; }
)
# Review2-a #7: both scripts keep hard_limit=$(( limit + 1 )) (never relaxed) and
# watch_diskless_child must not spawn a background `sleep` before installing trap.
python3 - "$ROOT/scripts/reset-network.sh" "$ROOT/scripts/uninstall.sh" <<'PY'
from pathlib import Path
import sys
for p in sys.argv[1:]:
    s = Path(p).read_text()
    assert 'local hard_limit=$(( limit + 1 ))' in s, f"hard_limit must be limit + 1 in {p}"
    ws = s.index('watch_diskless_child() {')
    we = s.index('\ncapture_pipe_read() {', ws)
    body = s[ws:we]
    assert 'sleep "$limit" &' not in body, f"watch_diskless_child must not spawn background sleep before trap in {p}"
PY
# Review2-a #9: reset-network.sh must record its owner PID inside RESET_TMP so uninstall.sh never deletes an active dir.
grep -q 'owner.pid' "$ROOT/scripts/reset-network.sh" || { echo "FAIL reset-network.sh missing owner.pid in RESET_TMP"; exit 1; }
# Review #6b: DEF_IF must be sampled AFTER fallback ledger/route cleanup (not before USE_FALLBACK=1).
python3 - "$ROOT/scripts/reset-network.sh" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
fb_pos = s.index('if [ "$USE_FALLBACK" = 1 ]; then')
restore_pos = s.index('restore_ledger_without_helper "$SUPPORT/route-ledger"', fb_pos)
def_pos = s.index('route -n get default', fb_pos)
case_pos = s.index('case "$DEF_IF" in', fb_pos)
assert fb_pos < restore_pos < def_pos < case_pos, (
    f"DEF_IF must be sampled after fallback restore: fb={fb_pos} restore={restore_pos} def={def_pos} case={case_pos}"
)
before_fb = s[:fb_pos]
assert 'route -n get default' not in before_fb, "stale DEF_IF sampled before USE_FALLBACK=1 block"
PY
# R2-1A follow-up: pf-release-token boot-id check in reset-network.sh (stale boot skips pfctl -X,
# current boot and legacy single-line still call pfctl -X, and all cases delete the file).
python3 - "$ROOT/scripts/reset-network.sh" "$WORK/pf-token-section.sh" <<'PY'
from pathlib import Path
import sys
s = Path(sys.argv[1]).read_text()
start = s.index('# 2 CRITICAL FIRST:')
end = s.index('# 3 routes:')
Path(sys.argv[2]).write_text(s[start:end])
PY
(
    set -eu
    CUR_BOOT=$(/usr/sbin/sysctl -n kern.bootsessionuuid)
    run_pf_case() {
        local label=$1 content=$2 expect_x=$3
        local dir="$WORK/pf-tok-$label"
        mkdir -p "$dir"
        printf '%b' "$content" > "$dir/pf-release-token"
        local calls="$dir/calls.log"
        : > "$calls"
        (
            set +e; set -u
            SUPPORT="$dir"; DRY=0; CMD_TIMEOUT=4; CAP_OUT=""; PROXY_ANCHOR="com.apple/301.AlwaysConnectProxy"
            FAILED_STEPS=""
            say() { :; }
            note_failed() { FAILED_STEPS="${FAILED_STEPS}${FAILED_STEPS:+、}$1"; }
            clear_our_anchor() { return 0; }
            capture_bounded() { return 1; }
            run() {
                if [ "$1" = "rm" ]; then rm -f "$3"; return 0; fi
                printf '%s\n' "$*" >> "$calls"
                if [ "$1" = "pfctl" ] && [ "$2" = "-X" ] && [ "$3" = "55555" ]; then
                    return 1
                fi
                return 0
            }
            source "$WORK/pf-token-section.sh"
            [ ! -e "$dir/pf-release-token" ] || { echo "FAIL $label: pf-release-token not removed"; exit 1; }
            if [ -n "$expect_x" ]; then
                grep -Fxq "pfctl -X $expect_x" "$calls" || { echo "FAIL $label: expected pfctl -X $expect_x, got: $(cat "$calls")"; exit 1; }
                [ -z "$FAILED_STEPS" ] || { echo "FAIL $label: unexpected failure: $FAILED_STEPS"; exit 1; }
            else
                if grep -Fq "pfctl -X" "$calls"; then
                    echo "FAIL $label: stale-boot pf-release-token must NOT invoke pfctl -X (got: $(cat "$calls"))"; exit 1
                fi
                [ -z "$FAILED_STEPS" ] || { echo "FAIL $label: stale-boot must not fail: $FAILED_STEPS"; exit 1; }
            fi
        )
    }
    run_pf_case stale "55555\nboot=00000000-0000-0000-0000-000000000000\n" ""
    run_pf_case current "66666\nboot=${CUR_BOOT}\n" "66666"
    run_pf_case legacy "77777\n" "77777"
)
# §168: proxy-pf-token gets the same check as pf-release-token. A FIFO there would
# otherwise block the recovery for good; a symlink or directory is not our token.
python3 - "$ROOT/scripts/reset-network.sh" "$WORK/pf-token-section.sh" "$WORK" <<'PY'
from pathlib import Path
import os, subprocess, sys
section, work = sys.argv[2], Path(sys.argv[3])
driver = ('set -u\nSUPPORT=$1 DRY=0 CMD_TIMEOUT=4 CAP_OUT="" PROXY_ANCHOR=proxy\n'
          'say() { :; }\nnote_failed() { echo "FAILED $1"; }\nclear_our_anchor() { return 0; }\n'
          'capture_bounded() { return 1; }\nrun() { echo "$*"; }\nsource "$2"\necho END\n')
for kind in ("file", "symlink", "dir", "fifo", "absent"):
    d = work / f"proxy-token-{kind}"
    d.mkdir()
    token = d / "proxy-pf-token"
    if kind == "file": token.write_text("4242\n")
    if kind == "symlink": (d / "other").write_text("4242\n"); token.symlink_to(d / "other")
    if kind == "dir": token.mkdir()
    if kind == "fifo": os.mkfifo(token)
    try:
        out = subprocess.run(["/bin/bash", "-c", driver, "t", str(d), section], capture_output=True, text=True, timeout=5).stdout
    except subprocess.TimeoutExpired:
        sys.exit(f"FAIL proxy-pf-token as {kind} blocks the recovery")
    assert out.rstrip().endswith("END"), f"{kind}: section did not finish: {out!r}"
    assert ("pfctl -X 4242" in out) == (kind == "file"), f"{kind}: {out!r}"
PY
# §168: on timeout both scripts end the command's whole process tree, with and without a
# scratch directory; without a usable process table they still return in time and end the
# direct child.
python3 - "$ROOT" "$WORK" <<'PY'
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os, signal, subprocess, sys, time
root, work = Path(sys.argv[1]), Path(sys.argv[2])
broken = work / "ps-broken"; broken.write_text("#!/bin/bash\nexit 1\n"); broken.chmod(0o755)
hung = work / "ps-hung"; hung.write_text("#!/bin/bash\nexec sleep 20\n"); hung.chmod(0o755)
def alive(pid):
    try: os.kill(pid, 0)
    except ProcessLookupError: return False
    return True
def case(job):
    script, tmpvar, fn, disk, ps = job
    label = f"{script} {fn} {'file' if disk else 'diskless'} ps={ps}"
    s = (root / "scripts" / script).read_text()
    helpers = s[s.index("CMD_TIMEOUT=4"):s.index("run() {" if script.startswith("reset") else "# A command that changes the Mac")]
    if ps != "ok":
        assert "/bin/ps" in helpers
        helpers = helpers.replace("/bin/ps", str(broken if ps == "fails" else hung))
    d = work / ("tree-" + label.replace(" ", "-")); d.mkdir()
    child = d / "child.sh"
    child.write_text(f"trap '' TERM\necho $$ > '{d}/child'\n(trap '' TERM; sleep 60) & echo $! > '{d}/grand'\nsleep 60\n")
    call = {"run_bounded": "run_bounded 1", "capture_bounded": "capture_bounded 1 t ''", "capture_err_bounded": "capture_err_bounded 1 t"}[fn]
    t0 = time.monotonic()
    # DRY=1 keeps the helpers from creating their own scratch directory.
    subprocess.run(["/bin/bash", "-c", f"set -u; DRY=1\n{helpers}\n{tmpvar}='{d if disk else ''}'\n{call} /bin/bash '{child}'; echo rc=$? > '{d}/rc'"],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=25)
    took = time.monotonic() - t0
    pids = {k: int((d / k).read_text()) for k in ("child", "grand")}
    want = [] if ps == "ok" else ["grand"]
    # The diskless watcher may still be finishing terminate_tree after capture_pipe_read
    # returns early on integer $SECONDS ticks (e.g. took=1.1s); poll up to a total deadline
    # from t0 instead of a fixed sleep after took.
    deadline = t0 + (11.0 if ps == "hangs" else 8.0)
    left = [k for k, p in pids.items() if alive(p)]
    while left != want and time.monotonic() < deadline:
        time.sleep(0.1)
        left = [k for k, p in pids.items() if alive(p)]
    for p in pids.values():
        try: os.kill(p, signal.SIGKILL)
        except ProcessLookupError: pass
    # Intel CI runs 4 parallel local-checks workers, which pushed ps=ok to 5.2s (<1s over
    # 4.5s); without a working timeout the child sleeps 60s, so 8s/10s still clearly
    # separates bounded timeout from a hang while keeping rc=124 and alive==want strict.
    limit = 8.0 if ps != "hangs" else 10.0
    if (d / "rc").read_text() != "rc=124\n" or left != want or took > limit:
        return f"FAIL {label}: {(d / 'rc').read_text().strip()} alive={left} took={took:.1f}s"
jobs = [(s, v, f, disk, ps) for s, v in (("reset-network.sh", "RESET_TMP"), ("uninstall.sh", "UNINST_TMP"))
        for f in ("run_bounded", "capture_bounded", "capture_err_bounded") for disk in (True, False)
        for ps in ("ok", "fails", "hangs") if disk or f != "run_bounded"]
with ThreadPoolExecutor(3) as pool:
    bad = [r for r in pool.map(case, jobs) if r]
if bad: sys.exit("\n".join(bad))
print(f"PASS process trees end on timeout, also without a process table ({len(jobs)} cases)")
PY
bash -n "$ROOT/scripts/reset-network.sh"
echo 'PASS emergency recovery: process order, journal ownership, failure handling, root-private tmp, diskless bounded timeouts and shared PF preservation (stubbed)'
DONE=1
