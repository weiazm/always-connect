#!/bin/bash
# AlwaysConnect emergency network reset (DESIGN.md §24.6).
#
# Puts the Mac back on its plain local network whatever state
# AlwaysConnect left it in, without the App, the background service or
# the internet. Self-contained on purpose: a copy of this file on the
# Desktop must keep working even if the repository moves.
#
#   1 stop everything of ours: the App, the background service, our
#     openconnect (the one using our vpnc-script) and, from older builds,
#     a routing core (mihomo with our config). Other apps (Cisco, Clash,
#     ...) untouched.
#   2 forget the held state so nothing re-blocks on its own
#   3 routes: drop our core's 0/1 and 128/1, restore the default route
#     through the physical interface if it is missing
#   4 DNS: remove stale tunnel DNS/IPv4 entries (State:/Network/Service/
#     utunN/..., written by our vpnc-script) whose utun no longer exists:
#     they keep a dead tunnel "primary" and DNS pointed into it. A live
#     utun's entries (another VPN's) are kept. Then flush the DNS cache
#   5 pf: empty our anchor, release our pf enable reference
#   6 verify; a failed web probe never authorizes disabling shared pf
#
# Usage:
#   sudo scripts/reset-network.sh            (or double-click the Desktop copy)
#   scripts/reset-network.sh --dry-run       show what it would do, change nothing
#   reset-network.sh --from-app              the App's "恢复网络" button: the App
#                                            has already disconnected and stays open
#                  --cleanup-only           with --from-app, report cleanup and leave
#                                            the HTTPS check to the guarded CLI run
#   reset-network.sh --keep-unloaded         leave the background service unloaded
#                                            afterwards (the uninstaller, DESIGN.md §31)
set -u
DRY=0
FROM_APP=0
CLEANUP_ONLY=0
KEEP_UNLOADED=0
for a in "$@"; do
    case "$a" in
        --dry-run) DRY=1;;
        --from-app) FROM_APP=1;;
        --cleanup-only) CLEANUP_ONLY=1;;
        --keep-unloaded) KEEP_UNLOADED=1;;
    esac
done
[ "$CLEANUP_ONLY" = 0 ] || [ "$FROM_APP" = 1 ] || exit 2
if [ $DRY = 0 ] && [ "$(id -u)" != 0 ]; then
    echo "需要管理员权限，请输入这台电脑的开机密码："
    exec sudo /bin/bash "$0" "$@"
fi

LABEL=com.alwaysconnect.app.helper
ROUTE_HELPER=/Library/PrivilegedHelperTools/$LABEL
SUPPORT="/Library/Application Support/AlwaysConnect"
ANCHOR=com.apple/300.AlwaysConnect
# Proxied sites (DESIGN.md §69): their own anchor, route journal and pf reference.
PROXY_ANCHOR=com.apple/301.AlwaysConnectProxy
say() { echo "• $*"; }
run() {
    if [ $DRY = 1 ]; then echo "  [dry-run] $*"; else "$@" >/dev/null 2>&1; fi
}
# Standalone fallback if the generated vpnc-script is absent or damaged.
# Read only our private journal; never source it or interpolate commands.
# Return success for entries that must retain native/system routing.
native_route_entry() {
    local addresses="${3//$'\n'/ }"
    addresses="${addresses//$'\r'/ }"
    /usr/bin/awk -v entry="$1" -v known="$2" -v own="$addresses" 'BEGIN {
      if(known!=1) exit 0
      parts=split(entry,p,"/"); count=split(p[1],o,".")
      if(count!=4 || parts>2) exit 0
      for(i=1;i<=4;i++) if(o[i] !~ /^[0-9]+$/ || o[i]>255 || (length(o[i])>1 && substr(o[i],1,1)=="0")) exit 0
      bits=parts==1?32:p[2]
      if(bits !~ /^[0-9]+$/ || bits<1 || bits>32) exit 0
      ip=((o[1]*256+o[2])*256+o[3])*256+o[4]; size=2^(32-bits); lo=int(ip/size)*size; hi=lo+size-1
      if((lo>=0 && hi<=16777215) || (lo>=2130706432 && hi<=2147483647) || (lo>=2851995648 && hi<=2852061183) || lo>=3758096384) exit 0
      if(bits==32) {
        normal=sprintf("%d.%d.%d.%d",o[1],o[2],o[3],o[4]); n=split(own,addresses,/[^0-9.]+/)
        for(i=1;i<=n;i++) if(normal==addresses[i]) exit 0
      }
      exit 1
    }'
}

direct_route_table() { /usr/sbin/netstat -rn -f inet; }
# 0 = matching owned signature; 1 = absent/foreign; 2 = unknown.
direct_route_owner() {
    table=$(direct_route_table 2>/dev/null) || return 2
    printf '%s\n' "$table" | /usr/bin/awk -v entry="$1" -v gateway="$2" -v interface="${3:-}" -v mode="${4:-}" '
      function network(v, a,o,n,b,i,ip,size,lo) {
        if(v=="default") return ""
        n=split(v,a,"/");i=split(a[1],o,".");if(n>2 || i>4)return "";b=n==2?a[2]:i*8
        while(i<4)o[++i]=0
        for(i=1;i<=4;i++)if(o[i] !~ /^[0-9]+$/ || o[i]>255)return ""
        if(b !~ /^[0-9]+$/ || b>32)return ""
        ip=((o[1]*256+o[2])*256+o[3])*256+o[4];size=2^(32-b);lo=int(ip/size)*size
        return sprintf("%.0f %.0f",lo,lo+size-1)
      }
      BEGIN{wanted=network(entry)}
      /^Destination/ && /Netif/ {header=1;next}
      header && NF {
        if(NF<4){bad=1;next} if($1=="default")next
        range=network($1);if(range==""){bad=1;next}
        if(index($3,"I")==0 && range==wanted){
          count++
          if(mode=="") same=($2==gateway && (interface=="" ? index($3,"U") : $4==interface) && index($3,"G") && index($3,"S") && $3 !~ /[DBR]/)
          else {
            marked=(index($3,"U") && index($3,"S") && index($3,"1") && index($3,"2") && $3 !~ /[GBD]/ && $4==interface)
            if(mode=="reject") same=marked && index($3,"R")
            else if(mode=="tun") same=marked && !index($3,"R") && ($2=="link#"gateway || $2==interface || $2=="198.19.255.249" || $2=="198.19.255.250")
          }
        }
      }
      END {if(!header || bad || wanted=="" || count>1)exit 2; if(count==1 && same)exit 0;exit 1}'
}
write_direct_journal() {
    temporary=$(/usr/bin/mktemp "$1.pending.XXXXXXXX") || return 1
    if ! { printf 'boot %s\n%s' "$2" "$3" > "$temporary" && /bin/mv -f "$temporary" "$1"; }; then
        /bin/rm -f "$temporary";return 1
    fi
}
# Consume delete authority before mutating a route. Interrupted intent records
# are only read back, never used as another delete authorisation.
retire_direct_routes() {
    journal=$1; current_boot=$2; known=$3; own=$4
    [ -f "$journal" ] || return 0
    [ -n "$current_boot" ] || return 1
    IFS=' ' read -r marker saved_boot extra < "$journal" || return 1
    if [ "$marker" != boot ] || [ -z "$saved_boot" ] || [ "$saved_boot" != "$current_boot" ]; then run /bin/rm -f "$journal";return $?;fi
    original=$(/bin/cat "$journal") || return 1
    intents=$(printf '%s\n' "$original" | /usr/bin/awk '$1=="boot"{next} $1=="tunnel"||$1=="retire"||$1=="install"{print;next} NF>=2{print "retire " $0}')
    [ "$DRY" = 1 ] || write_direct_journal "$journal" "$saved_boot" "$intents" || return 1
    pending="";retired=0
    while read -r first second third fourth rest; do
        [ "$first" = boot ] && continue
        [ -n "$first" ] || continue
        if [ "$first" = tunnel ]; then
            if [ "$DRY" = 0 ]; then
                tunnel_line="$first"
                for tok in "$second" "$third" "$fourth" "$rest"; do
                    [ -n "$tok" ] && tunnel_line="$tunnel_line $tok"
                done
                pending="$pending$tunnel_line
"
            fi
            continue
        fi
        kind=active;ip=$first;gw=$second
        case "$first" in retire|install)kind=$first;ip=$second;gw=$third;;esac
        line="$ip $gw";[ "$kind" = active ] || line="$kind $line"
        if [ "$known" != 1 ];then pending="$pending$line
";continue;fi
        if native_route_entry "$ip" "$known" "$own";then retired=$((retired+1));continue;else native_status=$?;fi
        if [ "$native_status" != 1 ];then pending="$pending$line
";continue;fi
        if direct_route_owner "$ip" "$gw";then owner=0;else owner=$?;fi
        if [ "$owner" = 1 ];then retired=$((retired+1));continue;fi
        if [ "$kind" != active ] || [ "$owner" = 2 ];then pending="$pending$line
";continue;fi
        if case "$ip" in */*)run /sbin/route -n delete -net "$ip";;*)run /sbin/route -n delete -host "$ip";;esac; then
            if [ "$DRY" = 1 ]; then retired=$((retired+1)); continue; fi
            # Darwin may report a routing-socket error with exit status zero.
            # Spent authority stays an intent until the signature is gone.
            if direct_route_owner "$ip" "$gw"; then owner=0; else owner=$?; fi
            if [ "$owner" = 1 ]; then retired=$((retired+1)); continue; fi
            line="retire $ip $gw"
        fi
        pending="$pending$line
"
    done <<< "$original"
    say "retired $retired direct journal entries"
    if [ -z "$pending" ];then run /bin/rm -f "$journal";return $?;fi
    [ "$DRY" = 1 ] || write_direct_journal "$journal" "$saved_boot" "$pending" || return 1
    say "direct route cleanup pending; keep its journal for retry"
    return 1
}

scope_interface_identity() {
    output=$(/sbin/ifconfig -v "$1" 2>/dev/null) || {
        interfaces=$(/sbin/ifconfig -l 2>/dev/null) || return 2
        case " $interfaces " in *" $1 "*) return 2;; *) return 1;; esac
    }
    identity=$(printf '%s\n' "$output" | /usr/bin/awk '
        / index / { for(i=1;i<NF;i++) if($i=="index") index_value=$(i+1) }
        /inet / { if(!address) address=$2 }
        END { if(index_value && address) print index_value " " address }')
    [ -n "$identity" ] || return 2
    printf '%s\n' "$identity"
}

retire_proxy_routes() {
    local journal=$1 current_boot=$2 header version row mode net interface index_value extra identity owner route_kind
    [ -f "$journal" ] || return 0
    [ -n "$current_boot" ] || return 1
    {
        IFS= read -r header || return 1
        IFS= read -r version || version=""
    } < "$journal"
    if [ "$version" != proxy-routes-v2 ]; then
        collect_direct_addresses
        retire_direct_routes "$journal" "$current_boot" "$own_known" "$own_addresses"
        return $?
    fi
    [ "$header" = "boot $current_boot" ] || { run /bin/rm -f "$journal"; return $?; }
    /usr/bin/awk 'NR > 2 && !($1=="tun" && NF==4) && !($1=="reject" && NF==2) { exit 1 }' "$journal" || return 1
    # Retain the journal on any failure. Only a tagged, matching route may
    # be retried, including a crash between its addition and confirmation.
    for mode in tun reject; do
        while read -r row net interface index_value extra; do
            [ "$row" = "$mode" ] || continue
            [ -z "$extra" ] || return 1
            if native_route_entry "$net" 1 ''; then return 1; elif [ "$?" != 1 ]; then return 1; fi
            if [ "$mode" = tun ]; then
                [[ "$interface" =~ ^utun[0-9]+$ && "$index_value" =~ ^[1-9][0-9]*$ ]] || return 1
                if identity=$(scope_interface_identity "$interface"); then owner=0; else owner=$?; fi
                [ "$owner" != 2 ] || return 1
                [ "$identity" = "$index_value 198.19.255.249" ] || continue
            else
                [ -z "$interface$index_value" ] || return 1
                interface=lo0
            fi
            if direct_route_owner "$net" "$index_value" "$interface" "$mode"; then owner=0; else owner=$?; fi
            [ "$owner" != 2 ] || return 1
            [ "$owner" = 0 ] || continue
            route_kind=-net
            case "$net" in */32) route_kind=-host; net=${net%/32};; esac
            run /sbin/route -n delete "$route_kind" "$net" || return 1
            if [ "$DRY" = 0 ]; then
                if direct_route_owner "$net" "$index_value" "$interface" "$mode"; then return 1
                elif [ "$?" != 1 ]; then return 1; fi
            fi
        done < "$journal"
    done
    run /bin/rm -f "$journal"
}
restore_scoped_routes_from_journal() {
    [ -f "$1" ] || return 0
    record=$(/usr/bin/awk -F= '
      $1=="AC_BOOT" { boot=$2 }
      $1=="AC_SCOPED_TUN" { tun=$2 }
      $1=="AC_SCOPED_INDEX" { index_value=$2 }
      $1=="AC_SCOPED_ADDR" { address=$2 }
      END { if(boot ~ /^[A-Za-z0-9-]+$/ && tun ~ /^utun[0-9]+$/ && index_value ~ /^[1-9][0-9]*$/ && address ~ /^[0-9]+[.][0-9]+[.][0-9]+[.][0-9]+$/)
              print boot " " tun " " index_value " " address }' "$1")
    [ -n "$record" ] || return 0
    [ -n "${2:-}" ] || return 1
    read -r recorded_boot tun index_value address <<< "$record"
    [ "$recorded_boot" = "$2" ] || return 0
    if identity=$(scope_interface_identity "$tun"); then status=0; else status=$?; fi
    [ "$status" != 2 ] || return 1
    [ "$identity" = "$index_value $address" ] || return 0
    run /sbin/route -n delete -ifscope "$tun" default
}

restore_ledger_without_helper() {
    local ledger=$1 boot=$2 json tun index address identity status gateway i router interface table marker rows
    [ -f "$ledger" ] || return 0
    [ -n "$boot" ] || return 1
    IFS= read -r marker < "$ledger" || return 1
    [ "$marker" = "boot $boot" ] || { run /bin/rm -f "$ledger"; return $?; }
    json=$(/usr/bin/sed -n 's/^tunnel //p' "$ledger")
    if [ -n "$json" ]; then
        printf '%s' "$json" | /usr/bin/plutil -convert json -o - - >/dev/null || return 1
        tun=$(printf '%s' "$json" | /usr/bin/plutil -extract tunnel.name raw -o - - 2>/dev/null) || tun=""
        if [[ "$tun" =~ ^utun[0-9]+$ ]]; then
            index=$(printf '%s' "$json" | /usr/bin/plutil -extract tunnel.index raw -o - -) || return 1
            address=$(printf '%s' "$json" | /usr/bin/plutil -extract tunnel.address raw -o - -) || return 1
            if identity=$(scope_interface_identity "$tun"); then status=0; else status=$?; fi
            [ "$status" != 2 ] || return 1
            if [ "$identity" = "$index $address" ]; then
                table=$(direct_route_table) || return 1
                if printf '%s\n' "$table" | /usr/bin/awk -v t="$tun" -v a="$address" '
                    $1=="default" && $4==t && $3 !~ /[RBDI]/ && $3 ~ /S/ && ($3 !~ /G/ || $2==a){found=1}
                    END {exit !found}'; then
                    run /sbin/route -n delete default || return 1
                fi
                if printf '%s\n' "$table" | /usr/bin/awk -v t="$tun" '
                    $1=="default" && $4==t && $3 ~ /I/ && $3 !~ /[RBDG]/ && $3 ~ /S/{found=1}
                    END {exit !found}'; then
                    run /sbin/route -n delete -ifscope "$tun" default || return 1
                fi
                if [ "$DRY" = 0 ]; then
                    printf 'open\nremove State:/Network/Service/%s/IPv4\nremove State:/Network/Service/%s/DNS\nclose\n' \
                        "$tun" "$tun" | /usr/sbin/scutil >/dev/null || return 1
                fi
            fi
        fi
        gateway=$(printf '%s' "$json" | /usr/bin/plutil -extract gateway raw -o - - 2>/dev/null) || gateway=""
        if [[ "$gateway" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
            for i in 0 1; do
                router=$(printf '%s' "$json" | /usr/bin/plutil -extract "gateway_owners.$i.router" raw -o - - 2>/dev/null) || break
                interface=$(printf '%s' "$json" | /usr/bin/plutil -extract "gateway_owners.$i.interface" raw -o - -) || return 1
                if direct_route_owner "$gateway" "$router" "$interface"; then status=0; else status=$?; fi
                [ "$status" != 2 ] || return 1
                [ "$status" != 0 ] || run /sbin/route -n delete -host "$gateway" || return 1
                if [ "$status" = 0 ] && [ "$DRY" = 0 ]; then
                    if direct_route_owner "$gateway" "$router" "$interface"; then return 1
                    elif [ "$?" != 1 ]; then return 1; fi
                fi
            done
        fi
        if [ "$DRY" = 0 ]; then
            rows=$(/usr/bin/awk '$1!="boot" && $1!="tunnel"' "$ledger") || return 1
            write_direct_journal "$ledger" "$boot" "$rows" || return 1
        fi
    fi
    collect_direct_addresses
    retire_direct_routes "$ledger" "$boot" "$own_known" "$own_addresses"
}

collect_direct_addresses() {
    own_known=0
    own_addresses=""
    if interface_output=$(/sbin/ifconfig -a 2>/dev/null); then
        own_known=1
        own_addresses=$(printf '%s\n' "$interface_output" | /usr/bin/awk '/inet / { print $2 }')
    fi
}

# 0 = our anchor flushed and read back without rules (an anchor that no
# longer exists has none either); 1 = not confirmed. Only our anchor.
clear_our_anchor() {
    run pfctl -a "$ANCHOR" -F all
    [ "$DRY" = 1 ] && return 0
    if remaining=$(pfctl -a "$ANCHOR" -s rules 2>/dev/null); then
        [ -z "$remaining" ]; return
    fi
    detail=$(pfctl -a "$ANCHOR" -s rules 2>&1 >/dev/null || true)
    case "$detail" in *"Invalid argument"*|*"does not exist"*) return 0;; esac
    return 1
}

web() { curl -s -m 6 -o /dev/null -w '%{http_code}' https://www.apple.com 2>/dev/null || true; }
webok() { case "$(web)" in 200|301|302) return 0;; *) return 1;; esac; }

echo "== AlwaysConnect 恢复网络 $( [ $DRY = 1 ] && echo '(dry-run)')"

# Match the classic and bundled daemon forms. The independent deadline worker
# uses a different subcommand and may be waiting for this very script.
DAEMON_PATTERN='(/Library/PrivilegedHelperTools/com\.alwaysconnect\.app\.helper|/Applications/AlwaysConnect\.app/Contents/Library/LaunchDaemons/AlwaysConnectHelper|AlwaysConnectHelper) daemon'
daemon_pids() { pgrep -u 0 -fx "$DAEMON_PATTERN"; }
app_pids() { pgrep -x AlwaysConnect; }
daemon_registered() { launchctl print "system/$LABEL" >/dev/null 2>&1; }

processes_absent() {
    local status=0
    "$@" >/dev/null || status=$?
    [ "$status" = 1 ]   # pgrep: exactly one means no match; other errors are unknown.
}

daemon_quiescent() {
    processes_absent daemon_pids && { [ "$FROM_APP" = 1 ] || ! daemon_registered; }
}

wait_for_stop() {
    local waits=10
    until "$@"; do
        [ "$waits" -gt 0 ] || return 1
        sleep 0.2
        waits=$((waits - 1))
    done
}

stop_background_service() {
    local p pids status=0
    if daemon_registered; then
        if [ "$FROM_APP" = 0 ]; then
            say "unload the background service"
            run launchctl bootout "system/$LABEL"
            UNLOADED=1
        else
            say "stop the background service"
            run launchctl kill SIGTERM "system/$LABEL"
        fi
    fi
    if [ "$DRY" = 0 ] && wait_for_stop daemon_quiescent; then return 0; fi
    pids=$(daemon_pids) || status=$?
    [ "$status" -le 1 ] || return 1
    for p in $pids; do
        say "background service still running (pid $p): kill"
        run kill -9 "$p"
    done
    [ "$DRY" = 1 ] || wait_for_stop daemon_quiescent
}

stop_recovery_app() {
    local p pids status=0
    pids=$(app_pids) || status=$?
    [ "$status" -le 1 ] || return 1
    for p in $pids; do
        say "stop AlwaysConnect App (pid $p)"
        run kill -9 "$p"
    done
    [ "$DRY" = 1 ] || wait_for_stop processes_absent app_pids
}

# 1 Stop the daemon before ending the App. A bootout can remove the job
# while its process is still handling shutdown and XPC callbacks (§30.3).
PLIST=/Library/LaunchDaemons/$LABEL.plist
UNLOADED=0
PROCESSES_CONFIRMED=1
if stop_background_service; then
    if [ "$FROM_APP" = 0 ]; then
        stop_recovery_app || PROCESSES_CONFIRMED=0
    fi
else
    PROCESSES_CONFIRMED=0
    say "could not confirm the background service stopped"
fi
for p in $(pgrep -f "^[^ ]*/openconnect .*alwaysconnect-vpnc\.sh"); do
    say "stop our openconnect (pid $p)"; run kill -9 "$p"
done
for p in $(pgrep -f "^/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/alwaysconnect-gate( |$)"); do
    say "stop our tunnel gate (pid $p)"; run kill -9 "$p"
done
for program in "/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy" \
               "/Library/Application Support/AlwaysConnect-hysteria-client/bin/hysteria" \
               "/Library/PrivilegedHelperTools/AlwaysConnect-hysteria/bin/hysteria"; do
    for p in $(pgrep -f "^$program( |$)"); do
        say "stop our managed proxy engine (pid $p)"; run kill -9 "$p"
    done
done
for p in $(pgrep -f "^[^ ]*mihomo .*AlwaysConnect/core"); do
    say "stop our routing core (pid $p)"; run kill -9 "$p"
done
[ $DRY = 1 ] || sleep 1

# 2 held state (and our pf enable reference, released in step 5).
BOOT=$(/usr/sbin/sysctl -n kern.bootsessionuuid 2>/dev/null)
SCOPED_PENDING=0; DIRECT_PENDING=0; PROXY_PENDING=0; ROUTE_PENDING=0; USE_FALLBACK=0
if [ -x "$ROUTE_HELPER" ]; then
    say "restore the route ledger"
    run "$ROUTE_HELPER" routes recover
    case "$?" in
        0) ;;
        2|126|127) USE_FALLBACK=1 ;;
        *) ROUTE_PENDING=1; say "route cleanup unconfirmed; keep the ledger for retry" ;;
    esac
else
    USE_FALLBACK=1
fi
if [ "$USE_FALLBACK" = 1 ]; then
    restore_ledger_without_helper "$SUPPORT/route-ledger" "$BOOT" || ROUTE_PENDING=1
    # Compatibility with recovery of builds that used separate journals.
    restore_scoped_routes_from_journal "$SUPPORT/route-state" "$BOOT" || SCOPED_PENDING=1
    if [ -f "$SUPPORT/route-state" ] && [ -x "$SUPPORT/alwaysconnect-vpnc.sh" ]; then
        say "undo the legacy route journal"
        run env ALWAYSCONNECT_ROUTE_STATE_PATH="$SUPPORT/route-state" "$SUPPORT/alwaysconnect-vpnc.sh" restore || SCOPED_PENDING=1
    fi
    if [ -f "$SUPPORT/direct-routes" ]; then
        collect_direct_addresses
        retire_direct_routes "$SUPPORT/direct-routes" "$BOOT" "$own_known" "$own_addresses" || DIRECT_PENDING=1
        # A LAN may have moved under a removed direct route. Restore its
        # interface route if configd did not get to install it.
        for i in $(ifconfig -l 2>/dev/null | tr ' ' '\n' | grep '^en'); do
            NET=$(ifconfig "$i" 2>/dev/null | awk '/inet / && $2 !~ /^169\.254\./ {
                split($2, a, "."); h = tolower($4); sub(/^0x/, "", h); bits = 0
                for (k = 1; k <= length(h); k++) { d = index("0123456789abcdef", substr(h, k, 1)) - 1
                    for (b = 3; b >= 0; b--) if (int(d / 2^b) % 2) bits++ }
                ip = ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4]
                net = ip - ip % 2^(32 - bits)
                printf "%d.%d.%d.%d/%d\n", int(net / 16777216) % 256, int(net / 65536) % 256, int(net / 256) % 256, net % 256, bits
                exit }')
            [ -n "$NET" ] && run route -n add -net "$NET" -interface "$i"
        done
    fi
fi
TOKEN=$(plutil -extract token raw -o - "$SUPPORT/guard.json" 2>/dev/null || true)
[ -n "$TOKEN" ] || TOKEN=$(/usr/bin/head -n 1 "$SUPPORT/pf-release-token" 2>/dev/null | /usr/bin/tr -cd '0-9' || true)
PROXY_TOKEN=$(/usr/bin/head -n 1 "$SUPPORT/proxy-pf-token" 2>/dev/null | /usr/bin/tr -cd '0-9' || true)
# The split proxy has its own journal (§95). Legacy loopback rows are
# still retired during the migration.
if [ -f "$SUPPORT/proxy-routes" ]; then
    retire_proxy_routes "$SUPPORT/proxy-routes" "$(/usr/sbin/sysctl -n kern.bootsessionuuid 2>/dev/null)" || PROXY_PENDING=1
fi
for f in guard.json pf-release-token pf-state.json route-state manual-disconnect direct-routes proxy-routes proxy-pf-token egress.sock; do
    if [ "$f" = route-state ] && [ "$SCOPED_PENDING" = 1 ]; then
        say "scoped route cleanup unconfirmed; keep its journal for retry"
        continue
    fi
    if [ "$f" = proxy-routes ] && [ "$PROXY_PENDING" = 1 ]; then
        say "proxy route cleanup unconfirmed; keep its journal for retry"
        continue
    fi
    if [ "$f" = direct-routes ] && [ "$DIRECT_PENDING" = 1 ]; then
        say "direct route cleanup unconfirmed; keep its journal for retry"
        continue
    fi
    if [ "$USE_FALLBACK" = 0 ] && [[ "$f" == route-state || "$f" == direct-routes ]]; then continue; fi
    [ -e "$SUPPORT/$f" ] && { say "forget held state $f"; run rm -f "$SUPPORT/$f"; }
done
if [ -d "/Library/Application Support/AlwaysConnect-hysteria" ]; then
    say "clear hysteria runtime config dir"
    run rm -rf "/Library/Application Support/AlwaysConnect-hysteria"
fi

# 3 routes
for net in 0/1 128.0/1; do
    IF=$(netstat -rn -f inet | awk -v n="$net" '$1==n{print $NF; exit}')
    case "$IF" in
        utun23[0-9]|utun24[0-9])
            say "remove core route $net via $IF"
            run route -n delete -net "$([ "$net" = 0/1 ] && echo 0.0.0.0/1 || echo 128.0.0.0/1)" -interface "$IF";;
    esac
done

# 4 DNS / primary service entries our vpnc-script wrote, keyed by utun name
KEYS=$(printf 'list State:/Network/Service/utun[0-9]*/.*\nquit\n' | scutil 2>/dev/null \
    | sed -n 's/.*= \(State:\/Network\/Service\/utun[0-9]*\/[A-Za-z0-9]*\)$/\1/p')
for k in $KEYS; do
    TUN=$(echo "$k" | cut -d/ -f4)
    # A live utun belongs to a running VPN (ours is stopped by now):
    # only entries for tunnels that no longer exist are removed.
    if ifconfig "$TUN" 2>/dev/null | grep -q "inet "; then
        say "keep $k ($TUN is up: another VPN's)"; continue
    fi
    say "remove stale tunnel entry $k"
    if [ $DRY = 1 ]; then echo "  [dry-run] scutil remove $k"
    else printf 'open\nremove %s\nclose\n' "$k" | scutil >/dev/null 2>&1; fi
done
# The proxy-only DNS entry (DESIGN.md §69.20): ours alone, never another
# program's; left behind it would point the Mac's DNS at a forwarder that
# is not there.
PROXY_DNS_KEY=State:/Network/Service/AlwaysConnect-Proxy/DNS
if printf 'show %s\nquit\n' "$PROXY_DNS_KEY" | scutil 2>/dev/null | grep -q ServerAddresses; then
    say "remove proxy-only DNS entry $PROXY_DNS_KEY"
    if [ $DRY = 1 ]; then echo "  [dry-run] scutil remove $PROXY_DNS_KEY"
    else printf 'open\nremove %s\nclose\n' "$PROXY_DNS_KEY" | scutil >/dev/null 2>&1; fi
fi
[ $DRY = 1 ] || sleep 2

DEF_IF=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
set_default_route() {
    for i in $(ifconfig -l 2>/dev/null | tr ' ' '\n' | grep '^en'); do
        GW=$(ipconfig getoption "$i" router 2>/dev/null || true)
        [ -n "$GW" ] || continue
        say "default route was ${DEF_IF:-missing}: set it via $i ($GW)"
        run route -n delete default
        run route -n add default "$GW"
        break
    done
}
if [ "$USE_FALLBACK" = 1 ]; then
case "$DEF_IF" in
    en[0-9]*|bridge*) say "default route via $DEF_IF (local network)";;
    utun[0-9]*)
        # Ours is stopped by now, so a tunnel still up belongs to another
        # VPN (Cisco Secure Client run by hand): its route stays (§31.3).
        if ifconfig "$DEF_IF" 2>/dev/null | grep -q "inet "; then
            say "default route via $DEF_IF (another VPN's, kept)"
        else
            set_default_route
        fi;;
    *) set_default_route;;
esac
fi

say "flush DNS cache"
run dscacheutil -flushcache
run killall -HUP mDNSResponder

# 5 pf: our anchor and our enable reference only
say "empty our pf anchor"
ANCHOR_CONFIRMED=1
clear_our_anchor || { ANCHOR_CONFIRMED=0; say "our pf anchor still has rules or could not be read"; }
[ -n "$TOKEN" ] && { say "release our pf enable reference"; run pfctl -X "$TOKEN"; }
say "empty the proxied sites' pf anchor"
run pfctl -a "$PROXY_ANCHOR" -F nat
run pfctl -a "$PROXY_ANCHOR" -F rules
[ -n "$PROXY_TOKEN" ] && { say "release the proxied sites' pf enable reference"; run pfctl -X "$PROXY_TOKEN"; }

# Sweep a launch already handed off to LaunchServices before re-registering
# the idle service. If the service stop failed, avoid another App exit callback.
if [ "$FROM_APP" = 0 ] && [ "$DRY" = 0 ]; then
    if daemon_quiescent; then
        stop_recovery_app || PROCESSES_CONFIRMED=0
    else
        PROCESSES_CONFIRMED=0
    fi
fi

# The background service back in place, idle: nothing is held any more,
# so it starts only when the App asks and exits again without it.
if [ "$UNLOADED" = 1 ] && [ "$KEEP_UNLOADED" = 0 ] && [ "$PROCESSES_CONFIRMED" = 1 ] && [ -f "$PLIST" ]; then
    say "load the background service again (idle)"
    run launchctl bootstrap system "$PLIST"
fi

# 6 verify
[ $DRY = 1 ] && { echo "== dry-run done, nothing changed"; exit 0; }
if [ "$CLEANUP_ONLY" = 1 ]; then
    if [ "$PROCESSES_CONFIRMED" = 1 ] && [ "${ANCHOR_CONFIRMED:-0}" = 1 ] &&
       [ "${ROUTE_PENDING:-0}${SCOPED_PENDING:-0}${DIRECT_PENDING:-0}${PROXY_PENDING:-0}" = 0000 ]; then
        echo "== AlwaysConnect 网络状态已清理，正在核对网页连通性。"
        exit 0
    fi
    echo "== 未能确认 AlwaysConnect 网络状态已清理。"
    exit 1
fi
sleep 2
if webok; then
    if [ "$FROM_APP" = 0 ] && ! processes_absent app_pids; then PROCESSES_CONFIRMED=0; fi
    if [ "$PROCESSES_CONFIRMED" = 0 ]; then
        echo "== 网页可以打开，但没能确认 AlwaysConnect 已停止。若再次断网，请重试恢复网络或重启电脑。"
        exit 1
    fi
    # Success also needs our anchor confirmed clear: a working page alone
    # does not prove our rules are gone (they may bite after a network change).
    if [ "${ANCHOR_CONFIRMED:-0}" = 1 ]; then
        if [ "${ROUTE_PENDING:-0}${SCOPED_PENDING:-0}${DIRECT_PENDING:-0}${PROXY_PENDING:-0}" != 0000 ]; then
            echo "== 网页可以打开，但仍有路由未确认清除，已保留台账供重试。"
            exit 1
        fi
        echo "== 网络已恢复：默认路由 $(route -n get default 2>/dev/null | awk '/interface:/{print $2}')，网页可以打开。"
        exit 0
    fi
    echo "== 网页可以打开，但没能确认 AlwaysConnect 的防火墙规则已清除：之后若断网，请重启电脑（本程序开机时不会封网）。"
    exit 1
fi
# Shared PF stays on (§55.7); give the user a next step instead.
if [ "${ANCHOR_CONFIRMED:-0}" = 1 ]; then
    echo "== AlwaysConnect 的设置已清除，但网页仍打不开：请检查 Wi-Fi 或网线；仍不行就重启电脑（本程序开机时不会封网）。"
else
    echo "== 没能确认 AlwaysConnect 的防火墙规则已清除，网页仍打不开：请重启电脑（本程序开机时不会封网）。"
fi
echo "   系统和其他 VPN 的过滤规则保持不变。"
echo "   当前默认路由：$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')"
exit 1
