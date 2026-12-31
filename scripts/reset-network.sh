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
# Keep cleaning up if the stdout/stderr pipe reader disappears (e.g. App crash,
# quit, or authorization timeout). Redirecting both descriptors to /dev/null on
# the first broken pipe also prevents macOS bash 3.2 from flushing stale EPIPE
# stdout buffers into later $(...) substitutions, while keeping PIPE as a caught
# handler so exec'd child pipelines still inherit SIG_DFL (§161).
on_broken_pipe() {
    exec >/dev/null 2>&1
}
trap on_broken_pipe PIPE
safe_echo() {
    echo "$*" || exec >/dev/null 2>&1
}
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
say() { safe_echo "• $*"; }
# Per-command wall-clock ceiling (seconds), implemented with shell built-ins
# only (no perl/python). Root never reads an untrusted timeout env var;
# non-root tests only accept plain digits 1..30 (never raw arithmetic expansion).
# A timed-out child is sent TERM then KILL and NEVER awaited with `wait`, so a
# process stuck in uninterruptible kernel sleep cannot block recovery (§145.4).
CMD_TIMEOUT=4
if [ "$(id -u)" != 0 ]; then
    case "${ALWAYSCONNECT_RESET_CMD_TIMEOUT:-}" in
        [1-9]|[12][0-9]|30) CMD_TIMEOUT=$ALWAYSCONNECT_RESET_CMD_TIMEOUT ;;
    esac
fi
FAILED_STEPS=""
CAP_OUT=""
make_private_tmp() {
    local base=/private/tmp dir="" want_uid
    want_uid=$(id -u)
    [ "$want_uid" = 0 ] && base=/private/var/root
    [ -d "$base" ] && [ ! -L "$base" ] || return 1
    dir=$(/usr/bin/mktemp -d "$base/alwaysconnect-reset.XXXXXX" 2>/dev/null) || return 1
    /bin/chmod 700 "$dir" 2>/dev/null || { /bin/rm -rf "$dir" 2>/dev/null || true; return 1; }
    if [ ! -d "$dir" ] || [ -L "$dir" ] ||
       [ "$(/usr/bin/stat -f '%u' "$dir" 2>/dev/null)" != "$want_uid" ] ||
       [ "$(/usr/bin/stat -f '%Lp' "$dir" 2>/dev/null)" != "700" ]; then
        /bin/rm -rf "$dir" 2>/dev/null || true
        return 1
    fi
    # Record the owning reset-network.sh PID so concurrent uninstall.sh never deletes an active dir.
    printf '%s\n' "$$" > "$dir/owner.pid" 2>/dev/null || true
    printf '%s\n' "$dir"
}
RESET_TMP=""
if [ "$DRY" = 0 ]; then
    RESET_TMP=$(make_private_tmp || true)
fi
note_failed() {
    case "、${FAILED_STEPS}、" in
        *"、$1、"*) ;;
        *)
            if [ -n "$FAILED_STEPS" ]; then
                FAILED_STEPS="${FAILED_STEPS}、$1"
            else
                FAILED_STEPS="$1"
            fi
            ;;
    esac
}
collect_tree_pids() {
    local ps_table="" queue=" $1 " visited="" cur="" children="" child="" p=""
    # Waits 2 s at most, for the end of the list: a ps that fails or hangs only
    # costs the descendants (the direct child is still ended), never the recovery.
    IFS= read -r -d '' -t 2 ps_table < <(/bin/ps -axo pid=,ppid= 2>/dev/null) || true
    while :; do
        cur=""
        for p in $queue; do cur=$p; break; done
        [ -n "$cur" ] || break
        queue=${queue#" $cur "}
        case " $visited " in *" $cur "*) continue ;; esac
        visited="$visited $cur"
        children=$(printf '%s\n' "$ps_table" | /usr/bin/awk -v pp="$cur" '$2 == pp { print $1 }' 2>/dev/null || true)
        for child in $children; do
            case "$child" in ''|*[!0-9]*) ;; *) queue="$queue $child " ;; esac
        done
    done
    printf '%s' "$visited"
}
terminate_tree() {
    local root_pid=$1 first="" second="" all="" p=""
    first=$(collect_tree_pids "$root_pid")
    for p in $first; do kill -TERM "$p" 2>/dev/null || true; done
    sleep 0.1
    second=$(collect_tree_pids "$root_pid")
    all="$first"
    for p in $second; do
        case " $all " in *" $p "*) ;; *) all="$all $p" ;; esac
    done
    for p in $all; do kill -KILL "$p" 2>/dev/null || true; done
}
run_bounded() {
    local limit=$1; shift
    local pid rc=0 fast=0 waited=0 max_ticks=$(( limit * 10 )) start=$SECONDS wall_limit=$(( limit + 1 ))
    "$@" </dev/null >/dev/null 2>&1 &
    pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$waited" -ge "$max_ticks" ] || [ $(( SECONDS - start )) -ge "$wall_limit" ]; then
            terminate_tree "$pid"
            return 124
        fi
        if [ "$fast" -lt 5 ]; then
            sleep 0.04
            fast=$((fast + 1))
            [ "$fast" -eq 5 ] && waited=$((waited + 2))
            continue
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
    wait "$pid" 2>/dev/null || rc=$?
    return "$rc"
}
# Diskless bounded capture via an anonymous kernel pipe (< <(...)) + read -t 1.
# Used whenever RESET_TMP cannot be created (e.g. disk full) so recovery stays
# strictly bounded and never blocks on wait or an open pipe from a hung child.
# Single-command wall-clock ceiling (§145.4):
#   - Direct polling inside this subshell (no background watchdog subshell and no
#     background `sleep "$limit"`): ultra-short commands exit in <= 20 ms with zero
#     orphan `sleep` processes.
#   - Bounded by BOTH tick count (`max_ticks`) and wall-clock `$SECONDS`
#     (`wall_limit = limit + 1`), whichever expires first, so CPU contention never
#     stretches a 4 s limit into 10+ s.
#   - On timeout, emit `__AC_RC__=124` and return immediately WITHOUT `wait "$p"`:
#     even an unkillable D-state child leaves zero orphan subshells.
#   - Outer capture_pipe_read enforces `hard_limit = limit + 1` s
#     (default CMD_TIMEOUT=4 => <= 5 s per command; PF + route recovery <= 15 s).
# The child PID is kept private inside watch_diskless_child (never emitted onto
# the child's stdout stream, preventing output/PID interleaving, §145.4).
watch_diskless_child() {
    local limit=$1 p=$2 rc=0 fast=0 waited=0 max_ticks=$(( limit * 10 - 1 )) start=$SECONDS wall_limit=$(( limit + 1 ))
    [ "$limit" -ge 2 ] && max_ticks=$(( limit * 10 - 2 ))
    [ "$max_ticks" -lt 1 ] && max_ticks=1
    while kill -0 "$p" 2>/dev/null; do
        if [ "$waited" -ge "$max_ticks" ] || [ $(( SECONDS - start )) -ge "$wall_limit" ]; then
            terminate_tree "$p"
            printf '\n__AC_RC__=124\n'
            return 0
        fi
        if [ "$fast" -lt 5 ]; then
            sleep 0.04
            fast=$((fast + 1))
            [ "$fast" -eq 5 ] && waited=$((waited + 2))
            continue
        fi
        sleep 0.1
        waited=$((waited + 1))
    done
    wait "$p" 2>/dev/null || rc=$?
    printf '\n__AC_RC__=%s\n' "$rc"
}
capture_pipe_read() {
    local limit=$1 line="" out="" rc=124 got_rc=0 start=$SECONDS
    local hard_limit=$(( limit + 1 ))
    while :; do
        if [ $(( SECONDS - start )) -ge "$hard_limit" ]; then
            exec 3<&-
            CAP_OUT=$out
            return 124
        fi
        if IFS= read -r -t 1 line <&3; then
            case "$line" in
                __AC_RC__=*) rc=${line#__AC_RC__=}; got_rc=1; break ;;
                *)
                    if [ -n "$line" ]; then
                        if [ -n "$out" ]; then out="${out}
${line}"; else out=$line; fi
                    fi
                    ;;
            esac
        else
            # In macOS bash 3.2, `read -t 1` returns 1 for both timeout and EOF.
            # Keep waiting until `__AC_RC__` arrives or hard_limit expires.
            [ "$got_rc" = 1 ] && break
            if [ $(( SECONDS - start )) -ge "$hard_limit" ]; then
                exec 3<&-
                CAP_OUT=$out
                return 124
            fi
        fi
    done
    exec 3<&-
    CAP_OUT=$out
    return "$rc"
}
capture_bounded() {
    local limit=$1 tag=$2 stdin_body=$3; shift 3
    CAP_OUT=""
    if [ -n "${RESET_TMP:-}" ]; then
        local out_file="$RESET_TMP/$tag.out" in_file="$RESET_TMP/$tag.in"
        local pid rc=0 fast=0 waited=0 max_ticks=$(( limit * 10 )) start=$SECONDS wall_limit=$(( limit + 1 ))
        : > "$out_file" 2>/dev/null || {
            # Disk filled up after startup: fall through to diskless pipe mode.
            RESET_TMP=""
            capture_bounded "$limit" "$tag" "$stdin_body" "$@"
            return $?
        }
        if [ -n "$stdin_body" ]; then
            printf '%s' "$stdin_body" > "$in_file" 2>/dev/null || {
                RESET_TMP=""
                capture_bounded "$limit" "$tag" "$stdin_body" "$@"
                return $?
            }
            "$@" < "$in_file" > "$out_file" 2>/dev/null &
        else
            "$@" </dev/null > "$out_file" 2>/dev/null &
        fi
        pid=$!
        while kill -0 "$pid" 2>/dev/null; do
            if [ "$waited" -ge "$max_ticks" ] || [ $(( SECONDS - start )) -ge "$wall_limit" ]; then
                terminate_tree "$pid"
                CAP_OUT=$(cat "$out_file" 2>/dev/null || true)
                return 124
            fi
            if [ "$fast" -lt 5 ]; then
                sleep 0.04
                fast=$((fast + 1))
                [ "$fast" -eq 5 ] && waited=$((waited + 2))
                continue
            fi
            sleep 0.1
            waited=$((waited + 1))
        done
        wait "$pid" 2>/dev/null || rc=$?
        CAP_OUT=$(cat "$out_file" 2>/dev/null || true)
        return "$rc"
    fi
    if [ -n "$stdin_body" ]; then
        exec 3< <(
            "$@" < <(printf '%s' "$stdin_body") 2>/dev/null &
            watch_diskless_child "$limit" "$!"
        ) 2>/dev/null || return 124
    else
        exec 3< <(
            "$@" </dev/null 2>/dev/null &
            watch_diskless_child "$limit" "$!"
        ) 2>/dev/null || return 124
    fi
    capture_pipe_read "$limit"
}
capture_err_bounded() {
    local limit=$1 tag=$2; shift 2
    CAP_OUT=""
    if [ -n "${RESET_TMP:-}" ]; then
        local err_file="$RESET_TMP/$tag.err"
        local pid rc=0 fast=0 waited=0 max_ticks=$(( limit * 10 )) start=$SECONDS wall_limit=$(( limit + 1 ))
        : > "$err_file" 2>/dev/null || {
            RESET_TMP=""
            capture_err_bounded "$limit" "$tag" "$@"
            return $?
        }
        "$@" </dev/null >/dev/null 2> "$err_file" &
        pid=$!
        while kill -0 "$pid" 2>/dev/null; do
            if [ "$waited" -ge "$max_ticks" ] || [ $(( SECONDS - start )) -ge "$wall_limit" ]; then
                terminate_tree "$pid"
                CAP_OUT=$(cat "$err_file" 2>/dev/null || true)
                return 124
            fi
            if [ "$fast" -lt 5 ]; then
                sleep 0.04
                fast=$((fast + 1))
                [ "$fast" -eq 5 ] && waited=$((waited + 2))
                continue
            fi
            sleep 0.1
            waited=$((waited + 1))
        done
        wait "$pid" 2>/dev/null || rc=$?
        CAP_OUT=$(cat "$err_file" 2>/dev/null || true)
        return "$rc"
    fi
    exec 3< <(
        "$@" </dev/null 2>&1 >/dev/null &
        watch_diskless_child "$limit" "$!"
    ) 2>/dev/null || return 124
    capture_pipe_read "$limit"
}
run() {
    if [ $DRY = 1 ]; then echo "  [dry-run] $*"; else run_bounded "$CMD_TIMEOUT" "$@"; fi
}
scutil_run_script() {
    local body=$1
    if [ $DRY = 1 ]; then CAP_OUT=""; return 0; fi
    capture_bounded "${CMD_TIMEOUT:-4}" scutil "$body" scutil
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

direct_route_table() {
    if declare -F capture_bounded >/dev/null 2>&1; then
        capture_bounded "${CMD_TIMEOUT:-4}" netstat "" /usr/sbin/netstat -rn -f inet || return $?
        printf '%s\n' "$CAP_OUT"
    else
        /usr/sbin/netstat -rn -f inet
    fi
}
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
    if declare -F capture_bounded >/dev/null 2>&1; then
        if capture_bounded "${CMD_TIMEOUT:-4}" if-v "" /sbin/ifconfig -v "$1"; then
            output=$CAP_OUT
        else
            capture_bounded "${CMD_TIMEOUT:-4}" if-l "" /sbin/ifconfig -l || return 2
            interfaces=$CAP_OUT
            case " $interfaces " in *" $1 "*) return 2;; *) return 1;; esac
        fi
    else
        output=$(/sbin/ifconfig -v "$1" 2>/dev/null) || {
            interfaces=$(/sbin/ifconfig -l 2>/dev/null) || return 2
            case " $interfaces " in *" $1 "*) return 2;; *) return 1;; esac
        }
    fi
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
                    if declare -F scutil_run_script >/dev/null 2>&1; then
                        scutil_run_script "$(printf 'open\nremove State:/Network/Service/%s/IPv4\nremove State:/Network/Service/%s/DNS\nclose\n' "$tun" "$tun")" || return 1
                    else
                        printf 'open\nremove State:/Network/Service/%s/IPv4\nremove State:/Network/Service/%s/DNS\nclose\n' \
                            "$tun" "$tun" | /usr/sbin/scutil >/dev/null || return 1
                    fi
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
    if declare -F capture_bounded >/dev/null 2>&1; then
        if capture_bounded "${CMD_TIMEOUT:-4}" if-a "" /sbin/ifconfig -a; then
            own_known=1
            own_addresses=$(printf '%s\n' "$CAP_OUT" | /usr/bin/awk '/inet / { print $2 }')
        fi
    elif interface_output=$(/sbin/ifconfig -a 2>/dev/null); then
        own_known=1
        own_addresses=$(printf '%s\n' "$interface_output" | /usr/bin/awk '/inet / { print $2 }')
    fi
}

# 0 = our anchor flushed and read back without rules (an anchor that no
# longer exists has none either); 1 = not confirmed. Only our anchor.
clear_our_anchor() {
    run pfctl -a "$ANCHOR" -F all || run pfctl -a "$ANCHOR" -F rules || true
    [ "$DRY" = 1 ] && return 0
    local remaining detail
    if declare -F capture_bounded >/dev/null 2>&1; then
        if capture_bounded "${CMD_TIMEOUT:-4}" pf-rules "" pfctl -a "$ANCHOR" -s rules; then
            [ -z "$CAP_OUT" ]; return
        fi
        capture_err_bounded "${CMD_TIMEOUT:-4}" pf-err pfctl -a "$ANCHOR" -s rules || true
        detail=$CAP_OUT
    else
        if remaining=$(pfctl -a "$ANCHOR" -s rules 2>/dev/null); then
            [ -z "$remaining" ]; return
        fi
        detail=$(pfctl -a "$ANCHOR" -s rules 2>&1 >/dev/null || true)
    fi
    case "$detail" in *"Invalid argument"*|*"does not exist"*) return 0;; esac
    return 1
}

web() {
    local web_limit=$(( ${CMD_TIMEOUT:-4} + 2 ))
    capture_bounded "$web_limit" web "" curl -s -m "$(( web_limit - 1 ))" -o /dev/null -w '%{http_code}' https://www.apple.com || true
    printf '%s' "$CAP_OUT"
}
webok() { case "$(web)" in 200|301|302) return 0;; *) return 1;; esac; }

safe_echo "== AlwaysConnect 恢复网络 $( [ $DRY = 1 ] && echo '(dry-run)')"

# Match the classic and bundled daemon forms. The independent deadline worker
# uses a different subcommand and may be waiting for this very script.
DAEMON_PATTERN='(/Library/PrivilegedHelperTools/com\.alwaysconnect\.app\.helper|/Applications/AlwaysConnect\.app/Contents/Library/LaunchDaemons/AlwaysConnectHelper|AlwaysConnectHelper) daemon'
pgrep_bounded() {
    if declare -F capture_bounded >/dev/null 2>&1; then
        local rc=0
        capture_bounded "${CMD_TIMEOUT:-4}" pgrep "" pgrep "$@" || rc=$?
        [ "$rc" -eq 0 ] && [ -n "$CAP_OUT" ] && printf '%s\n' "$CAP_OUT"
        return "$rc"
    fi
    pgrep "$@"
}
daemon_pids() { pgrep_bounded -u 0 -fx "$DAEMON_PATTERN"; }
app_pids() { pgrep_bounded -x AlwaysConnect; }
daemon_registered() {
    if declare -F run_bounded >/dev/null 2>&1; then
        run_bounded "${CMD_TIMEOUT:-4}" launchctl print "system/$LABEL"
    else
        launchctl print "system/$LABEL" >/dev/null 2>&1
    fi
}

processes_absent() {
    local status=0
    "$@" >/dev/null || status=$?
    [ "$status" = 1 ]   # pgrep: exactly one means no match; other errors are unknown.
}

daemon_quiescent() {
    processes_absent daemon_pids && ! daemon_registered
}

wait_for_stop() {
    local waits=10 start=$SECONDS
    until "$@"; do
        [ "$waits" -gt 0 ] && [ $(( SECONDS - start )) -lt 3 ] || return 1
        sleep 0.2
        waits=$((waits - 1))
    done
}

stop_background_service() {
    local p pids status=0
    if daemon_registered; then
        # Unload for both standalone and --from-app recovery (DESIGN §153.1):
        # launchctl bootout never marks the service disabled, prevents
        # KeepAlive.Crashed or panel MachServices polling from respawning
        # the daemon mid-cleanup, and reload_background_service loads it
        # back idle after the final safety pass (or on EXIT/HUP/INT/TERM).
        say "unload the background service"
        # Mark before bootout so a signal arriving while bootout is running
        # still triggers reload_background_service in on_recovery_exit (§153.1).
        UNLOADED=1
        run launchctl bootout "system/$LABEL"
    fi
    if [ "$DRY" = 0 ]; then
        if [ "$UNLOADED" = 1 ]; then
            wait_for_stop daemon_quiescent && return 0
        else
            wait_for_stop processes_absent daemon_pids && return 0
        fi
    fi
    pids=$(daemon_pids) || status=$?
    [ "$status" -le 1 ] || return 1
    for p in $pids; do
        say "background service still running (pid $p): kill"
        run kill -9 "$p"
    done
    [ "$DRY" = 1 ] || wait_for_stop daemon_quiescent
}

reload_background_service() {
    [ "${UNLOADED:-0}" = 1 ] && [ "${KEEP_UNLOADED:-0}" = 0 ] && [ "${DRY:-0}" = 0 ] && [ -f "${PLIST:-}" ] || return 0
    if ! processes_absent daemon_pids; then
        return 0
    fi
    # Standalone recovery (FROM_APP=0) must also confirm no AlwaysConnect App
    # remains before re-registering the daemon, otherwise the surviving App can
    # immediately reconnect and re-arm PF (RCV-02). Surviving openconnect, gate,
    # or proxy processes do not block re-registering the idle daemon.
    if [ "${FROM_APP:-0}" = 0 ] && ! processes_absent app_pids; then
        return 0
    fi
    RELOAD_ATTEMPTED=1
    say "load the background service again (idle)"
    local attempt rc=0 start=$SECONDS
    for attempt in 1 2 3; do
        if daemon_registered; then
            UNLOADED=0
            return 0
        fi
        rc=0
        run launchctl bootstrap system "$PLIST" || rc=$?
        if [ "$rc" = 0 ]; then
            UNLOADED=0
            return 0
        fi
        [ "$rc" = 124 ] && break
        [ $(( SECONDS - start )) -ge $(( ${CMD_TIMEOUT:-4} + 2 )) ] && break
        [ "$attempt" -lt 3 ] && sleep 0.5
    done
    if declare -F note_failed >/dev/null 2>&1; then
        note_failed "重新登记空闲后台服务"
    fi
    return 1
}

on_recovery_exit() {
    trap '' HUP INT TERM
    if [ "${RELOAD_ATTEMPTED:-0}" = 0 ]; then
        reload_background_service || true
    fi
    [ -n "${RESET_TMP:-}" ] && /bin/rm -rf "$RESET_TMP"
    trap - HUP INT TERM EXIT
}

stop_recovery_app() {
    local p pids status=0
    pids=$(app_pids) || status=$?
    [ "$status" -le 1 ] || return 1
    [ -n "$pids" ] || return 0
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
RELOAD_ATTEMPTED=0
if [ "$DRY" = 0 ]; then
    trap on_recovery_exit EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
fi
if stop_background_service; then
    if [ "$FROM_APP" = 0 ]; then
        stop_recovery_app || PROCESSES_CONFIRMED=0
    fi
else
    PROCESSES_CONFIRMED=0
    say "could not confirm the background service stopped"
fi
PROXY_ENGINE_PATTERN='^(/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy|/Library/Application Support/AlwaysConnect-hysteria-client/bin/hysteria|/Library/PrivilegedHelperTools/AlwaysConnect-hysteria/bin/hysteria)( |$)'
CHILD_PROC_PATTERN='^([^ ]*/openconnect .*alwaysconnect-vpnc\.sh|/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/alwaysconnect-gate( |$)|/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy( |$)|/Library/Application Support/AlwaysConnect-hysteria-client/bin/hysteria( |$)|/Library/PrivilegedHelperTools/AlwaysConnect-hysteria/bin/hysteria( |$)|[^ ]*mihomo .*AlwaysConnect/core)'
for p in $(pgrep_bounded -f "$CHILD_PROC_PATTERN" || true); do
    say "stop our tunnel/proxy child process (pid $p)"; run kill -9 "$p" || note_failed "停止子进程"
done
[ $DRY = 1 ] || sleep 0.2

# 2 CRITICAL FIRST: read PF tokens, invalidate held guard record, empty our PF
# anchor and restore the default route BEFORE any secondary DNS / cache / file
# cleanup so the user is back online within 15 s even if an auxiliary command hangs (§145.4).
TOKEN=""
if [ -f "$SUPPORT/guard.json" ]; then
    if capture_bounded "$CMD_TIMEOUT" token "" plutil -extract token raw -o - "$SUPPORT/guard.json"; then
        TOKEN=$CAP_OUT
    else
        TOKEN=$(sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([0-9][0-9]*\)".*/\1/p' "$SUPPORT/guard.json" 2>/dev/null | head -n 1 || true)
    fi
fi
if [ -z "$TOKEN" ] && [ -f "$SUPPORT/pf-release-token" ] && [ ! -L "$SUPPORT/pf-release-token" ]; then
    TOKEN_LINE1=""; TOKEN_LINE2=""
    { IFS= read -r TOKEN_LINE1 || true; IFS= read -r TOKEN_LINE2 || true; } < "$SUPPORT/pf-release-token" 2>/dev/null || true
    case "$TOKEN_LINE2" in
        boot=*)
            PF_CUR_BOOT=$(/usr/sbin/sysctl -n kern.bootsessionuuid 2>/dev/null || true)
            [ -n "$PF_CUR_BOOT" ] && [ "${TOKEN_LINE2#boot=}" = "$PF_CUR_BOOT" ] \
                && TOKEN=$(printf '%s' "$TOKEN_LINE1" | /usr/bin/tr -cd '0-9' || true)
            ;;
        *)
            TOKEN=$(printf '%s' "$TOKEN_LINE1" | /usr/bin/tr -cd '0-9' || true)
            ;;
    esac
fi
PROXY_TOKEN=""
if [ -f "$SUPPORT/proxy-pf-token" ] && [ ! -L "$SUPPORT/proxy-pf-token" ]; then
    PROXY_TOKEN=$(/usr/bin/head -n 1 "$SUPPORT/proxy-pf-token" 2>/dev/null | /usr/bin/tr -cd '0-9' || true)
fi
for f in guard.json pf-release-token pf-state.json; do
    [ -e "$SUPPORT/$f" ] && { say "forget held state $f"; run rm -f "$SUPPORT/$f" || note_failed "删除 $f"; }
done

say "empty our pf anchor"
ANCHOR_CONFIRMED=1
clear_our_anchor || { ANCHOR_CONFIRMED=0; note_failed "清空防火墙规则"; say "our pf anchor still has rules or could not be read"; }
[ -n "$TOKEN" ] && { say "release our pf enable reference"; run pfctl -X "$TOKEN" || note_failed "归还防火墙引用"; }
say "empty the proxied sites' pf anchor"
run pfctl -a "$PROXY_ANCHOR" -F nat || note_failed "清空旧代理 NAT 规则"
run pfctl -a "$PROXY_ANCHOR" -F rules || note_failed "清空旧代理过滤规则"
[ -n "$PROXY_TOKEN" ] && { say "release the proxied sites' pf enable reference"; run pfctl -X "$PROXY_TOKEN" || note_failed "归还旧代理防火墙引用"; }

# 3 routes: restore default route and undo journals immediately after PF flush.
BOOT=$(/usr/sbin/sysctl -n kern.bootsessionuuid 2>/dev/null || true)
SCOPED_PENDING=0; DIRECT_PENDING=0; PROXY_PENDING=0; ROUTE_PENDING=0; USE_FALLBACK=0
if [ -x "$ROUTE_HELPER" ]; then
    say "restore the route ledger"
    if [ $DRY = 1 ]; then
        run "$ROUTE_HELPER" routes recover
    else
        rc=0; run_bounded 5 "$ROUTE_HELPER" routes recover || rc=$?
        case "$rc" in
            0) ;;
            2|126|127) USE_FALLBACK=1 ;;
            *) ROUTE_PENDING=1; USE_FALLBACK=1; note_failed "路由台账恢复"; say "route cleanup unconfirmed; keep the ledger for retry" ;;
        esac
    fi
else
    USE_FALLBACK=1
fi

set_default_route() {
    local if_list="" i gw=""
    if capture_bounded "$CMD_TIMEOUT" iflist "" ifconfig -l; then
        if_list=$CAP_OUT
    fi
    for i in $(printf '%s\n' "$if_list" | tr ' ' '\n' | grep '^en'); do
        gw=""
        if capture_bounded "$CMD_TIMEOUT" gw "" ipconfig getoption "$i" router; then
            gw=$CAP_OUT
        fi
        [ -n "$gw" ] || continue
        say "default route was ${DEF_IF:-missing}: set it via $i ($gw)"
        run route -n delete default || true
        run route -n add default "$gw" || note_failed "恢复默认路由"
        break
    done
}
if [ "$USE_FALLBACK" = 1 ]; then
    restore_ledger_without_helper "$SUPPORT/route-ledger" "$BOOT" || { ROUTE_PENDING=1; note_failed "回退清理路由台账"; }
    # Compatibility with recovery of builds that used separate journals.
    restore_scoped_routes_from_journal "$SUPPORT/route-state" "$BOOT" || { SCOPED_PENDING=1; note_failed "清理旧作用域路由"; }
    if [ -f "$SUPPORT/route-state" ] && [ -x "$SUPPORT/alwaysconnect-vpnc.sh" ]; then
        say "undo the legacy route journal"
        run env ALWAYSCONNECT_ROUTE_STATE_PATH="$SUPPORT/route-state" "$SUPPORT/alwaysconnect-vpnc.sh" restore || { SCOPED_PENDING=1; note_failed "旧连接脚本恢复"; }
    fi
    # Sample the default route AFTER fallback cleanup so the decision reflects
    # the post-cleanup table rather than a stale pre-cleanup tunnel route.
    DEF_IF=""
    if capture_bounded "$CMD_TIMEOUT" def "" route -n get default; then
        DEF_IF=$(printf '%s\n' "$CAP_OUT" | awk '/interface:/{print $2}')
    fi
    case "$DEF_IF" in
        en[0-9]*|bridge*) say "default route via $DEF_IF (local network)";;
        utun[0-9]*)
            # Ours is stopped by now, so a tunnel still up belongs to another
            # VPN (Cisco Secure Client run by hand): its route stays (§31.3).
            utun_up=0
            if capture_bounded "$CMD_TIMEOUT" utun "" ifconfig "$DEF_IF"; then
                printf '%s\n' "$CAP_OUT" | grep -q "inet " && utun_up=1
            fi
            if [ "$utun_up" = 1 ]; then
                say "default route via $DEF_IF (another VPN's, kept)"
            else
                set_default_route
            fi;;
        *) set_default_route;;
    esac
    if [ -f "$SUPPORT/direct-routes" ]; then
        collect_direct_addresses
        retire_direct_routes "$SUPPORT/direct-routes" "$BOOT" "$own_known" "$own_addresses" || { DIRECT_PENDING=1; note_failed "清理直连路由"; }
        # A LAN may have moved under a removed direct route. Restore its
        # interface route if configd did not get to install it.
        if_list=""
        capture_bounded "$CMD_TIMEOUT" iflist2 "" ifconfig -l && if_list=$CAP_OUT
        for i in $(printf '%s\n' "$if_list" | tr ' ' '\n' | grep '^en'); do
            if capture_bounded "$CMD_TIMEOUT" "if_$i" "" ifconfig "$i"; then
                NET=$(printf '%s\n' "$CAP_OUT" | awk '/inet / && $2 !~ /^169\.254\./ {
                    split($2, a, "."); h = tolower($4); sub(/^0x/, "", h); bits = 0
                    for (k = 1; k <= length(h); k++) { d = index("0123456789abcdef", substr(h, k, 1)) - 1
                        for (b = 3; b >= 0; b--) if (int(d / 2^b) % 2) bits++ }
                    ip = ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4]
                    net = ip - ip % 2^(32 - bits)
                    printf "%d.%d.%d.%d/%d\n", int(net / 16777216) % 256, int(net / 65536) % 256, int(net / 256) % 256, net % 256, bits
                    exit }')
                [ -n "$NET" ] && run route -n add -net "$NET" -interface "$i" || true
            fi
        done
    fi
fi
CORE_RT_TABLE=""
if capture_bounded "$CMD_TIMEOUT" core-rt "" /usr/sbin/netstat -rn -f inet; then
    CORE_RT_TABLE=$CAP_OUT
fi
for net in 0/1 128.0/1; do
    IF=""
    [ -n "$CORE_RT_TABLE" ] && IF=$(printf '%s\n' "$CORE_RT_TABLE" | awk -v n="$net" '$1==n{print $NF; exit}')
    case "$IF" in
        utun23[0-9]|utun24[0-9])
            say "remove core route $net via $IF"
            run route -n delete -net "$([ "$net" = 0/1 ] && echo 0.0.0.0/1 || echo 128.0.0.0/1)" -interface "$IF" || note_failed "删除旧核路由 $net";;
    esac
done

# 4 Secondary cleanup: remaining journals, DNS entries and DNS cache (all bounded).
if [ -f "$SUPPORT/proxy-routes" ]; then
    retire_proxy_routes "$SUPPORT/proxy-routes" "$BOOT" || { PROXY_PENDING=1; note_failed "清理代理路由"; }
fi
for f in route-state manual-disconnect direct-routes proxy-routes proxy-pf-token egress.sock; do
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
    [ -e "$SUPPORT/$f" ] && { say "forget held state $f"; run rm -f "$SUPPORT/$f" || note_failed "删除 $f"; }
done
if [ -d "/Library/Application Support/AlwaysConnect-hysteria" ]; then
    say "clear hysteria runtime config dir"
    run rm -rf "/Library/Application Support/AlwaysConnect-hysteria" || note_failed "清理代理运行目录"
fi

KEYS=""
if scutil_run_script "$(printf 'list State:/Network/Service/utun[0-9]*/.*\nquit\n')"; then
    KEYS=$(printf '%s\n' "$CAP_OUT" | sed -n 's/.*= \(State:\/Network\/Service\/utun[0-9]*\/[A-Za-z0-9]*\)$/\1/p')
else
    note_failed "查询隧道 DNS 项"
fi
for k in $KEYS; do
    TUN=$(echo "$k" | cut -d/ -f4)
    # A live utun belongs to a running VPN (ours is stopped by now):
    # only entries for tunnels that no longer exist are removed.
    tun_up=0
    if capture_bounded "$CMD_TIMEOUT" "if_$TUN" "" ifconfig "$TUN"; then
        printf '%s\n' "$CAP_OUT" | grep -q "inet " && tun_up=1
    fi
    if [ "$tun_up" = 1 ]; then
        say "keep $k ($TUN is up: another VPN's)"; continue
    fi
    say "remove stale tunnel entry $k"
    if [ $DRY = 1 ]; then echo "  [dry-run] scutil remove $k"
    else scutil_run_script "$(printf 'open\nremove %s\nclose\n' "$k")" || note_failed "删除残留 DNS $k"; fi
done
# The proxy-only DNS entry (DESIGN.md §69.20): ours alone, never another
# program's; left behind it would point the Mac's DNS at a forwarder that
# is not there.
PROXY_DNS_KEY=State:/Network/Service/AlwaysConnect-Proxy/DNS
if scutil_run_script "$(printf 'show %s\nquit\n' "$PROXY_DNS_KEY")"; then
    if printf '%s\n' "$CAP_OUT" | grep -q ServerAddresses; then
        say "remove proxy-only DNS entry $PROXY_DNS_KEY"
        if [ $DRY = 1 ]; then echo "  [dry-run] scutil remove $PROXY_DNS_KEY"
        else scutil_run_script "$(printf 'open\nremove %s\nclose\n' "$PROXY_DNS_KEY")" || note_failed "删除代理 DNS 项"; fi
    fi
else
    note_failed "查询代理 DNS 项"
fi

say "flush DNS cache"
run dscacheutil -flushcache || note_failed "刷新 DNS 缓存"
run killall -HUP mDNSResponder || note_failed "通知 mDNSResponder"

# Sweep a launch already handed off to LaunchServices before re-registering
# the idle service. If the service stop failed, avoid another App exit callback.
SWEEP_CLEAN=0
if [ "$FROM_APP" = 0 ] && [ "$DRY" = 0 ]; then
    if daemon_quiescent; then
        if stop_recovery_app; then
            SWEEP_CLEAN=1
        else
            PROCESSES_CONFIRMED=0
        fi
    else
        PROCESSES_CONFIRMED=0
    fi
fi

# Final safety pass: if any AlwaysConnect process survived earlier stop steps
# (or timed out), it may have reloaded our PF anchor after Step 2. Report any
# surviving processes explicitly and re-check / re-flush our PF anchor (§145.4).
# Run BEFORE reloading the background service so --from-app panel polling
# cannot wake a fresh daemon and trigger a false surviving-process failure (§153.1).
if [ "$DRY" = 0 ] && declare -F clear_our_anchor >/dev/null 2>&1; then
    SURVIVING_PROCS=""
    add_surviving() {
        if [ -n "$SURVIVING_PROCS" ]; then
            SURVIVING_PROCS="${SURVIVING_PROCS}、$1"
        else
            SURVIVING_PROCS="$1"
        fi
    }
    if [ "$SWEEP_CLEAN" = 0 ]; then
        pids=$(daemon_pids || true)
        [ -n "$pids" ] && { PROCESSES_CONFIRMED=0; add_surviving "后台服务(pid $pids)"; }
        if [ "$FROM_APP" = 0 ]; then
            pids=$(app_pids || true)
            [ -n "$pids" ] && { PROCESSES_CONFIRMED=0; add_surviving "App(pid $pids)"; }
        fi
    fi
    child_rc=0
    pgrep_bounded -f "${CHILD_PROC_PATTERN:-^([^ ]*/openconnect .*alwaysconnect-vpnc\.sh|/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/alwaysconnect-gate( |$)|/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy( |$)|/Library/Application Support/AlwaysConnect-hysteria-client/bin/hysteria( |$)|/Library/PrivilegedHelperTools/AlwaysConnect-hysteria/bin/hysteria( |$)|[^ ]*mihomo .*AlwaysConnect/core)}" >/dev/null 2>&1 || child_rc=$?
    if [ "$child_rc" = 0 ]; then
        pids=$(pgrep_bounded -f "^[^ ]*/openconnect .*alwaysconnect-vpnc\.sh" || true)
        [ -n "$pids" ] && { PROCESSES_CONFIRMED=0; add_surviving "openconnect(pid $pids)"; }
        pids=$(pgrep_bounded -f "^/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/alwaysconnect-gate( |$)" || true)
        [ -n "$pids" ] && { PROCESSES_CONFIRMED=0; add_surviving "出口闸门(pid $pids)"; }
        pids=$(pgrep_bounded -f "${PROXY_ENGINE_PATTERN:-^(/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy|/Library/Application Support/AlwaysConnect-hysteria-client/bin/hysteria|/Library/PrivilegedHelperTools/AlwaysConnect-hysteria/bin/hysteria)( |$)}" || true)
        [ -n "$pids" ] && { PROCESSES_CONFIRMED=0; add_surviving "代理引擎(pid $pids)"; }
    elif [ "$child_rc" != 1 ]; then
        PROCESSES_CONFIRMED=0
        note_failed "检查残留子进程"
    fi
    if [ -n "$SURVIVING_PROCS" ]; then
        say "以下进程未能停止（可能重新装回防火墙规则）：$SURVIVING_PROCS"
        note_failed "未停止进程($SURVIVING_PROCS)"
    fi
    anchor_reloaded=0
    if capture_bounded "${CMD_TIMEOUT:-4}" pf-recheck "" pfctl -a "$ANCHOR" -s rules; then
        [ -n "$CAP_OUT" ] && anchor_reloaded=1
    else
        capture_err_bounded "${CMD_TIMEOUT:-4}" pf-recheck-err pfctl -a "$ANCHOR" -s rules || true
        case "$CAP_OUT" in
            *"Invalid argument"*|*"does not exist"*) ;;
            *) anchor_reloaded=1 ;;
        esac
    fi
    if [ "$anchor_reloaded" = 1 ] || [ "${ANCHOR_CONFIRMED:-0}" != 1 ] || [ "$PROCESSES_CONFIRMED" != 1 ]; then
        [ -e "$SUPPORT/guard.json" ] && { run rm -f "$SUPPORT/guard.json" || true; }
        if clear_our_anchor; then
            ANCHOR_CONFIRMED=1
            [ "$anchor_reloaded" = 1 ] && say "结束前检测到防火墙规则被重新装回，已再次清空"
        else
            ANCHOR_CONFIRMED=0
            note_failed "结束前复核清空防火墙规则"
            say "结束前再次清空防火墙规则仍未确认"
        fi
        run pfctl -a "$PROXY_ANCHOR" -F nat || true
        run pfctl -a "$PROXY_ANCHOR" -F rules || true
    fi
fi

# The background service back in place, idle: nothing is held any more,
# so it starts only when the App asks and exits again without it.
# Runs AFTER the final safety pass with bounded retries on transient bootout
# teardown errors so the service is never left unloaded (§153.1).
reload_background_service || true

# 6 verify
declare -F safe_echo >/dev/null 2>&1 || safe_echo() { echo "$*" || exec >/dev/null 2>&1; }
[ -n "${FAILED_STEPS:-}" ] && say "以下步骤未能完成或已超时：$FAILED_STEPS"
[ $DRY = 1 ] && { safe_echo "== dry-run done, nothing changed"; exit 0; }
if [ "$CLEANUP_ONLY" = 1 ]; then
    if [ "$PROCESSES_CONFIRMED" = 1 ] && [ "${ANCHOR_CONFIRMED:-0}" = 1 ] &&
       [ "${ROUTE_PENDING:-0}${SCOPED_PENDING:-0}${DIRECT_PENDING:-0}${PROXY_PENDING:-0}" = 0000 ]; then
        safe_echo "== AlwaysConnect 网络状态已清理，正在核对网页连通性。"
        exit 0
    fi
    if [ "$PROCESSES_CONFIRMED" = 0 ] && [ "${UNLOADED:-0}" = 1 ] && [ "${KEEP_UNLOADED:-0}" = 0 ]; then
        safe_echo "== 未能确认 AlwaysConnect 网络状态已清理：残留的后台服务未能停止，后台服务暂未重新登记，请重启电脑（本程序开机时不会封网）。"
    else
        safe_echo "== 未能确认 AlwaysConnect 网络状态已清理。"
    fi
    exit 1
fi
sleep 2
if webok; then
    if [ "$FROM_APP" = 0 ] && ! processes_absent app_pids; then PROCESSES_CONFIRMED=0; fi
    if [ "$PROCESSES_CONFIRMED" = 0 ]; then
        if [ "${UNLOADED:-0}" = 1 ] && [ "${KEEP_UNLOADED:-0}" = 0 ]; then
            safe_echo "== 网页可以打开，但没能确认 AlwaysConnect 已停止，后台服务暂未重新登记。请重启电脑，重启后后台服务会恢复正常（本程序开机时不会封网）。"
        else
            safe_echo "== 网页可以打开，但没能确认 AlwaysConnect 已停止。若再次断网，请重试恢复网络或重启电脑。"
        fi
        exit 1
    fi
    # Success also needs our anchor confirmed clear: a working page alone
    # does not prove our rules are gone (they may bite after a network change).
    if [ "${ANCHOR_CONFIRMED:-0}" = 1 ]; then
        if [ "${ROUTE_PENDING:-0}${SCOPED_PENDING:-0}${DIRECT_PENDING:-0}${PROXY_PENDING:-0}" != 0000 ]; then
            safe_echo "== 网页可以打开，但仍有路由未确认清除，已保留台账供重试。"
            exit 1
        fi
        def_now=""
        if declare -F capture_bounded >/dev/null 2>&1; then
            capture_bounded "${CMD_TIMEOUT:-4}" def-final "" route -n get default && def_now=$(printf '%s\n' "$CAP_OUT" | awk '/interface:/{print $2}')
        else
            def_now=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
        fi
        safe_echo "== 网络已恢复：默认路由 ${def_now}，网页可以打开。"
        exit 0
    fi
    safe_echo "== 网页可以打开，但没能确认 AlwaysConnect 的防火墙规则已清除：之后若断网，请重启电脑（本程序开机时不会封网）。"
    exit 1
fi
# Shared PF stays on (§55.7); give the user a next step instead.
if [ "${ANCHOR_CONFIRMED:-0}" = 1 ]; then
    safe_echo "== AlwaysConnect 的设置已清除，但网页仍打不开：请检查 Wi-Fi 或网线；仍不行就重启电脑（本程序开机时不会封网）。"
else
    safe_echo "== 没能确认 AlwaysConnect 的防火墙规则已清除，网页仍打不开：请重启电脑（本程序开机时不会封网）。"
fi
if [ "$PROCESSES_CONFIRMED" = 0 ] && [ "${UNLOADED:-0}" = 1 ] && [ "${KEEP_UNLOADED:-0}" = 0 ]; then
    safe_echo "   残留的后台服务或 App 未能停止，后台服务暂未重新登记；请重启电脑，重启后后台服务会恢复正常。"
fi
safe_echo "   系统和其他 VPN 的过滤规则保持不变。"
def_now=""
if declare -F capture_bounded >/dev/null 2>&1; then
    capture_bounded "${CMD_TIMEOUT:-4}" def-fail "" route -n get default && def_now=$(printf '%s\n' "$CAP_OUT" | awk '/interface:/{print $2}')
else
    def_now=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
fi
safe_echo "   当前默认路由：${def_now}"
exit 1
