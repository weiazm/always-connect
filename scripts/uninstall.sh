#!/bin/bash
# AlwaysConnect clean uninstall (DESIGN.md §三十一).
#
# Takes AlwaysConnect off this Mac and leaves nothing behind: the network
# back on direct, then every file the App, the background service and
# their scripts ever wrote. Cisco Secure Client is never touched.
#
#   1 wait for the App to quit (its normal quit ends the VPN and releases
#     the network); from a terminal, ask it to quit first
#   2 network back to direct: reset-network.sh (routes, DNS, pf anchor,
#     our pf enable reference, held state), the background service
#     unloaded and kept unloaded
#   3 system files: the LaunchDaemon, the background service, the bundled
#     openconnect copy, /Library/Application Support/AlwaysConnect
#     (held state, session cookie, relay key, verified gateway cache,
#     network incident snapshots, event history, and journals), its logs
#   4 the user's files: logs, caches, the Desktop reset copy; settings
#     (both preference domains) unless --keep-settings; the keychain
#     password unless --keep-password (from the App, the App has already
#     dealt with the keychain itself)
#   5 the App itself: the running bundle and /Applications/AlwaysConnect.app,
#     each only when its bundle identifier is ours
#
# Runs from a root-only copy in /private/var/root, so removing the App bundle
# (where this file lives) cannot cut it short; the copy removes itself.
#
# Usage:
#   sudo bash /Applications/AlwaysConnect.app/Contents/Resources/uninstall.sh
#                 [--keep-settings] [--keep-password]
#   uninstall.sh --dry-run          list what would go, change nothing
#   uninstall.sh --from-app --user NAME --app-pid PID --app PATH [--keep-settings]
#                 the App's "卸载" button (behind the administrator password
#                 dialog): returns at once, finishes after the App has quit
set -u

LABEL=com.alwaysconnect.app.helper
BUNDLE_ID=com.alwaysconnect.app
KEYCHAIN_SERVICE=com.alwaysconnect.app
ANCHOR=com.apple/300.AlwaysConnect

ORIG=("$@")
FROM_APP=0 FINISH=0 DRY=0 KEEP_SETTINGS=0 KEEP_PASSWORD=0
TARGET_USER="" APP_PID="" APP_PATH="" STAGE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --from-app) FROM_APP=1;;
        --finish) FINISH=1;;
        --dry-run) DRY=1;;
        --keep-settings) KEEP_SETTINGS=1;;
        --keep-password) KEEP_PASSWORD=1;;
        --user) TARGET_USER=${2:-}; shift;;
        --app-pid) APP_PID=${2:-}; shift;;
        --app) APP_PATH=${2:-}; shift;;
        --stage) STAGE=${2:-}; shift;;
        -h|--help) sed -n '2,36p' "$0"; exit 0;;
        *) echo "unknown option: $1" >&2; exit 2;;
    esac
    shift
done

# Test seam (scripts/uninstall-test.sh): every system path under $R, the
# user's home from ALWAYSCONNECT_UNINSTALL_HOME, and commands that would
# touch the real Mac (launchctl, pfctl, defaults, security, the network
# reset) written to $R/commands.log instead of run.
# Root never honors test-seam environment variables (R4-C1, §153.5).
R=""
TESTING=0
if [ "$(id -u)" != 0 ] && [ -n "${ALWAYSCONNECT_UNINSTALL_ROOT:-}" ]; then
    R=$ALWAYSCONNECT_UNINSTALL_ROOT
    TESTING=1
fi

if [ $TESTING = 0 ] && [ $DRY = 0 ] && [ "$(id -u)" != 0 ]; then
    echo "需要管理员权限，请输入这台电脑的开机密码："
    exec sudo /bin/bash "$0" ${ORIG[@]+"${ORIG[@]}"}
fi

say() { echo "• $*"; }
# Root never reads an untrusted timeout env var; non-root tests only accept
# plain digits 1..30 (never raw arithmetic expansion, §145.4).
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
    dir=$(/usr/bin/mktemp -d "$base/alwaysconnect-uninst.XXXXXX" 2>/dev/null) || return 1
    /bin/chmod 700 "$dir" 2>/dev/null || { /bin/rm -rf "$dir" 2>/dev/null || true; return 1; }
    if [ ! -d "$dir" ] || [ -L "$dir" ] ||
       [ "$(/usr/bin/stat -f '%u' "$dir" 2>/dev/null)" != "$want_uid" ] ||
       [ "$(/usr/bin/stat -f '%Lp' "$dir" 2>/dev/null)" != "700" ]; then
        /bin/rm -rf "$dir" 2>/dev/null || true
        return 1
    fi
    printf '%s\n' "$$" > "$dir/owner.pid" 2>/dev/null || true
    printf '%s\n' "$dir"
}
UNINST_TMP=""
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
#     (CMD_TIMEOUT=4 => <= 5 s; reset-network call limit=25 => <= 26 s).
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
    if [ -n "${UNINST_TMP:-}" ]; then
        local out_file="$UNINST_TMP/$tag.out" in_file="$UNINST_TMP/$tag.in"
        local pid rc=0 fast=0 waited=0 max_ticks=$(( limit * 10 )) start=$SECONDS wall_limit=$(( limit + 1 ))
        : > "$out_file" 2>/dev/null || {
            UNINST_TMP=""
            capture_bounded "$limit" "$tag" "$stdin_body" "$@"
            return $?
        }
        if [ -n "$stdin_body" ]; then
            printf '%s' "$stdin_body" > "$in_file" 2>/dev/null || {
                UNINST_TMP=""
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
    if [ -n "${UNINST_TMP:-}" ]; then
        local err_file="$UNINST_TMP/$tag.err"
        local pid rc=0 fast=0 waited=0 max_ticks=$(( limit * 10 )) start=$SECONDS wall_limit=$(( limit + 1 ))
        : > "$err_file" 2>/dev/null || {
            UNINST_TMP=""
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
# A command that changes the Mac outside our own files (bounded so a hung
# system tool never stalls uninstall or skips PF cleanup, §145.4).
sys() {
    if [ $TESTING = 1 ]; then echo "$*" >> "$R/commands.log"; return 0; fi
    if [ $DRY = 1 ]; then echo "  [dry-run] $*"; return 0; fi
    run_bounded "$CMD_TIMEOUT" "$@"
}

# The person whose files and keychain are cleaned: the App passes its
# user; from a terminal it is whoever ran sudo, else the console user.
# Only TARGET_USER is needed before staging (for --user forwarding); resolving
# TARGET_UID and USER_HOME (id/dscl subshells) is deferred until after staging.
[ -n "$TARGET_USER" ] || TARGET_USER=${SUDO_USER:-}
[ -n "$TARGET_USER" ] || TARGET_USER=$(stat -f %Su /dev/console 2>/dev/null || true)
[ "$TARGET_USER" = root ] && TARGET_USER=""
TARGET_UID="" USER_HOME=""

as_user() {
    if [ $TESTING = 1 ]; then echo "as-user $*" >> "$R/commands.log"; return 0; fi
    if [ $DRY = 1 ]; then echo "  [dry-run] (as $TARGET_USER) $*"; return 0; fi
    [ -n "$TARGET_UID" ] || return 1
    run_bounded "$CMD_TIMEOUT" launchctl asuser "$TARGET_UID" sudo -u "$TARGET_USER" "$@"
}

# Only ever a path of ours: the name says AlwaysConnect.
remove() {
    local p=$1
    [ -e "$p" ] || [ -L "$p" ] || return 0
    case "$(basename "$p")" in
        *[Aa]lways[Cc]onnect*) ;;
        *) say "skip $p (not ours by name)"; return 0;;
    esac
    say "remove $p"
    if [ $DRY = 1 ]; then echo "  [dry-run] rm -rf $p"; else rm -rf "$p"; fi
}

# An App bundle, only when it really is AlwaysConnect.
remove_app() {
    local p=${1%/}
    case "$p" in *.app) ;; *) return 0;; esac
    [ -d "$p" ] || return 0
    local id=""
    if [ "$TESTING" = 0 ] && [ "$DRY" = 0 ]; then
        if capture_bounded "$CMD_TIMEOUT" plutil "" plutil -extract CFBundleIdentifier raw -o - "$p/Contents/Info.plist"; then
            id=$CAP_OUT
        fi
    else
        id=$(plutil -extract CFBundleIdentifier raw -o - "$p/Contents/Info.plist" 2>/dev/null || true)
    fi
    if [ "$id" != "$BUNDLE_ID" ]; then
        say "keep $p (bundle id ${id:-unknown}, not ours)"
        return 0
    fi
    say "remove the App $p"
    if [ $DRY = 1 ]; then echo "  [dry-run] rm -rf $p"; else rm -rf "$p"; fi
}

# ---- stage: run from a root-only copy outside the App bundle
if [ $FINISH = 0 ] && [ $DRY = 0 ]; then
    STAGE_UID=""
    BASE=/private/tmp
    if [ $TESTING = 0 ]; then
        STAGE_UID=$(id -u)
        [ "$STAGE_UID" = 0 ] && BASE=/private/var/root
    else
        BASE="$R/tmp" && mkdir -p "$BASE"
    fi
    STAGE=$(/usr/bin/mktemp -d "$BASE/alwaysconnect-uninstall.XXXXXX") || { echo "== 卸载没有开始：无法创建临时目录"; exit 1; }
    /bin/chmod 700 "$STAGE"
    if [ $TESTING = 0 ] && { [ -L "$STAGE" ] || [ "$(/usr/bin/stat -f '%u' "$STAGE" 2>/dev/null)" != "$STAGE_UID" ] || [ "$(/usr/bin/stat -f '%Lp' "$STAGE" 2>/dev/null)" != "700" ]; }; then
        /bin/rm -rf "$STAGE" 2>/dev/null || true
        echo "== 卸载没有开始：临时目录权限核验失败"
        exit 1
    fi
    cp "$0" "$STAGE/uninstall.sh"
    HERE=$(cd "$(dirname "$0")" && pwd)
    [ -f "$HERE/reset-network.sh" ] && cp "$HERE/reset-network.sh" "$STAGE/reset-network.sh"
    ARGS=(--finish --stage "$STAGE")
    [ -n "$TARGET_USER" ] && ARGS+=(--user "$TARGET_USER")
    [ -n "$APP_PID" ] && ARGS+=(--app-pid "$APP_PID")
    [ -n "$APP_PATH" ] && ARGS+=(--app "$APP_PATH")
    [ $FROM_APP = 1 ] && ARGS+=(--from-app)
    [ $KEEP_SETTINGS = 1 ] && ARGS+=(--keep-settings)
    [ $KEEP_PASSWORD = 1 ] && ARGS+=(--keep-password)
    if [ $FROM_APP = 1 ]; then
        # Detached: the App is still running and quits once we return.
        /bin/bash "$STAGE/uninstall.sh" ${ARGS[@]+"${ARGS[@]}"} </dev/null >/dev/null 2>&1 &
        echo "== 卸载已开始：AlwaysConnect 退出后几秒内完成。"
        exit 0
    fi
    exec /bin/bash "$STAGE/uninstall.sh" ${ARGS[@]+"${ARGS[@]}"}
fi

MY_UID=$(id -u)
# A run that ends before its last line must never look like a finished
# uninstall, whatever status Bash hands to the EXIT trap.
DONE=0
on_uninstall_exit() {
    local rc=$?
    [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1
    trap '' HUP INT TERM
    [ -n "${UNINST_TMP:-}" ] && /bin/rm -rf "$UNINST_TMP" 2>/dev/null || true
    case "${STAGE:-}" in */alwaysconnect-uninstall.*) /bin/rm -rf "$STAGE" 2>/dev/null || true ;; esac
    trap - HUP INT TERM EXIT
    exit "$rc"
}
if [ "$DRY" = 0 ]; then
    trap on_uninstall_exit EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
fi
if [ "$DRY" = 0 ] && [ "$TESTING" = 0 ] && [ "$FINISH" = 1 ]; then
    UNINST_TMP=$(make_private_tmp || true)
fi
if [ $TESTING = 1 ]; then
    USER_HOME=${ALWAYSCONNECT_UNINSTALL_HOME:-}
elif [ -n "$TARGET_USER" ]; then
    TARGET_UID=$(id -u "$TARGET_USER" 2>/dev/null || true)
    USER_HOME=$(dscl . -read "/Users/$TARGET_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')
fi

echo "== AlwaysConnect 卸载 $( [ $DRY = 1 ] && echo '(dry-run)')"

# ---- 1 the App quits first: its own quit ends the VPN and the session
if [ -n "$APP_PID" ]; then
    for _ in $(seq 1 60); do kill -0 "$APP_PID" 2>/dev/null || break; sleep 1; done
    if kill -0 "$APP_PID" 2>/dev/null; then
        say "the App did not quit within 60 s: stop it"
        [ $DRY = 1 ] || kill -9 "$APP_PID" 2>/dev/null || true
    fi
elif [ $TESTING = 0 ] && run_bounded "$CMD_TIMEOUT" pgrep -x AlwaysConnect; then
    say "ask AlwaysConnect to quit (VPN off, direct network)"
    as_user osascript -e "tell application id \"$BUNDLE_ID\" to quit" || true
    if [ $DRY = 0 ]; then
        for _ in $(seq 1 30); do run_bounded "$CMD_TIMEOUT" pgrep -x AlwaysConnect || break; sleep 1; done
    fi
fi

# ---- 2 network back to direct, the background service kept unloaded
FALLBACK_LABEL=com.alwaysconnect.app.network-fallback
sys launchctl bootout "system/$FALLBACK_LABEL"
NET_OK=1
RESET="${STAGE:+$STAGE/reset-network.sh}"
[ -n "$RESET" ] && [ -f "$RESET" ] || RESET="$(cd "$(dirname "$0")" && pwd)/reset-network.sh"
if [ $TESTING = 1 ] && [ -f "$RESET" ]; then
    echo "reset-network --keep-unloaded" >> "$R/commands.log"
elif [ -f "$RESET" ]; then
    say "restore the direct network"
    if [ $DRY = 1 ]; then
        /bin/bash "$RESET" --dry-run --keep-unloaded | sed 's/^/  /'
    else
        reset_rc=0
        capture_bounded 25 reset "" /bin/bash "$RESET" --keep-unloaded || reset_rc=$?
        [ -n "$CAP_OUT" ] && printf '%s\n' "$CAP_OUT" | sed 's/^/  /'
        [ "$reset_rc" = 0 ] || { NET_OK=0; note_failed "网络恢复脚本"; }
    fi
else
    say "reset-network.sh not found: clean up our pf and proxy DNS state"
    sys pfctl -a "$ANCHOR" -F all || sys pfctl -a "$ANCHOR" -F rules || { NET_OK=0; note_failed "清空防火墙规则"; }
    sys pfctl -a com.apple/301.AlwaysConnectProxy -F nat || note_failed "清空旧代理 NAT 规则"
    sys pfctl -a com.apple/301.AlwaysConnectProxy -F rules || note_failed "清空旧代理过滤规则"
    PF_CUR_BOOT=$(/usr/sbin/sysctl -n kern.bootsessionuuid 2>/dev/null || true)
    for TOKEN_FILE in "$R/Library/Application Support/AlwaysConnect/proxy-pf-token" \
                      "$R/Library/Application Support/AlwaysConnect/pf-release-token"; do
        if [ -f "$TOKEN_FILE" ] && [ ! -L "$TOKEN_FILE" ]; then
            PF_TOK=""; PF_TOK_META=""; PF_TOK_USE=1
            { IFS= read -r PF_TOK || true; IFS= read -r PF_TOK_META || true; } < "$TOKEN_FILE"
            case "$PF_TOK_META" in
                boot=*) [ -n "$PF_CUR_BOOT" ] && [ "${PF_TOK_META#boot=}" = "$PF_CUR_BOOT" ] || PF_TOK_USE=0 ;;
            esac
            if [ "$PF_TOK_USE" = 1 ]; then
                case "$PF_TOK" in
                    ''|*[!0-9]*) ;;
                    *) sys pfctl -X "$PF_TOK" || { NET_OK=0; note_failed "归还防火墙引用"; } ;;
                esac
            fi
        fi
    done
    # The proxy-only DNS entry (DESIGN.md §69.20).
    if [ $TESTING = 1 ] || [ $DRY = 1 ]; then sys scutil remove State:/Network/Service/AlwaysConnect-Proxy/DNS
    else
        capture_bounded "$CMD_TIMEOUT" sc-proxy "$(printf 'open\nremove State:/Network/Service/AlwaysConnect-Proxy/DNS\nclose\n')" scutil || note_failed "删除代理 DNS 项"
    fi
fi

# Never delete the App or recovery tools while our PF anchor is still blocking
# (DESIGN §145.4: avoid leaving the user with "App gone, network still blocked").
PF_CLEAR=1
if [ $TESTING = 0 ] && [ $DRY = 0 ]; then
    check_pf_clear() {
        if capture_bounded "$CMD_TIMEOUT" pf-chk "" pfctl -a "$ANCHOR" -s rules; then
            [ -z "$CAP_OUT" ]
            return $?
        fi
        # Missing/empty anchor on macOS reports "does not exist" / "Invalid argument".
        capture_err_bounded "$CMD_TIMEOUT" pf-chk-err pfctl -a "$ANCHOR" -s rules || true
        case "$CAP_OUT" in *"Invalid argument"*|*"does not exist"*) return 0;; esac
        return 1
    }
    if ! check_pf_clear; then
        sys pfctl -a "$ANCHOR" -F all || sys pfctl -a "$ANCHOR" -F rules || true
        if ! check_pf_clear; then
            PF_CLEAR=0
            NET_OK=0
            note_failed "确认防火墙规则已清空"
        fi
    fi
fi
sys launchctl bootout "system/$LABEL" || note_failed "停止后台服务"
# A service swap left loaded by an update (dev-helper.sh, DESIGN §69.15).
sys launchctl bootout "system/com.alwaysconnect.app.service-swap" || true

if [ "$PF_CLEAR" = 0 ]; then
    [ -n "$FAILED_STEPS" ] && say "以下步骤未能完成或已超时：$FAILED_STEPS"
    echo "== 未能确认防火墙拦截规则已清除，已停止删除 App 和桌面恢复工具，避免留下断网状态；请先恢复网络或重启电脑后再卸载。"
    case "$STAGE" in */alwaysconnect-uninstall.*) rm -rf "$STAGE";; esac
    exit 1
fi

# ---- 3 system files
remove "$R/Library/LaunchDaemons/$LABEL.plist"
remove "$R/Library/LaunchDaemons/$FALLBACK_LABEL.plist"
remove "$R/Library/PrivilegedHelperTools/$LABEL"
# Includes the signed tunnel gate and its root-private controller socket.
remove "$R/Library/PrivilegedHelperTools/AlwaysConnect-openconnect"
# Bundled minimal sing-box proxy engine and legacy Hysteria2 directories (spec/sing-box-proxy.md §6–§7).
remove "$R/Library/Application Support/AlwaysConnect-proxy-engine"
remove "$R/Library/PrivilegedHelperTools/AlwaysConnect-hysteria"
remove "$R/Library/Application Support/AlwaysConnect-hysteria-client"
remove "$R/Library/Application Support/AlwaysConnect-hysteria"
remove "$R/Library/Application Support/AlwaysConnect-test-env"
remove "$R/Library/Application Support/AlwaysConnect"
remove "$R/Library/Logs/AlwaysConnect"
# Clean any leftover private temp directories of earlier runs that were cut
# short (§145.4, §168): uninstall/reset scratch, the uninstaller's staged copy
# and the App snapshots of RootBootstrap.swift (tens of MB each). Never a
# symlink, never another user's, never one whose owner is alive or unknown.
STALE_PS=""
temp_dir_in_use() {
    # Our own process and its children are not "in use"; the shells that
    # started us (sudo runs two of them) carry our script name but use no
    # directory of ours. A command line naming the directory always counts,
    # and any running RootBootstrap keeps every snapshot: its text names the
    # template before the directory's own name shows up anywhere.
    local live=""
    live=$(printf '%s\n' "$STALE_PS" | /usr/bin/awk -v self="$$" -v name="$1" '
        { parent[$1] = $2; line[$1] = $0
          script[$1] = ($3 ~ /(^|\/)(ba)?sh$/ || $3 ~ /(^|\/)sudo$/) && $4 != "-c" && $4 != "-n" }
        END {
            for (p = self; p > 1 && !(p in above); p = parent[p]) above[p] = 1
            for (pid in line) {
                own = 0; hops = 0
                for (p = pid; p > 1 && hops < 64; p = parent[p]) { if (p == self) { own = 1; break } hops++ }
                if (own) continue
                hit = index(line[pid], name) > 0
                if (name ~ /^alwaysconnect-root\./) hit = hit || index(line[pid], "alwaysconnect-root.") > 0
                else if (script[pid] && !(pid in above)) {
                    # ps escapes the Chinese part of the Desktop copy under LANG=C.
                    if (name ~ /^alwaysconnect-reset\./) hit = hit || line[pid] ~ /reset-network\.sh|AlwaysConnect [^\/]*\.command/
                    else hit = hit || line[pid] ~ /uninstall\.sh/
                }
                if (hit) { print pid; exit }
            }
        }' 2>/dev/null) || return 0
    [ -n "$live" ]
}
temp_dir_safe_to_remove() {
    local dir=$1 base_name="" owner_pid=""
    [ -d "$dir" ] && [ ! -L "$dir" ] || return 1
    [ "$dir" != "${UNINST_TMP:-}" ] && [ "$dir" != "${STAGE:-}" ] || return 1
    [ "$(/usr/bin/stat -f '%u' "$dir" 2>/dev/null)" = "$MY_UID" ] || return 1
    if [ -e "$dir/owner.pid" ] || [ -L "$dir/owner.pid" ]; then
        [ -f "$dir/owner.pid" ] && [ ! -L "$dir/owner.pid" ] || return 1
        IFS= read -r owner_pid < "$dir/owner.pid" 2>/dev/null || return 1
        case "$owner_pid" in ''|0|*[!0-9]*) return 1 ;; esac
        if kill -0 "$owner_pid" 2>/dev/null; then
            return 1
        fi
        [ -x /bin/ps ] || return 1
        if /bin/ps -p "$owner_pid" -o pid= >/dev/null 2>&1; then
            return 1
        fi
        return 0
    fi
    # No owner.pid (older version, a staged copy, or mid-creation): the
    # process table has to show that nobody uses it.
    [ -n "$STALE_PS" ] || return 1
    base_name=$(basename "$dir")
    case "$base_name" in
        alwaysconnect-reset.*|alwaysconnect-uninst.*) ;;
        alwaysconnect-uninstall.*|alwaysconnect-root.*)
            [ "$(/usr/bin/stat -f '%Lp' "$dir" 2>/dev/null)" = 700 ] || return 1 ;;
        *) return 1 ;;
    esac
    ! temp_dir_in_use "$base_name"
}
if [ $TESTING = 1 ]; then
    TEMP_BASES=("$R/tmp")
else
    TEMP_BASES=(/private/var/root /private/tmp)
fi
STALE_DIRS=()
for tb in ${TEMP_BASES[@]+"${TEMP_BASES[@]}"}; do
    [ -d "$tb" ] && [ ! -L "$tb" ] || continue
    for stale_tmp in "$tb"/alwaysconnect-uninst.* "$tb"/alwaysconnect-reset.* \
                     "$tb"/alwaysconnect-uninstall.* "$tb"/alwaysconnect-root.*; do
        [ -d "$stale_tmp" ] && [ ! -L "$stale_tmp" ] && STALE_DIRS+=("$stale_tmp")
    done
done
# List the directories first and the processes second: whoever made a listed
# directory was started before this snapshot, so a live owner is always seen.
if [ -n "${STALE_DIRS[0]:-}" ]; then
    # A list cut off by the time limit is not kept: no list, nothing removed.
    IFS= read -r -d '' -t "$CMD_TIMEOUT" STALE_PS < <(/bin/ps -axwwo pid=,ppid=,command= 2>/dev/null) || true
fi
for stale_tmp in ${STALE_DIRS[@]+"${STALE_DIRS[@]}"}; do
    temp_dir_safe_to_remove "$stale_tmp" || continue
    say "remove $stale_tmp"
    if [ $DRY = 1 ]; then echo "  [dry-run] rm -rf $stale_tmp"; else /bin/rm -rf "$stale_tmp"; fi
done

# ---- 4 the user's files
if [ -n "$USER_HOME" ] && [ -d "$USER_HOME" ]; then
    L="$USER_HOME/Library"
    remove "$L/Logs/AlwaysConnect"
    remove "$L/Application Support/AlwaysConnect"  # includes site lists, control, test snapshots, event history and settings backup
    remove "$L/Caches/$BUNDLE_ID"
    remove "$L/HTTPStorages/$BUNDLE_ID"
    remove "$L/HTTPStorages/$BUNDLE_ID.binarycookies"
    remove "$L/WebKit/$BUNDLE_ID"
    remove "$L/Saved Application State/$BUNDLE_ID.savedState"
    # Left by the offscreen UI renderer of development builds.
    remove "$L/Preferences/group.com.alwaysconnect.render.plist"
    # The Desktop copy of the network reset, only if it is ours.
    DESK="$USER_HOME/Desktop/AlwaysConnect 恢复网络.command"
    if [ -f "$DESK" ] && grep -q "AlwaysConnect emergency network reset" "$DESK" 2>/dev/null; then
        remove "$DESK"
    fi
    # An interrupted atomic refresh may leave its owned temporary file.
    # Never remove a same-prefix personal file or follow a symlink.
    for DESK_PENDING in "$USER_HOME"/Desktop/.alwaysconnect-recovery.*; do
        if [ -f "$DESK_PENDING" ] && [ ! -L "$DESK_PENDING" ] && {
            grep -q "AlwaysConnect emergency network reset" "$DESK_PENDING" 2>/dev/null || {
                [ ! -s "$DESK_PENDING" ] &&
                [ "$(stat -f %u "$DESK_PENDING" 2>/dev/null)" = "${TARGET_UID:-$(stat -f %u "$USER_HOME" 2>/dev/null)}" ]
            }
        }; then
            remove "$DESK_PENDING"
        fi
    done
    if [ $KEEP_SETTINGS = 1 ]; then
        say "keep settings (servers, split list, preferences)"
    else
        # Through cfprefsd first, so no cached copy is written back.
        as_user defaults delete "$BUNDLE_ID" || true
        as_user defaults delete "group.$BUNDLE_ID" || true
        remove "$L/Preferences/$BUNDLE_ID.plist"
        remove "$L/Preferences/group.$BUNDLE_ID.plist"
        remove "$L/Group Containers/group.$BUNDLE_ID"
        remove "$L/Containers/$BUNDLE_ID"
    fi
    if [ $KEEP_PASSWORD = 1 ] || [ $FROM_APP = 1 ]; then
        [ $FROM_APP = 1 ] || say "keep the password in the keychain"
    else
        say "remove the password from the keychain"
        for _ in $(seq 1 20); do
            as_user security delete-generic-password -s "$KEYCHAIN_SERVICE" || break
            [ $TESTING = 1 ] || [ $DRY = 1 ] && break
        done
    fi
    # Privacy permissions given to the App (accessibility for the hotkey).
    as_user tccutil reset All "$BUNDLE_ID" || true
else
    say "no user home found: the user's files were not cleaned"
fi

# ---- 5 the App itself
[ -n "$APP_PATH" ] && remove_app "$APP_PATH"
[ "${APP_PATH%/}" = "$R/Applications/AlwaysConnect.app" ] || remove_app "$R/Applications/AlwaysConnect.app"

if [ $DRY = 1 ]; then
    echo "== dry-run done, nothing changed"
    exit 0
fi
[ -n "$FAILED_STEPS" ] && say "以下步骤未能完成或已超时：$FAILED_STEPS"
if [ $NET_OK = 1 ]; then
    MSG="AlwaysConnect 已卸载，网络已恢复直连。"
else
    MSG="AlwaysConnect 已卸载；网页仍打不开，请检查 Wi-Fi 或网线，或重启电脑。"
fi
echo "== $MSG"
if [ $FROM_APP = 1 ]; then
    as_user osascript -e "display notification \"$MSG\" with title \"AlwaysConnect\"" || true
fi
# The staged copy goes last (bash already holds this file open).
case "$STAGE" in */alwaysconnect-uninstall.*) rm -rf "$STAGE";; esac
DONE=1
exit 0
