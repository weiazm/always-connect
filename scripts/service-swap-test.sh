#!/bin/bash
# dev-helper.sh's service swap (DESIGN.md §69.12) with a stub launchctl:
# the real failure on 2026-11-26 was a bootout that returned while the
# old service still ran for 2 s, a bootstrap refused with "Operation
# already in progress", and no service left at all.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
FAILS=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILS=$((FAILS + 1)); fi; }

SUPPORT=/nonexistent LOGDIR=/nonexistent BIN=/nonexistent
FUNCS=$(sed -n '/^# >>> service-swap/,/^# <<< service-swap/p' "$ROOT/scripts/dev-helper.sh")
[ -n "$FUNCS" ] || { echo "FAIL service-swap block not found"; exit 1; }

# The stub: `print` succeeds while the old service lingers (counted in
# polls); `bootstrap` fails while it lingers or for $REFUSE more tries.
run() {
    LINGER=$1 REFUSE=$2 CALLS="" LOADED=0
    LABEL=com.alwaysconnect.app.helper PLIST=/tmp/none.plist
    sleep() { :; }
    launchctl() {
        CALLS="$CALLS $1"
        case $1 in
            bootout) return 0 ;;
            print) if [ "$LINGER" -gt 0 ]; then LINGER=$((LINGER - 1)); return 0; fi; [ "$LOADED" = 1 ] ;;
            bootstrap)
                if [ "$LINGER" -gt 0 ] || [ "$REFUSE" -gt 0 ]; then
                    REFUSE=$((REFUSE > 0 ? REFUSE - 1 : 0)); echo "Bootstrap failed: 37" >&2; return 37
                fi
                LOADED=1 ;;
        esac
    }
    eval "$FUNCS"
    stop_service 2>/dev/null
    start_service 2>/dev/null
    STATUS=$?
}

run 4 0
check "waits for the old service to go before loading the new one" '[ "$STATUS" = 0 ] && [ "$LOADED" = 1 ]'
check "polled until it was gone" '[ "$(echo "$CALLS" | grep -o print | wc -l | tr -d " ")" = 5 ]'
check "one bootstrap when the old one is gone" '[ "$(echo "$CALLS" | grep -o bootstrap | wc -l | tr -d " ")" = 1 ]'

run 0 3
check "a refused bootstrap is retried" '[ "$STATUS" = 0 ] && [ "$LOADED" = 1 ]'
check "retried exactly until it took" '[ "$(echo "$CALLS" | grep -o bootstrap | wc -l | tr -d " ")" = 4 ]'

run 0 50
check "gives up after ten tries and reports the failure" '[ "$STATUS" != 0 ] && [ "$(echo "$CALLS" | grep -o bootstrap | wc -l | tr -d " ")" = 10 ]'

run 100 0
check "a service that never leaves stops the wait after 30 polls" '[ "$(echo "$CALLS" | grep -o print | wc -l | tr -d " ")" -ge 30 ]'

# F-31: when macOS Login Items / launchd has disabled the daemon, start_service
# must fail immediately with a clear marker instead of retrying bootstrap 10 times.
DISABLED_LOG=$(mktemp)
DISABLED_ERR=""
LABEL=com.alwaysconnect.app.helper PLIST=/tmp/none.plist
sleep() { :; }
launchctl() {
    echo "$1" >> "$DISABLED_LOG"
    case $1 in
        print-disabled) printf '\tdisabled services = {\n\t\t"%s" => disabled\n\t}\n' "$LABEL"; return 0 ;;
        bootstrap) echo "Bootstrap failed: 125" >&2; return 125 ;;
    esac
}
eval "$FUNCS"
DISABLED_ERR=$(start_service 2>&1); STATUS=$?
check "disabled service fails immediately without bootstrap retries" '[ "$STATUS" != 0 ] && [ "$(grep -c "^bootstrap$" "$DISABLED_LOG" || true)" = 0 ]'
check "disabled service reports the login-items marker" 'printf "%s" "$DISABLED_ERR" | grep -q "SERVICE_DISABLED_IN_LOGIN_ITEMS"'
rm -f "$DISABLED_LOG"

# §69.15: started by the service, the install leaves the swap to a job
# of its own (launchd ends everything a service started when it exits).
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
LABEL=com.alwaysconnect.app.helper PLIST=/tmp/none.plist
BIN=/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper
SUPPORT=$WORK LOGDIR=$WORK/logs
CHAIN=""
ps() {  # ps -o ppid=|command= -p PID, from CHAIN "pid:ppid:command;..."
    local field=$2 pid=$4 entry
    IFS=';' read -ra entries <<< "$CHAIN"
    for entry in ${entries[@]+"${entries[@]}"}; do
        IFS=':' read -r p pp cmd <<< "$entry"
        [ "$p" = "$pid" ] || continue
        [ "$field" = "ppid=" ] && echo "$pp" || echo "$cmd"
        return 0
    done
    return 1
}
eval "$FUNCS"
CHAIN="$$:300:/bin/bash script;300:200:/bin/bash -c bootstrap;200:1:$BIN daemon"
check "an install started by the service knows it" 'inside_service'
CHAIN="$$:300:/bin/bash script;300:250:/usr/libexec/security_authtrampoline;250:1:/sbin/launchd"
check "an install from the password dialog does not" '! inside_service'
CHAIN="$$:300:/bin/bash script;300:200:$BIN-other daemon;200:1:/sbin/launchd"
check "a look-alike program name does not count" '! inside_service'

CALLS="" LOADED_JOB=""
chown() { :; }
launchctl() { CALLS="$CALLS $1"; [ "$1" = bootstrap ] && LOADED_JOB=$3; return 0; }
start_swap_job
check "the swap job is loaded from its root-private plist" '[ "$LOADED_JOB" = "$WORK/service-swap.plist" ]'
check "the job runs a root-private copy with the swap command" \
    '[ "$(plutil -extract ProgramArguments.1 raw -o - "$WORK/service-swap.plist")" = "$WORK/service-swap.sh" ] && [ "$(plutil -extract ProgramArguments.2 raw -o - "$WORK/service-swap.plist")" = swap ]'
check "the job starts at once and is not kept alive" \
    '[ "$(plutil -extract RunAtLoad raw -o - "$WORK/service-swap.plist")" = true ] && ! plutil -extract KeepAlive raw -o - "$WORK/service-swap.plist" >/dev/null 2>&1'
check "the copy is the script itself, owner-only" '[ -f "$WORK/service-swap.sh" ] && [ "$(stat -f %Lp "$WORK/service-swap.sh")" = 700 ]'

# The job's own work: old service out, new one in, then started.
LINGER=2 REFUSE=0 CALLS="" LOADED=0
sleep() { :; }
pkill() { :; }
launchctl() {
    CALLS="$CALLS $1"
    case $1 in
        bootout) return 0 ;;
        print) if [ "$LINGER" -gt 0 ]; then LINGER=$((LINGER - 1)); return 0; fi; [ "$LOADED" = 1 ] ;;
        bootstrap) LOADED=1 ;;
        kickstart) return 0 ;;
    esac
}
swap_service 2>/dev/null
check "the swap stops the old service, loads the new and starts it" '[ "$LOADED" = 1 ] && [ "$CALLS" = " bootout print print print bootstrap kickstart" ]'
check "the swap leaves an owner-only marker for the old and new service" \
    '[ "$(stat -f %Lp "$WORK/service-update.pending")" = 600 ]'

# Atomic install-components checks: missing proxy-engine must fail BEFORE touching
# existing files or legacy directories; mid-install or deferred-swap failure
# (bootstrap OR kickstart) must restore the old working service and keep legacy
# directories; only verified startup removes rollback and legacy dirs.
INSTALL_FUNCS=$(sed -n '/^# >>> install-components/,/^# <<< install-components/p' "$ROOT/scripts/dev-helper.sh")
[ -n "$INSTALL_FUNCS" ] || { echo "FAIL install-components block not found"; exit 1; }

# Helper that constructs a fresh sandboxed installation tree + independent driver
# script embedding the real service-swap & install-components blocks from dev-helper.sh.
# This lets us test from_service=1 deferred swap by spawning a genuinely separate
# /bin/bash process on the copied $SWAP_SCRIPT with zero parent rollback variables.
setup_install_fixture() {
    local base="$1"
    local with_old_eng="${2:-1}"
    rm -rf "$base"
    mkdir -p "$base/app/Contents/Library/LaunchDaemons" \
             "$base/app/Contents/Resources/openconnect/bin" \
             "$base/app/Contents/Resources/proxy-engine/bin" \
             "$base/installed/PrivilegedHelperTools" \
             "$base/installed/LaunchDaemons" \
             "$base/installed/ApplicationSupport/AlwaysConnect" \
             "$base/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin" \
             "$base/installed/PrivilegedHelperTools/AlwaysConnect-hysteria/bin" \
             "$base/installed/ApplicationSupport/AlwaysConnect-hysteria/run1" \
             "$base/installed/PrivilegedHelperTools/AlwaysConnect-openconnect/bin" \
             "$base/installed/Logs" \
             "$base/state"
    chmod 700 "$base/installed/ApplicationSupport/AlwaysConnect" "$base/installed/Logs"

    cat > "$base/app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>0.8.0</string></dict></plist>
PLIST
    printf 'new-helper' > "$base/app/Contents/Library/LaunchDaemons/AlwaysConnectHelper"
    chmod 755 "$base/app/Contents/Library/LaunchDaemons/AlwaysConnectHelper"
    printf 'new-oc' > "$base/app/Contents/Resources/openconnect/bin/openconnect"
    printf 'new-gate' > "$base/app/Contents/Resources/openconnect/bin/alwaysconnect-gate"
    printf 'new-proxy' > "$base/app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy"
    chmod 755 "$base/app/Contents/Resources/openconnect/bin/openconnect" \
              "$base/app/Contents/Resources/openconnect/bin/alwaysconnect-gate" \
              "$base/app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy"

    printf 'old-helper' > "$base/installed/PrivilegedHelperTools/$LABEL"
    printf 'old-oc' > "$base/installed/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect"
    if [ "$with_old_eng" = 1 ]; then
        mkdir -p "$base/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin"
        printf 'old-proxy' > "$base/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy"
        printf '0.7.99\n' > "$base/installed/ApplicationSupport/AlwaysConnect/installed-version"
    fi
    printf 'old-hy' > "$base/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin/hysteria"
    printf 'old-plist' > "$base/installed/LaunchDaemons/$LABEL.plist"
    printf 'old-plist' > "$base/state/loaded-plist"
    printf '0' > "$base/state/boot-fails"
    printf '0' > "$base/state/kick-fails"
    : > "$base/state/calls.log"
    : > "$base/state/swap-plist.path"

    cat > "$base/driver.sh" <<DRIVER_HEAD
#!/bin/bash
set -euo pipefail
LABEL=$LABEL
BIN="$base/installed/PrivilegedHelperTools/$LABEL"
PLIST="$base/installed/LaunchDaemons/$LABEL.plist"
OCDIR="$base/installed/PrivilegedHelperTools/AlwaysConnect-openconnect"
ENGDIR="$base/installed/ApplicationSupport/AlwaysConnect-proxy-engine"
HYDIR="$base/installed/ApplicationSupport/AlwaysConnect-hysteria-client"
HYOLD="$base/installed/PrivilegedHelperTools/AlwaysConnect-hysteria"
HYRUN="$base/installed/ApplicationSupport/AlwaysConnect-hysteria"
LOGDIR="$base/installed/Logs"
SUPPORT="$base/installed/ApplicationSupport/AlwaysConnect"
STATE="$base/state"
src="$base/app/Contents/Library/LaunchDaemons/AlwaysConnectHelper"

sleep() { :; }
pkill() { :; }
chown() { :; }
codesign() { echo "CDHash=0123456789abcdef0123456789abcdef01234567"; }
install() {
    local -a args=()
    while [ "\$#" -gt 0 ]; do
        case "\$1" in
            -o|-g) shift 2 ;;
            *) args+=("\$1"); shift ;;
        esac
    done
    /usr/bin/install "\${args[@]}"
}
launchctl() {
    echo "\$*" >> "\$STATE/calls.log"
    case "\$1" in
        bootout)
            if [ "\${2:-}" = "system/\$LABEL" ]; then
                rm -f "\$STATE/loaded-plist"
            fi
            return 0
            ;;
        print)
            if [ "\${2:-}" = "system/\$LABEL" ]; then
                [ -f "\$STATE/loaded-plist" ]
                return \$?
            fi
            return 1
            ;;
        bootstrap)
            if [ "\${3:-}" = "\$SWAP_PLIST" ]; then
                printf '%s' "\$3" > "\$STATE/swap-plist.path"
                return 0
            fi
            local bf
            bf=\$(cat "\$STATE/boot-fails")
            if [ "\$bf" -gt 0 ]; then
                echo \$((bf - 1)) > "\$STATE/boot-fails"
                return 1
            fi
            cat "\$3" > "\$STATE/loaded-plist"
            return 0
            ;;
        kickstart)
            local kf
            kf=\$(cat "\$STATE/kick-fails")
            if [ "\$kf" -gt 0 ]; then
                echo \$((kf - 1)) > "\$STATE/kick-fails"
                return 1
            fi
            cat "\$STATE/loaded-plist" > "\$STATE/kickstarted-plist"
            return 0
            ;;
    esac
}
DRIVER_HEAD
    printf '%s\n' "$FUNCS" >> "$base/driver.sh"
    printf '%s\n' "$INSTALL_FUNCS" >> "$base/driver.sh"
    cat >> "$base/driver.sh" <<'DRIVER_TAIL'
case "${1:-}" in
    verify)
        verify_install_sources
        ;;
    install-direct)
        from_service=0
        verify_install_sources
        stage_install_components
        commit_install_components
        ;;
    install-from-service)
        from_service=1
        verify_install_sources
        stage_install_components
        commit_install_components
        ;;
    swap)
        swap_rc=0
        swap_service || swap_rc=$?
        exit "$swap_rc"
        ;;
    check-rollback-valid)
        valid_rollback_dir
        ;;
    check-rollback-restore)
        restore_from_rollback
        ;;
    check-rollback-cleanup)
        cleanup_rollback_dir
        ;;
    *)
        echo "unknown driver cmd: ${1:-}" >&2
        exit 2
        ;;
esac
DRIVER_TAIL
    chmod 700 "$base/driver.sh"
}

# 1. Missing alwaysconnect-proxy or alwaysconnect-gate fails pre-validation without touching installed or legacy files.
T1="$WORK/case-prevalidate"
setup_install_fixture "$T1" 1
rm -f "$T1/app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy"
check "missing alwaysconnect-proxy fails verify_install_sources" '! /bin/bash "$T1/driver.sh" verify 2>/dev/null'
check "old install and legacy hysteria dirs untouched when proxy-engine is missing" \
    '[ "$(cat "$T1/installed/PrivilegedHelperTools/$LABEL")" = old-helper ] && [ -f "$T1/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin/hysteria" ] && [ -d "$T1/installed/PrivilegedHelperTools/AlwaysConnect-hysteria" ] && [ -d "$T1/installed/ApplicationSupport/AlwaysConnect-hysteria" ]'
printf 'new-proxy' > "$T1/app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy"
chmod 755 "$T1/app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy"
rm -f "$T1/app/Contents/Resources/openconnect/bin/alwaysconnect-gate"
check "missing alwaysconnect-gate fails verify_install_sources" '! /bin/bash "$T1/driver.sh" verify 2>/dev/null'

# 2. from_service=0: bootstrap failure (10 retries) rolls back all 5 slots, reloads old service, keeps legacy dirs.
T2="$WORK/case-direct-boot-fail"
setup_install_fixture "$T2" 1
printf '10' > "$T2/state/boot-fails"
check "from_service=0 fails when new service bootstrap fails" '! /bin/bash "$T2/driver.sh" install-direct 2>/dev/null'
check "from_service=0 bootstrap failure restores all 5 slots and reloads/kickstarts old service" \
    '[ "$(cat "$T2/installed/PrivilegedHelperTools/$LABEL")" = old-helper ] && [ "$(cat "$T2/installed/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect")" = old-oc ] && [ "$(cat "$T2/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy")" = old-proxy ] && [ "$(cat "$T2/installed/LaunchDaemons/$LABEL.plist")" = old-plist ] && [ "$(cat "$T2/installed/ApplicationSupport/AlwaysConnect/installed-version")" = 0.7.99 ] && [ "$(cat "$T2/state/loaded-plist")" = old-plist ] && [ "$(cat "$T2/state/kickstarted-plist")" = old-plist ]'
check "from_service=0 bootstrap failure preserves legacy hysteria dirs and cleans rollback dir" \
    '[ -f "$T2/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin/hysteria" ] && [ -d "$T2/installed/PrivilegedHelperTools/AlwaysConnect-hysteria" ] && [ -d "$T2/installed/ApplicationSupport/AlwaysConnect-hysteria" ] && [ ! -e "$T2/installed/ApplicationSupport/AlwaysConnect/install-rollback" ]'

# 3. from_service=0: bootstrap succeeds but kickstart fails (3 retries) -> unloads new, restores old, reloads old, keeps legacy dirs.
T3="$WORK/case-direct-kick-fail"
setup_install_fixture "$T3" 1
printf '3' > "$T3/state/kick-fails"
check "from_service=0 fails when new service kickstart fails" '! /bin/bash "$T3/driver.sh" install-direct 2>/dev/null'
check "from_service=0 kickstart failure restores all 5 slots and restarts old service" \
    '[ "$(cat "$T3/installed/PrivilegedHelperTools/$LABEL")" = old-helper ] && [ "$(cat "$T3/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy")" = old-proxy ] && [ "$(cat "$T3/installed/LaunchDaemons/$LABEL.plist")" = old-plist ] && [ "$(cat "$T3/state/loaded-plist")" = old-plist ] && [ "$(cat "$T3/state/kickstarted-plist")" = old-plist ]'
check "from_service=0 kickstart failure preserves legacy hysteria dirs and cleans rollback dir" \
    '[ -f "$T3/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin/hysteria" ] && [ ! -e "$T3/installed/ApplicationSupport/AlwaysConnect/install-rollback" ]'

# 4. from_service=0: success installs new files, starts & kickstarts new service, cleans rollback & legacy dirs.
T4="$WORK/case-direct-ok"
setup_install_fixture "$T4" 1
check "from_service=0 succeeds when bootstrap and kickstart succeed" '/bin/bash "$T4/driver.sh" install-direct'
check "from_service=0 installs new helper, openconnect, proxy-engine, version and plist" \
    '[ "$(cat "$T4/installed/PrivilegedHelperTools/$LABEL")" = new-helper ] && [ "$(cat "$T4/installed/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect")" = new-oc ] && [ "$(cat "$T4/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy")" = new-proxy ] && [ "$(cat "$T4/installed/ApplicationSupport/AlwaysConnect/installed-version")" = 0.8.0 ] && grep -q 0123456789abcdef0123456789abcdef01234567 "$T4/installed/LaunchDaemons/$LABEL.plist" && grep -q 0123456789abcdef0123456789abcdef01234567 "$T4/state/kickstarted-plist"'
check "from_service=0 removes rollback dir and legacy hysteria dirs only after verified start" \
    '[ ! -e "$T4/installed/ApplicationSupport/AlwaysConnect/install-rollback" ] && [ ! -e "$T4/installed/ApplicationSupport/AlwaysConnect-hysteria-client" ] && [ ! -e "$T4/installed/PrivilegedHelperTools/AlwaysConnect-hysteria" ] && [ ! -e "$T4/installed/ApplicationSupport/AlwaysConnect-hysteria" ]'

# 5a. from_service=1 deferred swap (separate process): upgrading from legacy v0.7.21
# (no prior proxy-engine or installed-version) where async bootstrap fails -> full rollback!
T5A="$WORK/case-async-boot-fail"
setup_install_fixture "$T5A" 0
check "from_service=1 commit stages swap job and returns 0" '/bin/bash "$T5A/driver.sh" install-from-service'
SWAP_PLIST_5A=$(cat "$T5A/state/swap-plist.path")
SWAP_BIN_5A=$(plutil -extract ProgramArguments.1 raw -o - "$SWAP_PLIST_5A")
SWAP_ARG_5A=$(plutil -extract ProgramArguments.2 raw -o - "$SWAP_PLIST_5A")
check "from_service=1 preserves root-private rollback dir (700/600) and legacy dirs until swap runs" \
    '[ "$SWAP_ARG_5A" = swap ] && [ -x "$SWAP_BIN_5A" ] && [ "$(stat -f %Lp "$T5A/installed/ApplicationSupport/AlwaysConnect/install-rollback")" = 700 ] && [ "$(stat -f %Lp "$T5A/installed/ApplicationSupport/AlwaysConnect/install-rollback/active")" = 600 ] && [ -f "$T5A/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin/hysteria" ]'
# Now parent install process is GONE; run the copied swap script in a fresh independent /bin/bash process.
printf '10' > "$T5A/state/boot-fails"
check "independent async swap process fails when new service bootstrap fails" '! /bin/bash "$SWAP_BIN_5A" "$SWAP_ARG_5A" 2>/dev/null'
check "async bootstrap failure restores old helper/oc/plist, removes newly added proxy-engine/version, and restarts old service" \
    '[ "$(cat "$T5A/installed/PrivilegedHelperTools/$LABEL")" = old-helper ] && [ "$(cat "$T5A/installed/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect")" = old-oc ] && [ ! -e "$T5A/installed/ApplicationSupport/AlwaysConnect-proxy-engine" ] && [ ! -e "$T5A/installed/ApplicationSupport/AlwaysConnect/installed-version" ] && [ "$(cat "$T5A/installed/LaunchDaemons/$LABEL.plist")" = old-plist ] && [ "$(cat "$T5A/state/loaded-plist")" = old-plist ] && [ "$(cat "$T5A/state/kickstarted-plist")" = old-plist ]'
check "async bootstrap failure keeps legacy hysteria dirs and cleans rollback dir" \
    '[ -f "$T5A/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin/hysteria" ] && [ -d "$T5A/installed/PrivilegedHelperTools/AlwaysConnect-hysteria" ] && [ -d "$T5A/installed/ApplicationSupport/AlwaysConnect-hysteria" ] && [ ! -e "$T5A/installed/ApplicationSupport/AlwaysConnect/install-rollback" ]'
# Repeat swap after rollback (rollback dir is gone) while bootstrap fails -> must NOT delete restored files!
printf '10' > "$T5A/state/boot-fails"
check "repeated async swap with no rollback dir fails safely without deleting restored files" \
    '! /bin/bash "$SWAP_BIN_5A" "$SWAP_ARG_5A" 2>/dev/null && [ "$(cat "$T5A/installed/PrivilegedHelperTools/$LABEL")" = old-helper ] && [ "$(cat "$T5A/installed/LaunchDaemons/$LABEL.plist")" = old-plist ] && [ -f "$T5A/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin/hysteria" ]'

# 5b. from_service=1 deferred swap (separate process): async bootstrap succeeds but kickstart fails -> full rollback!
T5B="$WORK/case-async-kick-fail"
setup_install_fixture "$T5B" 1
check "from_service=1 commit succeeds before async kickstart failure test" '/bin/bash "$T5B/driver.sh" install-from-service'
SWAP_BIN_5B=$(plutil -extract ProgramArguments.1 raw -o - "$(cat "$T5B/state/swap-plist.path")")
printf '3' > "$T5B/state/kick-fails"
check "independent async swap fails when new service kickstart fails" '! /bin/bash "$SWAP_BIN_5B" swap 2>/dev/null'
check "async kickstart failure restores all 5 slots, reloads old service, keeps legacy dirs and cleans rollback dir" \
    '[ "$(cat "$T5B/installed/PrivilegedHelperTools/$LABEL")" = old-helper ] && [ "$(cat "$T5B/installed/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect")" = old-oc ] && [ "$(cat "$T5B/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy")" = old-proxy ] && [ "$(cat "$T5B/installed/ApplicationSupport/AlwaysConnect/installed-version")" = 0.7.99 ] && [ "$(cat "$T5B/installed/LaunchDaemons/$LABEL.plist")" = old-plist ] && [ "$(cat "$T5B/state/loaded-plist")" = old-plist ] && [ "$(cat "$T5B/state/kickstarted-plist")" = old-plist ] && [ -f "$T5B/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin/hysteria" ] && [ ! -e "$T5B/installed/ApplicationSupport/AlwaysConnect/install-rollback" ]'

# 5c. from_service=1 deferred swap (separate process): async bootstrap & kickstart succeed -> cleans rollback & legacy dirs, repeat swap is safe.
T5C="$WORK/case-async-ok"
setup_install_fixture "$T5C" 1
check "from_service=1 commit succeeds before async success test" '/bin/bash "$T5C/driver.sh" install-from-service'
SWAP_BIN_5C=$(plutil -extract ProgramArguments.1 raw -o - "$(cat "$T5C/state/swap-plist.path")")
check "independent async swap succeeds when new service bootstraps and kickstarts" '/bin/bash "$SWAP_BIN_5C" swap'
check "async swap success activates new version and cleans rollback + legacy hysteria dirs" \
    '[ "$(cat "$T5C/installed/PrivilegedHelperTools/$LABEL")" = new-helper ] && [ "$(cat "$T5C/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy")" = new-proxy ] && [ "$(cat "$T5C/installed/ApplicationSupport/AlwaysConnect/installed-version")" = 0.8.0 ] && grep -q 0123456789abcdef0123456789abcdef01234567 "$T5C/state/kickstarted-plist" && [ ! -e "$T5C/installed/ApplicationSupport/AlwaysConnect/install-rollback" ] && [ ! -e "$T5C/installed/ApplicationSupport/AlwaysConnect-hysteria-client" ] && [ ! -e "$T5C/installed/PrivilegedHelperTools/AlwaysConnect-hysteria" ] && [ ! -e "$T5C/installed/ApplicationSupport/AlwaysConnect-hysteria" ]'
check "repeated async swap after success is idempotent and keeps installed files intact" \
    '/bin/bash "$SWAP_BIN_5C" swap && [ "$(cat "$T5C/installed/PrivilegedHelperTools/$LABEL")" = new-helper ] && [ "$(cat "$T5C/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy")" = new-proxy ]'

# 5d. Security guards: symlinked, world-readable, or tampered rollback store must be rejected without touching external targets.
T5D="$WORK/case-rollback-security"
setup_install_fixture "$T5D" 1
mkdir -p "$T5D/external-target"
printf 'keep-me' > "$T5D/external-target/sentinel"
printf 'install-rollback-v1\n' > "$T5D/external-target/active"
chmod 700 "$T5D/external-target"
chmod 600 "$T5D/external-target/active"
ln -s "$T5D/external-target" "$T5D/installed/ApplicationSupport/AlwaysConnect/install-rollback"
check "symlinked rollback dir is rejected by valid_rollback_dir and restore_from_rollback" \
    '! /bin/bash "$T5D/driver.sh" check-rollback-valid && ! /bin/bash "$T5D/driver.sh" check-rollback-restore'
check "cleanup_rollback_dir refuses symlinked rollback dir and preserves external target" \
    '/bin/bash "$T5D/driver.sh" check-rollback-cleanup && [ "$(cat "$T5D/external-target/sentinel")" = keep-me ]'

rm -f "$T5D/installed/ApplicationSupport/AlwaysConnect/install-rollback"
mkdir -p "$T5D/installed/ApplicationSupport/AlwaysConnect/install-rollback"
printf 'install-rollback-v1\n' > "$T5D/installed/ApplicationSupport/AlwaysConnect/install-rollback/active"
chmod 755 "$T5D/installed/ApplicationSupport/AlwaysConnect/install-rollback"
chmod 600 "$T5D/installed/ApplicationSupport/AlwaysConnect/install-rollback/active"
check "non-700 rollback dir is rejected" '! /bin/bash "$T5D/driver.sh" check-rollback-valid && ! /bin/bash "$T5D/driver.sh" check-rollback-restore'

chmod 700 "$T5D/installed/ApplicationSupport/AlwaysConnect/install-rollback"
printf 'wrong-marker\n' > "$T5D/installed/ApplicationSupport/AlwaysConnect/install-rollback/active"
check "tampered rollback marker is rejected" '! /bin/bash "$T5D/driver.sh" check-rollback-valid && ! /bin/bash "$T5D/driver.sh" check-rollback-restore'

# 6a. Overlapping install while an earlier from_service=1 swap has NOT completed yet:
#     v1 is on disk -> round 1 (from_service=1) installs v2 (swap pending, v1 in rollback)
#     -> round 2 (from_service=1) installs v3 -> round 2 async swap fails -> MUST restore v1 (NOT v2)!
T6A="$WORK/case-overlap-async-fail"
setup_install_fixture "$T6A" 1
# Round 1 stages v2 payload
printf 'mid-helper' > "$T6A/app/Contents/Library/LaunchDaemons/AlwaysConnectHelper"
printf 'mid-oc' > "$T6A/app/Contents/Resources/openconnect/bin/openconnect"
printf 'mid-proxy' > "$T6A/app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy"
sed -i '' 's/0\.8\.0/0.8.0-rc1/' "$T6A/app/Contents/Info.plist"
check "overlapping round 1 (from_service=1) installs v2 and queues swap" '/bin/bash "$T6A/driver.sh" install-from-service'
check "round 1 leaves v2 on disk and v1 in install-rollback" \
    '[ "$(cat "$T6A/installed/PrivilegedHelperTools/$LABEL")" = mid-helper ] && [ "$(cat "$T6A/installed/ApplicationSupport/AlwaysConnect/install-rollback/bin")" = old-helper ]'
# Before round 1 swap runs, round 2 installs v3!
printf 'v3-helper' > "$T6A/app/Contents/Library/LaunchDaemons/AlwaysConnectHelper"
printf 'v3-oc' > "$T6A/app/Contents/Resources/openconnect/bin/openconnect"
printf 'v3-proxy' > "$T6A/app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy"
sed -i '' 's/0\.8\.0-rc1/0.8.0/' "$T6A/app/Contents/Info.plist"
check "overlapping round 2 (from_service=1) installs v3 without destroying v1 rollback" '/bin/bash "$T6A/driver.sh" install-from-service'
check "round 2 cancels prior pending swap job and preserves original v1 in rollback" \
    'grep -q "bootout system/com.alwaysconnect.app.service-swap" "$T6A/state/calls.log" && [ "$(cat "$T6A/installed/PrivilegedHelperTools/$LABEL")" = v3-helper ] && [ "$(cat "$T6A/installed/ApplicationSupport/AlwaysConnect/install-rollback/bin")" = old-helper ] && [ "$(cat "$T6A/installed/ApplicationSupport/AlwaysConnect/install-rollback/eng/bin/alwaysconnect-proxy")" = old-proxy ] && [ "$(cat "$T6A/installed/ApplicationSupport/AlwaysConnect/install-rollback/ver")" = 0.7.99 ]'
SWAP_BIN_6A=$(plutil -extract ProgramArguments.1 raw -o - "$(cat "$T6A/state/swap-plist.path")")
printf '3' > "$T6A/state/kick-fails"
check "round 2 async swap failure rolls back all the way to original confirmed v1 (not unverified v2)" \
    '! /bin/bash "$SWAP_BIN_6A" swap 2>/dev/null && [ "$(cat "$T6A/installed/PrivilegedHelperTools/$LABEL")" = old-helper ] && [ "$(cat "$T6A/installed/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect")" = old-oc ] && [ "$(cat "$T6A/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy")" = old-proxy ] && [ "$(cat "$T6A/installed/ApplicationSupport/AlwaysConnect/installed-version")" = 0.7.99 ] && [ "$(cat "$T6A/installed/LaunchDaemons/$LABEL.plist")" = old-plist ] && [ "$(cat "$T6A/state/kickstarted-plist")" = old-plist ] && [ -f "$T6A/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin/hysteria" ] && [ ! -e "$T6A/installed/ApplicationSupport/AlwaysConnect/install-rollback" ]'

# 6b. Overlapping direct install (from_service=0) while an earlier from_service=1 swap is pending:
#     if direct install fails, it restores original confirmed v1 and restarts v1 service.
T6B="$WORK/case-overlap-direct-fail"
setup_install_fixture "$T6B" 1
printf 'mid-helper' > "$T6B/app/Contents/Library/LaunchDaemons/AlwaysConnectHelper"
printf 'mid-proxy' > "$T6B/app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy"
check "round 1 (from_service=1) leaves pending swap before direct install" '/bin/bash "$T6B/driver.sh" install-from-service'
printf 'v3-helper' > "$T6B/app/Contents/Library/LaunchDaemons/AlwaysConnectHelper"
printf 'v3-proxy' > "$T6B/app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy"
printf '10' > "$T6B/state/boot-fails"
check "overlapping from_service=0 failure restores original v1 instead of mid-helper" \
    '! /bin/bash "$T6B/driver.sh" install-direct 2>/dev/null && [ "$(cat "$T6B/installed/PrivilegedHelperTools/$LABEL")" = old-helper ] && [ "$(cat "$T6B/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy")" = old-proxy ] && [ "$(cat "$T6B/installed/LaunchDaemons/$LABEL.plist")" = old-plist ] && [ "$(cat "$T6B/state/kickstarted-plist")" = old-plist ] && [ -f "$T6B/installed/ApplicationSupport/AlwaysConnect-hysteria-client/bin/hysteria" ]'

# 6c. Interrupted mid-swap (only bin+oc swapped before SIGKILL; eng+plist+ver still v1 on disk):
#     subsequent install preserves bin+oc v1 backup, captures remaining eng+plist+ver v1, and rolls back cleanly on failure.
T6C="$WORK/case-partial-interrupt"
setup_install_fixture "$T6C" 1
RB6C="$T6C/installed/ApplicationSupport/AlwaysConnect/install-rollback"
mkdir -p "$RB6C"
chmod 700 "$RB6C"
printf 'install-rollback-v1\n' > "$RB6C/active"
chmod 600 "$RB6C/active"
mv "$T6C/installed/PrivilegedHelperTools/$LABEL" "$RB6C/bin"
mv "$T6C/installed/PrivilegedHelperTools/AlwaysConnect-openconnect" "$RB6C/oc"
printf 'half-v2-helper' > "$T6C/installed/PrivilegedHelperTools/$LABEL"
mkdir -p "$T6C/installed/PrivilegedHelperTools/AlwaysConnect-openconnect/bin"
printf 'half-v2-oc' > "$T6C/installed/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect"
rm -f "$T6C/state/loaded-plist"
printf '3' > "$T6C/state/kick-fails"
check "recovery after partial mid-swap interruption restores full consistent v1 and restarts old service" \
    '! /bin/bash "$T6C/driver.sh" install-direct 2>/dev/null && [ "$(cat "$T6C/installed/PrivilegedHelperTools/$LABEL")" = old-helper ] && [ "$(cat "$T6C/installed/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect")" = old-oc ] && [ "$(cat "$T6C/installed/ApplicationSupport/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy")" = old-proxy ] && [ "$(cat "$T6C/installed/LaunchDaemons/$LABEL.plist")" = old-plist ] && [ "$(cat "$T6C/state/kickstarted-plist")" = old-plist ]'

# 6d. Corrupted/incomplete leftover rollback dir (no active marker, non-symlink) must NOT permanently block future installs,
#     whereas a symlinked rollback dir MUST still be rejected without touching its target.
T6D="$WORK/case-stale-rollback-unblock"
setup_install_fixture "$T6D" 1
mkdir -p "$T6D/installed/ApplicationSupport/AlwaysConnect/install-rollback"
printf 'garbage' > "$T6D/installed/ApplicationSupport/AlwaysConnect/install-rollback/partial"
chmod 700 "$T6D/installed/ApplicationSupport/AlwaysConnect/install-rollback"
check "incomplete leftover rollback dir without active marker is safely replaced and does not block install" \
    '/bin/bash "$T6D/driver.sh" install-direct && [ "$(cat "$T6D/installed/PrivilegedHelperTools/$LABEL")" = new-helper ] && [ ! -e "$T6D/installed/ApplicationSupport/AlwaysConnect/install-rollback" ]'

T6E="$WORK/case-symlink-rollback-blocks-install"
setup_install_fixture "$T6E" 1
mkdir -p "$T6E/external-keep"
printf 'untouched' > "$T6E/external-keep/file"
ln -s "$T6E/external-keep" "$T6E/installed/ApplicationSupport/AlwaysConnect/install-rollback"
check "symlinked install-rollback still blocks install and leaves external target untouched" \
    '! /bin/bash "$T6E/driver.sh" install-direct 2>/dev/null && [ "$(cat "$T6E/external-keep/file")" = untouched ] && [ "$(cat "$T6E/installed/PrivilegedHelperTools/$LABEL")" = old-helper ]'

check "README-GPL.txt in bundle-proxy-engine.sh never instructs sudo on user-writable app bundle" \
    '! grep -q "sudo /bin/bash.*dev-helper.sh" "$ROOT/scripts/bundle-proxy-engine.sh"'

echo "FAILS=$FAILS"
[ "$FAILS" -eq 0 ] || exit 1
DONE=1
