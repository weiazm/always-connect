#!/bin/bash
D=${0%/*}
[ "$D" = "$0" ] && D=.
RAW_ARGS="$*"
printf "%s\n" "$RAW_ARGS" >> "$D/pfctl.log"

# Optional controllable slow-command hooks for overlap testing (off by default).
# Control file "$D/pfctl-slow.cfg" may contain lines like:
#   load=0.45
#   enable=0.45
#   flush=0.45
#   table=0.35
#   all=0.45
#   once=1
slow_delay_for() {
    local op=$1 delay="" once=""
    if [ -f "$D/pfctl-slow.cfg" ]; then
        while IFS='=' read -r k v; do
            case "$k" in
                "$op") delay=$v ;;
                all) [ -n "$delay" ] || delay=$v ;;
                once) once=$v ;;
            esac
        done < "$D/pfctl-slow.cfg"
        if [ -n "$delay" ] && [ "$once" = "1" ]; then
            if mkdir "$D/pfctl-slow.once.lock" 2>/dev/null; then
                rm -f "$D/pfctl-slow.cfg"
            else
                delay=""
            fi
        fi
    fi
    if [ -z "$delay" ]; then
        case "$op" in
            load) delay="${FAKE_PFCTL_SLEEP_ON_LOAD:-}" ;;
            enable) delay="${FAKE_PFCTL_SLEEP_ON_ENABLE:-}" ;;
            flush) delay="${FAKE_PFCTL_SLEEP_ON_FLUSH:-}" ;;
            table) delay="${FAKE_PFCTL_SLEEP_ON_TABLE:-}" ;;
        esac
    fi
    printf "%s" "$delay"
}

enter_slow() {
    local op=$1 delay=$2
    [ -n "$delay" ] || return 0
    printf "%s %s\n" "$op" "$RAW_ARGS" >> "$D/pfctl-entered.log"
    sleep "$delay"
}

# Anchor loads run without the rule optimizer (DESIGN §110).
if [ "$1" = "-a" ] && [ "$3" = "-o" ] && [ "$4" = "none" ]; then set -- "$1" "$2" "${@:5}"; fi
# The rule text of each load, for checks on what a set lets through.
if [ "$3" = "-f" ]; then
    [ "$4" = "-" ] || exit 1
    cat > "$D/current.rules.incoming.$$"
    delay=$(slow_delay_for load)
    enter_slow load "$delay"
    if [ -f "$D/pfctl-fail-load" ]; then
        rm -f "$D/current.rules.incoming.$$"
        exit 1
    fi
    mv "$D/current.rules.incoming.$$" "$D/current.rules"
    { echo "=== load"; cat "$D/current.rules"; } >> "$D/pf-rules.log"
fi
if [ "$*" = "-E" ]; then
    delay=$(slow_delay_for enable)
    enter_slow enable "$delay"
    n=$(( $(cat "$D/token" 2>/dev/null || echo 0) + 1 )); echo $n > "$D/token"
    echo "Token : 1000$n" >&2
fi
case "$*" in
    '-s info')
        [ -f "$D/pfctl-fail-info" ] && exit 1
        echo 'Status: Enabled' ;;
    '-s rules') echo 'anchor "com.apple/300.AlwaysConnect" all' ;;
    '-a com.apple/300.AlwaysConnect -s rules') cat "$D/current.rules" 2>/dev/null || true ;;
    '-a com.apple/300.AlwaysConnect -F rules')
        delay=$(slow_delay_for flush)
        enter_slow flush "$delay"
        [ -f "$D/pfctl-fail-flush" ] && exit 1
        : > "$D/current.rules" ;;
    '-a com.apple/300.AlwaysConnect -t '*)
        delay=$(slow_delay_for table)
        enter_slow table "$delay" ;;
esac
exit 0
