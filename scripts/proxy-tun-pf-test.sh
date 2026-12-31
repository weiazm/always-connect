#!/bin/bash
# Run only on a disposable macOS CI runner. Each case uses the real TUN
# fixture and restores the runner's default PF rules on exit.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "$(id -u)" == 0 ]] || {
    echo "requires a disposable macOS CI runner and root" >&2
    exit 2
}
CHECK="${1:?path to proxy-tun-check}"
PF=/sbin/pfctl
FIXTURE=com.apple/399.AlwaysConnectTunCheck

status() { "$PF" -s info 2>/dev/null | /usr/bin/awk '/^Status:/ { print $2 }'; }
initial=$(status)
[[ "$initial" == Enabled || "$initial" == Disabled ]]

DONE=0
restore() {
    local rc=$?
    set +e
    "$PF" -f /etc/pf.conf >/dev/null 2>&1
    case "$(status) $initial" in
        "Disabled Enabled") "$PF" -e >/dev/null 2>&1 ;;
        "Enabled Disabled") "$PF" -d >/dev/null 2>&1 ;;
    esac
    [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1
    exit "$rc"
}
trap restore EXIT

enable() {
    if [[ "$(status)" != Enabled ]]; then "$PF" -e >/dev/null 2>&1; fi
    [[ "$(status)" == Enabled ]]
}

clear_children() {
    local parent=$1 children child path
    if [[ -z "$parent" ]]; then children=$("$PF" -s Anchors); else children=$("$PF" -a "$parent" -s Anchors); fi
    while IFS= read -r child; do
        child="${child//[[:space:]\"]/}"
        [[ -n "$child" ]] || continue
        [[ "$child" =~ ^[[:alnum:]_.-]+(/[[:alnum:]_.-]+)*$ ]]
        path=$child
        if [[ -n "$parent" && "$child" != "$parent/"* ]]; then path="$parent/$child"; fi
        clear_children "$path"
        "$PF" -a "$path" -F nat >/dev/null 2>&1
        "$PF" -a "$path" -F rules >/dev/null 2>&1
    done <<< "$children"
}

enable
printf '%s\n' 'set skip on lo0' | "$PF" -O -f - >/dev/null 2>&1
interfaces=$("$PF" -s Interfaces -v)
printf '%s\n' "$interfaces" | /usr/bin/grep -Ex 'lo0[[:space:]]+\(skip\)'
echo "proxy TUN with loopback skipped"
"$CHECK"

"$PF" -O -f /etc/pf.conf >/dev/null 2>&1
"$PF" -d >/dev/null 2>&1
[[ "$(status)" == Disabled ]]
echo "proxy TUN with PF disabled"
"$CHECK"

enable
printf '%s\n' 'pass in on lo0 inet from 192.0.2.77 to 192.0.2.78 no state' |
    "$PF" -a "$FIXTURE" -f - >/dev/null 2>&1
[[ -n "$("$PF" -a "$FIXTURE" -s rules)" ]]
clear_children ""
[[ -z "$("$PF" -a "$FIXTURE" -s rules)" && -z "$("$PF" -a "$FIXTURE" -s nat)" ]]
[[ "$(status)" == Enabled ]]
echo "proxy TUN with PF child rules flushed"
"$CHECK"
DONE=1
