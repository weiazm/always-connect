#!/bin/bash
# Install the real fallback layout with stubbed ownership and launchctl.
# All writes are inside a temporary directory; no changes to the live service.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
SUPPORT="$WORK/Application Support/AlwaysConnect"
FALLBACK_DIR="$SUPPORT/network-fallback"
FALLBACK_LABEL=com.alwaysconnect.app.network-fallback
FALLBACK_PLIST="$WORK/$FALLBACK_LABEL.plist"
BIN="$WORK/PrivilegedHelperTools/com.alwaysconnect.app.helper"
APP="$WORK/AlwaysConnect.app"
src="$APP/Contents/Library/LaunchDaemons/AlwaysConnectHelper"
mkdir -p "$(dirname "$src")" "$APP/Contents/Resources" "$(dirname "$SUPPORT")"
cp "$ROOT/scripts/reset-network.sh" "$APP/Contents/Resources/reset-network.sh"
touch "$src"

install() {
    local -a args=()
    while [ "$#" -gt 0 ]; do
        case "$1" in
            -o|-g) shift 2 ;;
            *) args+=("$1"); shift ;;
        esac
    done
    /usr/bin/install "${args[@]}"
}
chown() { [ "$1" = root:wheel ]; }
launchctl() {
    case "$1" in
        print) [ "$2" = "system/$FALLBACK_LABEL" ] && [ -f "$WORK/loaded" ] ;;
        bootstrap) [ "$2" = system ] && [ "$3" = "$FALLBACK_PLIST" ] && touch "$WORK/loaded" ;;
        *) return 1 ;;
    esac
}
codesign() {
    [ "$*" = "--verify --strict --deep -R=certificate leaf[subject.CN] exists $fallback_stage/AlwaysConnect.app" ]
    /usr/bin/csreq -r='certificate leaf[subject.CN] exists' -t >/dev/null
    touch "$WORK/verified"
}
eval "$(sed -n '/^# >>> network-fallback/,/^# <<< network-fallback/p' "$ROOT/scripts/dev-helper.sh")"

(
    prepare_network_fallback --verified-snapshot
    [ ! -e "$WORK/verified" ]
    install_network_fallback
)
[ -f "$WORK/loaded" ]
cmp "$APP/Contents/Resources/reset-network.sh" "$FALLBACK_DIR/reset-network.sh"
[ "$(stat -f %Lp "$FALLBACK_DIR/pending")" = 700 ]
[ "$(stat -f %Lp "$FALLBACK_DIR/reset-network.sh")" = 700 ]
[ "$(plutil -extract ProgramArguments.0 raw -o - "$FALLBACK_PLIST")" = "$BIN" ]
[ "$(plutil -extract ProgramArguments.1 raw -o - "$FALLBACK_PLIST")" = network-fallback ]
for key in WatchPaths QueueDirectories; do
    [ "$(plutil -extract "$key.0" raw -o - "$FALLBACK_PLIST")" = "$FALLBACK_DIR/pending" ]
done
echo "PASS fallback job watches a private queue and uses the installed binary"

printf 'pending\n' > "$FALLBACK_DIR/pending/deadline.json"
(
    prepare_network_fallback
    [ -f "$WORK/verified" ]
    [ "$src" = "$fallback_stage/AlwaysConnect.app/Contents/Library/LaunchDaemons/AlwaysConnectHelper" ]
    install_network_fallback
)
[ "$(cat "$FALLBACK_DIR/pending/deadline.json")" = pending ]
echo "PASS a verified update preserves the pending deadline"
