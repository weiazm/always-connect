#!/bin/bash
# Install the real fallback layout with stubbed ownership and launchctl.
# All writes are inside a temporary directory; no changes to the live service.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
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
    /usr/bin/install ${args[@]+"${args[@]}"}
}
chown() {
    if [ "$1" = "-R" ]; then [ "$2" = "root:wheel" ]; else [ "$1" = "root:wheel" ]; fi
}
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

# R4-C5 (§153.5): manual prepare_network_fallback (without --verified-snapshot)
# must reject symlinks escaping the copied snapshot before codesign runs.
rm -f "$WORK/verified"
ln -s /etc/hosts "$APP/Contents/Resources/escape-link"
if ( prepare_network_fallback ) >/dev/null 2>&1; then
    echo "FAIL manual prepare_network_fallback accepted an escaping symlink"; exit 1
fi
[ ! -e "$WORK/verified" ] || { echo "FAIL codesign ran despite escaping symlink"; exit 1; }
rm -f "$APP/Contents/Resources/escape-link"
echo "PASS manual prepare_network_fallback rejects escaping symlinks before codesign"

# Verify every static codesign -R=... requirement expression in shell scripts
# with real /usr/bin/csreq so stubbed tests can never mask invalid syntax again.
python3 - "$ROOT" <<'PY'
import pathlib, re, subprocess, sys

root = pathlib.Path(sys.argv[1])
hex40 = "0123456789abcdef0123456789abcdef01234567"
files = [root / "install.sh", *sorted((root / "scripts").glob("*.sh"))]
checked = 0
for path in files:
    text = path.read_text(encoding="utf-8", errors="ignore")
    for lineno, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#") or "codesign" not in line:
            continue
        for m in re.finditer(r"""-R=(?:'([^']+)'|"((?:\\.|[^"\\])+)")""", line):
            raw = m.group(1) if m.group(1) is not None else m.group(2)
            # Skip purely dynamic shell-variable requirements (validated by their own tests).
            if re.fullmatch(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?", raw.strip()):
                continue
            expr = raw.replace('\\"', '"')
            expr = re.sub(r"\$\{?(?:LEAF|PIN|TEST_SIGN_SHA1|signer)\}?", hex40, expr)
            expr = re.sub(r"\$\{?BUNDLE_ID\}?", "com.alwaysconnect.app", expr)
            proc = subprocess.run(["/usr/bin/csreq", f"-r={expr}", "-t"], capture_output=True, text=True)
            if proc.returncode != 0:
                print(f"FAIL invalid codesign requirement at {path.name}:{lineno}: {expr!r}\n{proc.stderr}", file=sys.stderr)
                sys.exit(1)
            checked += 1
assert checked >= 5, f"expected at least 5 static codesign requirements, found {checked}"
print(f"PASS verified {checked} static codesign -R requirements with /usr/bin/csreq")
PY
DONE=1
