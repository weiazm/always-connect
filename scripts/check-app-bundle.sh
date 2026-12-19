#!/bin/bash
# Checks a built AlwaysConnect.app for one architecture (DESIGN.md §七十九):
#
#   scripts/check-app-bundle.sh <AlwaysConnect.app> <arm64|x86_64>
#
# - every Mach-O file in the bundle is that one architecture, nothing else;
# - lowest macOS: App, background service, gate and proxy-engine load on
#   macOS 13 (Cisco mode); openconnect and its libraries on macOS 15
#   (own connection, README system requirements);
# - openconnect, its libraries and the gate load nothing from the build
#   machine (Homebrew prefixes, @rpath);
# - when this Mac can run that architecture: openconnect still uses
#   GnuTLS with DTLS, and the bundled proxy-engine starts;
# - legacy standalone hysteria binary must not exist in the App bundle.
# Reads files only; launches no App and changes nothing.
set -euo pipefail
APP=${1:?usage: check-app-bundle.sh <App> <arch>}
ARCH=${2:?usage: check-app-bundle.sh <App> <arch>}
case "$ARCH" in arm64|x86_64) ;; *) echo "unknown architecture $ARCH" >&2; exit 2;; esac
RES="$APP/Contents/Resources"
OC="$RES/openconnect"
fails=0
bad() { echo "FAIL $*" >&2; fails=$((fails + 1)); }

# Version as an integer for comparison: 13.0 -> 1300, 15.0 -> 1500.
num() { awk -F. '{ printf "%d", $1 * 100 + $2 }' <<<"$1"; }
# LC_BUILD_VERSION's minos, or the older LC_VERSION_MIN_MACOSX's version
# (Rust's x86_64 binaries carry that one).
minos() {
    otool -l "$1" 2>/dev/null | awk '
        /cmd LC_BUILD_VERSION/ { b = 1; v = 0; next }
        /cmd LC_VERSION_MIN_MACOSX/ { v = 1; b = 0; next }
        /cmd / { b = 0; v = 0 }
        b && $1 == "minos" { print $2; exit }
        v && $1 == "version" { print $2; exit }'
}

count=0
while IFS= read -r -d '' f; do
    file -b "$f" | grep -q 'Mach-O' || continue
    count=$((count + 1))
    rel=${f#"$APP"/}
    archs=$(lipo -archs "$f" 2>/dev/null || echo '?')
    [ "$archs" = "$ARCH" ] || bad "$rel is $archs, expected $ARCH only"
    limit=13.0
    case "$rel" in Contents/Resources/openconnect/lib/*|Contents/Resources/openconnect/bin/openconnect) limit=15.0;; esac
    m=$(minos "$f")
    if [ -z "$m" ]; then
        bad "$rel has no minimum macOS"
    elif [ "$(num "$m")" -gt "$(num "$limit")" ]; then
        bad "$rel needs macOS $m, more than $limit"
    fi
done < <(find "$APP" -type f -print0)
[ "$count" -ge 5 ] || bad "only $count Mach-O files found"

for f in "$OC/bin/openconnect" "$OC/bin/alwaysconnect-gate" "$RES/proxy-engine/bin/alwaysconnect-proxy"; do
    [ -x "$f" ] || bad "missing ${f#"$APP"/}"
done
[ ! -e "$RES/hysteria" ] || bad "legacy Resources/hysteria must not exist in bundle"
[ -z "$(find "$APP" -name 'sing-box-test-server' -print -quit)" ] || bad "test-only sing-box-test-server must not be shipped inside AlwaysConnect.app"
if otool -L "$OC/bin/openconnect" "$OC/bin/alwaysconnect-gate" "$OC"/lib/*.dylib | grep -E '/opt/homebrew|/usr/local|@rpath' >&2; then
    bad "openconnect or the gate loads build-machine libraries"
fi

runnable=0
if [ "$(uname -m)" = "$ARCH" ]; then
    runnable=1
elif [ "$ARCH" = x86_64 ] && arch -x86_64 /usr/bin/true 2>/dev/null; then
    runnable=1   # Rosetta on Apple Silicon
fi
if [ $runnable = 1 ]; then
    v=$(arch "-$ARCH" "$OC/bin/openconnect" --version 2>&1 || true)
    echo "$v" | head -2
    echo "$v" | grep -q '^Using GnuTLS' || bad "openconnect does not use GnuTLS"
    echo "$v" | grep -q 'DTLS' || bad "openconnect has no DTLS"
    arch "-$ARCH" "$RES/proxy-engine/bin/alwaysconnect-proxy" version >/dev/null 2>&1 || bad "bundled proxy-engine does not start"
else
    echo "note: this Mac cannot run $ARCH; openconnect and proxy-engine not started"
fi

[ $fails -eq 0 ] || { echo "$fails problem(s) in $APP" >&2; exit 1; }
echo "bundle checked: $count Mach-O files, all $ARCH; openconnect macOS 15+, the rest macOS 13+"
