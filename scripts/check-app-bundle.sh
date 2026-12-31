#!/bin/bash
# Checks a built AlwaysConnect.app for one architecture (DESIGN.md §七十九):
#
#   scripts/check-app-bundle.sh <AlwaysConnect.app> <arm64|x86_64>
#
# - every Mach-O file in the bundle is that one architecture, nothing else;
# - lowest macOS: everything in the bundle loads on macOS 15 (README system
#   requirements), and Info.plist asks for exactly that, so that install.sh
#   refuses an older system before it replaces anything (DESIGN.md §124);
# - openconnect, its libraries and the gate load nothing from the build
#   machine (Homebrew prefixes, @rpath);
# - when this Mac can run that architecture: openconnect still uses
#   GnuTLS with DTLS, and the bundled proxy-engine starts;
# - legacy standalone hysteria binary must not exist in the App bundle.
# Reads files only; launches no App and changes nothing.
set -euo pipefail
APP=${1:?usage: check-app-bundle.sh <App> <arch> [--allow-host-openconnect-minos]}
ARCH=${2:?usage: check-app-bundle.sh <App> <arch> [--allow-host-openconnect-minos]}
ALLOW_HOST_OC_MINOS=0
if [ "${3:-}" = "--allow-host-openconnect-minos" ]; then
    ALLOW_HOST_OC_MINOS=1
elif [ -n "${3:-}" ]; then
    echo "unknown option $3" >&2; exit 2
fi
case "$ARCH" in arm64|x86_64) ;; *) echo "unknown architecture $ARCH" >&2; exit 2;; esac
RES="$APP/Contents/Resources"
OC="$RES/openconnect"
fails=0
bad() { echo "FAIL $*" >&2; fails=$((fails + 1)); }

# Version as an integer for comparison: 15.0 -> 1500.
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

limit=15.0
oc_limit="$limit"
if [ "$ALLOW_HOST_OC_MINOS" = 1 ]; then
    host_major=$(sw_vers -productVersion 2>/dev/null | cut -d. -f1 || echo 15)
    if [ "${host_major:-15}" -gt 15 ] 2>/dev/null; then
        oc_limit="${host_major}.0"
    fi
fi
floor=$(/usr/libexec/PlistBuddy -c "Print :LSMinimumSystemVersion" "$APP/Contents/Info.plist" 2>/dev/null || true)
[ "$floor" = "$limit" ] || bad "Info.plist asks for macOS ${floor:-nothing}, expected $limit"

count=0
while IFS= read -r -d '' f; do
    file -b "$f" | grep -q 'Mach-O' || continue
    count=$((count + 1))
    rel=${f#"$APP"/}
    archs=$(lipo -archs "$f" 2>/dev/null || echo '?')
    [ "$archs" = "$ARCH" ] || bad "$rel is $archs, expected $ARCH only"
    m=$(minos "$f")
    file_limit="$limit"
    case "$rel" in
        Contents/Resources/openconnect/bin/openconnect|Contents/Resources/openconnect/lib/*)
            file_limit="$oc_limit" ;;
    esac
    if [ -z "$m" ]; then
        bad "$rel has no minimum macOS"
    elif [ "$(num "$m")" -gt "$(num "$file_limit")" ]; then
        bad "$rel needs macOS $m, more than $file_limit"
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
echo "bundle checked: $count Mach-O files, all $ARCH, macOS 15+"
