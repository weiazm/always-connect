#!/bin/bash
# Inspect the packaged bytes, not only the build directory. No App is launched.
#
#   scripts/verify-release.sh v0.7.0 [arm64] [x86_64]
#
# Checks each named architecture's zip (default: this Mac's): checksum,
# fixed signer, version, every Mach-O file of that one architecture with
# the expected lowest macOS, bundled libraries only (check-app-bundle.sh).
# The Release carries one third-party source archive for both packages:
# it must list every source line of each (DESIGN.md §34.2, §七十九).
# ALWAYSCONNECT_SOURCES_ELSEWHERE=1 skips that part (the Intel job).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TAG=${1:?version tag}
shift
VERSION=${TAG#v}
ARCHS=("$@")
[ ${#ARCHS[@]} -gt 0 ] || ARCHS=("$(uname -m)")
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
PIN=$(sed -n 's/.*ALWAYSCONNECT_RELEASE_SIGNER:-\([0-9a-f]*\)}.*/\1/p' "$ROOT/install.sh")
[ ${#PIN} -eq 40 ]
for ARCH in "${ARCHS[@]}"; do
    ZIP="$ROOT/.local-build/AlwaysConnect-$VERSION-macos-$ARCH.zip"
    (cd "$(dirname "$ZIP")" && shasum -a 256 -c "$(basename "$ZIP").sha256")
    mkdir "$WORK/$ARCH"
    ditto -x -k "$ZIP" "$WORK/$ARCH"
    APP="$WORK/$ARCH/AlwaysConnect.app"
    codesign --verify --strict --deep -R="certificate leaf = H\"$PIN\"" "$APP"
    ACTUAL=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$APP/Contents/Info.plist")
    [ "$ACTUAL" = "$VERSION" ]
    for FILE in "$APP/Contents/MacOS/AlwaysConnect" \
        "$APP/Contents/Library/LaunchDaemons/AlwaysConnectHelper" \
        "$APP/Contents/Resources/openconnect/bin/openconnect" \
        "$APP/Contents/Resources/openconnect/bin/alwaysconnect-gate" \
        "$APP/Contents/Resources/hysteria/bin/hysteria"; do
        [ -x "$FILE" ]
    done
    for FILE in "$APP/Contents/Resources/openconnect/bin/alwaysconnect-gate" \
        "$APP/Contents/Resources/hysteria/bin/hysteria"; do
        codesign --verify --strict -R="certificate leaf = H\"$PIN\"" "$FILE"
    done
    "$ROOT/scripts/check-app-bundle.sh" "$APP" "$ARCH"
    echo "$ARCH: version $VERSION, fixed signer, bundled libraries verified"
done
# The one source archive must cover every package: each line of each
# package's openconnect/SOURCES (versions, URLs, checksums, patches) is in
# the archive's list. The two architectures may ship different versions
# (Homebrew's Intel formulas can lag), never an uncovered one.
if [ "${ALWAYSCONNECT_SOURCES_ELSEWHERE:-}" = 1 ]; then
    # The release's Intel job: the publish job checks the archive against
    # both packages (DESIGN.md §79.3).
    echo "Packaged ${ARCHS[*]}: verified (source archive checked by the publish job)"
    exit 0
fi
TAR="$ROOT/.local-build/AlwaysConnect-$VERSION-third-party-sources.tar.gz"
test -s "$TAR"
tar -xzOf "$TAR" "third-party-sources-$VERSION/SOURCES" > "$WORK/archive-SOURCES"
for ARCH in "${ARCHS[@]}"; do
    LIST="$WORK/$ARCH/AlwaysConnect.app/Contents/Resources/openconnect/SOURCES"
    if missing=$(grep -vxF -f "$WORK/archive-SOURCES" "$LIST"); then
        echo "$missing" >&2
        echo "the third-party source archive does not cover the $ARCH package (lines above)" >&2
        exit 1
    fi
    echo "$ARCH: every bundled source is in the third-party archive"
done
echo "Packaged ${ARCHS[*]}: verified"
