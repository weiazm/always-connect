#!/bin/bash
# Inspect the packaged bytes, not only the build directory. No App is launched.
#
#   scripts/verify-release.sh v0.7.0 [arm64] [x86_64]
#
# Checks each named architecture's zip (default: this Mac's): checksum,
# fixed signer, version, every Mach-O file of that one architecture with
# the expected lowest macOS, bundled libraries only (check-app-bundle.sh).
# With both packages, their openconnect source lists must be identical:
# the Release carries one third-party source archive for both
# (DESIGN.md §34.2, §七十九).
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
if [ ${#ARCHS[@]} -gt 1 ]; then
    FIRST="$WORK/${ARCHS[0]}/AlwaysConnect.app/Contents/Resources/openconnect/SOURCES"
    for ARCH in "${ARCHS[@]:1}"; do
        cmp -s "$FIRST" "$WORK/$ARCH/AlwaysConnect.app/Contents/Resources/openconnect/SOURCES" || {
            diff "$FIRST" "$WORK/$ARCH/AlwaysConnect.app/Contents/Resources/openconnect/SOURCES" >&2 || true
            echo "the ${ARCHS[0]} and $ARCH packages ship different openconnect sources;" >&2
            echo "one third-party source archive cannot cover both" >&2
            exit 1
        }
    done
    echo "openconnect sources identical across ${ARCHS[*]}"
fi
test -s "$ROOT/.local-build/AlwaysConnect-$VERSION-third-party-sources.tar.gz"
echo "Packaged ${ARCHS[*]}: verified"
