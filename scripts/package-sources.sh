#!/bin/bash
# The Release's one third-party source archive (DESIGN.md §34.2, §36.4):
# the LGPL/GPL corresponding source of every version either package ships,
# fetched and checked against the packages' openconnect/SOURCES lists.
#
#   scripts/package-sources.sh <version> <SOURCES file>...
#
# Writes .local-build/AlwaysConnect-<version>-third-party-sources.tar.gz.
# Run by package-release.sh for a local package, and by the release's
# publish job once both architectures are packaged (DESIGN.md §八十二).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VERSION=${1:?usage: package-sources.sh <version> <SOURCES>...}
shift
[ "$#" -ge 1 ] || { echo "usage: package-sources.sh <version> <SOURCES>..." >&2; exit 2; }
case "$VERSION" in *[!0-9.]*|'') echo "invalid version $VERSION" >&2; exit 2;; esac
SRC_DIR="$ROOT/.local-build/third-party-sources-$VERSION"
SRC_TAR="$ROOT/.local-build/AlwaysConnect-$VERSION-third-party-sources.tar.gz"
mkdir -p "$ROOT/.local-build"
rm -rf "$SRC_DIR" "$SRC_TAR"
if "$ROOT/scripts/fetch-third-party-sources.sh" "$SRC_DIR" "$@"; then
    # Do not record the builder account or its macOS file metadata.
    /usr/bin/tar --uid 0 --gid 0 --uname root --gname wheel --no-mac-metadata \
        --no-xattrs --no-acls --no-fflags \
        -czf "$SRC_TAR" -C "$(dirname "$SRC_DIR")" "$(basename "$SRC_DIR")"
    rm -rf "$SRC_DIR"
    echo "packaged $SRC_TAR"
else
    echo "third-party sources incomplete (see above): fix before publishing; the Release must carry them" >&2
    exit 1
fi
