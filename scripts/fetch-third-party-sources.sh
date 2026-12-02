#!/bin/bash
# Downloads the corresponding source of every LGPL/GPL component the App
# ships (OpenConnect and the libraries it loads), exactly the versions
# listed in the App's openconnect/SOURCES, and checks each SHA-256
# (DESIGN.md §三十四, THIRD_PARTY_NOTICES.md). Whoever hands the App to
# someone else keeps these archives next to it, or gives them on request.
#
#   scripts/fetch-third-party-sources.sh <out-dir> [SOURCES file...]
#
# SOURCES defaults to .local-build/AlwaysConnect.app's, then the
# installed /Applications/AlwaysConnect.app's. Several lists (the arm64
# and the x86_64 package's, DESIGN.md §七十九) are merged: one archive
# then holds every version either package ships.
set -euo pipefail
OUT=${1:?usage: fetch-third-party-sources.sh <out-dir> [SOURCES...]}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
LIST=${2:-}
if [ $# -gt 2 ]; then
    shift
    for f in "$@"; do [ -f "$f" ] || { echo "no SOURCES file $f" >&2; exit 2; }; done
    mkdir -p "$OUT"
    # The header once (first list's), then every other line once, in order.
    { head -1 "$1"; for f in "$@"; do tail -n +2 "$f"; done | awk 'NF && !seen[$0]++'; } > "$OUT/SOURCES.merged"
    LIST="$OUT/SOURCES.merged"
fi
for c in "$ROOT/.local-build/AlwaysConnect.app/Contents/Resources/openconnect/SOURCES" \
         /Applications/AlwaysConnect.app/Contents/Resources/openconnect/SOURCES; do
    [ -z "$LIST" ] && [ -f "$c" ] && LIST=$c
done
[ -n "$LIST" ] && [ -f "$LIST" ] || { echo "no SOURCES file (build the App first or pass one)" >&2; exit 2; }

# ALWAYSCONNECT_SOURCES_CACHE: a folder with an earlier release's archives
# (the release workflow unpacks the previous Release's source archive
# there). Used only when the upstream download fails, and only for a file
# whose SHA-256 the list gives and the copy matches: v0.6.8's release found
# the openconnect host unresolvable (its DNSSEC signatures had expired).
from_cache() { # file sha256
    local copy
    copy=${ALWAYSCONNECT_SOURCES_CACHE:-}/$(basename "$1")
    [ -n "${ALWAYSCONNECT_SOURCES_CACHE:-}" ] && [ "$2" != "-" ] && [ -f "$copy" ] || return 1
    [ "$(shasum -a 256 "$copy" | cut -d' ' -f1)" = "$2" ] || return 1
    cp "$copy" "$1" && echo "   $(basename "$1"): upstream download failed, used the earlier release's identical copy"
}
get() { curl -fsSL --retry 2 --connect-timeout 20 --max-time "${FETCH_MAX_TIME:-900}" -o "$2.part" "$1" && mv "$2.part" "$2"; }
mkdir -p "$OUT"
cp "$LIST" "$OUT/SOURCES"
rm -f "$OUT/SOURCES.merged"
LIST="$OUT/SOURCES"
bad=0
while read -r formula version url sum; do
    case "$formula" in ''|'#'*) continue;; esac
    [ "$url" = unknown ] && { echo "?? $formula $version: source unknown, see https://formulae.brew.sh/formula/$formula" >&2; bad=1; continue; }
    file="$OUT/$(basename "${url%%\?*}")"
    if [ ! -f "$file" ]; then
        # GNU's mirror redirector sometimes hands out a dead mirror: fall
        # back to the main GNU server.
        get "$url" "$file" || { case "$url" in *ftpmirror.gnu.org/*)
            get "https://ftp.gnu.org/gnu/${url#*ftpmirror.gnu.org/}" "$file";; *) false;; esac; } ||
            from_cache "$file" "$sum" ||
            { echo "!! $formula $version: download failed ($url)" >&2; bad=1; continue; }
    fi
    if [ "$sum" != "-" ] && [ "$(shasum -a 256 "$file" | cut -d' ' -f1)" != "$sum" ]; then
        echo "!! $formula $version: checksum mismatch for $file" >&2; bad=1
    else
        echo "ok $formula $version $(basename "$file")"
    fi
done < "$LIST"
# Homebrew patches applied on top, if any (listed as "#  patch" lines).
grep '^#  patch' "$LIST" | while read -r _ _ formula url sum; do
    [ "$url" = inline ] && { echo "note: $formula has an inline Homebrew patch, see its formula" ; continue; }
    patch="$OUT/$formula-$(basename "${url%%\?*}")"
    { get "$url" "$patch" || from_cache "$patch" "$sum"; } && echo "ok patch $formula $(basename "$url")"
done || true
exit $bad
