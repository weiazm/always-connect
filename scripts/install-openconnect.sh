#!/bin/bash
# Installs the build machine's Homebrew openconnect, the source of the
# App's bundled copy (scripts/bundle-openconnect.sh, DESIGN.md §27.3 and
# §七十九). Build machines only: users' Macs never run this.
#
#   scripts/install-openconnect.sh
#
# Apple Silicon: every runtime library has a bottle, plain `brew install`.
# Intel: Homebrew ships no Intel bottle for some of them (gnutls, gmp,
# p11-kit, libunistring, gettext at the time of writing). A plain source
# build is optimised for the build machine's own CPU (-march=native) and
# could stop with an illegal instruction on an older Intel Mac, so every
# runtime formula without a usable bottle is built with --build-bottle,
# Homebrew's portable CPU baseline for bottles. Afterwards each runtime
# formula must have been poured from a bottle or built as one; anything
# else fails the build.
set -euo pipefail
export HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ENV_HINTS=1

ARCH=$(uname -m)
OS_MAJOR=$(sw_vers -productVersion | cut -d. -f1)
RUNTIME=$(brew deps --topological openconnect | tr '\n' ' ')
echo "openconnect runtime formulas: $RUNTIME"

# Formulas (of the given list) without a bottle this Mac can pour: one
# for this architecture and a macOS no newer than this one.
no_bottle() {
    brew info --json=v2 --formula "$@" | python3 -I -c '
import json, sys
arch, major = sys.argv[1], int(sys.argv[2])
names = {"catalina": 10, "big_sur": 11, "monterey": 12, "ventura": 13,
         "sonoma": 14, "sequoia": 15, "tahoe": 26}
for f in json.load(sys.stdin)["formulae"]:
    tags = (f.get("bottle") or {}).get("stable", {}).get("files", {})
    ok = "all" in tags
    for tag in tags:
        a, _, os_name = tag.rpartition("_") if tag.startswith("arm64_") else ("x86_64", "", tag)
        if a == arch and names.get(os_name, 99) <= major:
            ok = True
    if not ok:
        print(f["name"])
' "$ARCH" "$OS_MAJOR"
}

# shellcheck disable=SC2086
BUILD=$(no_bottle $RUNTIME openconnect | tr '\n' ' ')
if [ -n "${BUILD// /}" ]; then
    echo "no $ARCH bottle, building portable: $BUILD"
    # Dependencies first (topological order), so each one is already
    # present when a later formula is built and is not rebuilt natively.
    for f in $RUNTIME openconnect; do
        case " $BUILD " in *" $f "*) brew install --build-bottle "$f";; *) brew install "$f";; esac
    done
else
    brew install openconnect
fi

# Every shipped formula must be portable: poured, or built as a bottle.
# shellcheck disable=SC2086
brew info --json=v2 --installed | python3 -I -c '
import json, sys
want = set(sys.argv[1:])
bad = []
for f in json.load(sys.stdin)["formulae"]:
    if f["name"] not in want:
        continue
    want.discard(f["name"])
    inst = (f.get("installed") or [{}])[-1]
    if not (inst.get("poured_from_bottle") or inst.get("built_as_bottle")):
        bad.append(f["name"])
    else:
        how = "bottle" if inst.get("poured_from_bottle") else "built portable"
        print("  %-14s %-10s %s" % (f["name"], inst.get("version", "?"), how))
if want:
    sys.exit("not installed: " + " ".join(sorted(want)))
if bad:
    sys.exit("built for this CPU only (not portable): " + " ".join(sorted(bad)))
' $RUNTIME openconnect
command -v openconnect
openconnect --version | head -2
