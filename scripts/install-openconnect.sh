#!/bin/bash
# Installs the build machine's Homebrew openconnect, the source of the
# App's bundled copy (scripts/bundle-openconnect.sh, DESIGN.md §27.3 and
# §79.2). Build machines only: users' Macs never run this.
#
#   scripts/install-openconnect.sh
#
# Bottles only, on both architectures. Homebrew no longer builds Intel
# bottles (Tier 3 since September 2026): the current gnutls, p11-kit and
# libunistring have none, and building them from source on Intel first
# needs Python, CMake and more built from source too, which Homebrew
# refuses. A source build would also be tuned to the build machine's CPU.
# So on Intel this keeps Homebrew's formula data as the runner image has
# it (no update): those formula versions still have Intel bottles. If
# any runtime library would need a source build, this fails instead of
# building one; the way forward then is our own pinned source build.
set -euo pipefail
export HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ENV_HINTS=1
ARCH=$(uname -m)
[ "$ARCH" = x86_64 ] && export HOMEBREW_NO_AUTO_UPDATE=1

RUNTIME=$(brew deps --topological openconnect | tr '\n' ' ')
echo "openconnect runtime formulas: $RUNTIME"

# shellcheck disable=SC2086
brew install --formula $RUNTIME openconnect

# Every shipped formula must have been poured from a bottle and be the
# version this Homebrew considers current.
# shellcheck disable=SC2086
brew info --json=v2 --installed | python3 -I -c '
import json, sys
want = set(sys.argv[1:])
bad = []
for f in json.load(sys.stdin)["formulae"]:
    if f["name"] not in want:
        continue
    want.discard(f["name"])
    current = f["versions"]["stable"] + ("_%d" % f["revision"] if f.get("revision") else "")
    inst = (f.get("installed") or [{}])[-1]
    if inst.get("version") != current:
        bad.append("%s %s (formula %s)" % (f["name"], inst.get("version"), current))
    elif not inst.get("poured_from_bottle"):
        bad.append(f["name"] + " built from source, not a bottle")
    else:
        print("  %-16s %s" % (f["name"], current))
if want:
    sys.exit("not installed: " + " ".join(sorted(want)))
if bad:
    sys.exit("not a current bottle: " + "; ".join(bad))
' $RUNTIME openconnect
command -v openconnect
openconnect --version | head -2
