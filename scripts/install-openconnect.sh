#!/bin/bash
# Installs the build machine's Homebrew openconnect, the source of the
# App's bundled copy (scripts/bundle-openconnect.sh, DESIGN.md §27.3 and
# §79.2). Build machines only: users' Macs never run this.
#
#   scripts/install-openconnect.sh
#
# Intel CI and releases use the same pinned Homebrew core snapshot. A
# runner may have older formulas installed, but disabling auto-update
# alone leaves the rolling Homebrew API in use (DESIGN §79.2).
set -euo pipefail
export HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ENV_HINTS=1
INSTALL_OPTIONS=(--formula)
if [ "$(uname -m)" = x86_64 ]; then
    export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_FROM_API=1
    export HOMEBREW_NO_INSTALLED_DEPENDENTS_CHECK=1
    CORE_URL=https://github.com/Homebrew/homebrew-core.git
    # These Intel bottle versions are the ones used in v0.7.7.
    CORE_REVISION=2881ed801408e20236ebd2d883ac7eaca3769485
    CORE_TAP=$(brew --repository homebrew/core)
    if [ ! -e "$CORE_TAP/.git" ]; then
        git init --quiet "$CORE_TAP"
        git -C "$CORE_TAP" remote add origin "$CORE_URL"
    fi
    if [ -n "$(git -C "$CORE_TAP" status --porcelain)" ]; then
        echo 'Homebrew core has local changes; refusing to switch formulas' >&2
        exit 1
    fi
    git -C "$CORE_TAP" fetch --quiet --depth=1 "$CORE_URL" "$CORE_REVISION"
    git -C "$CORE_TAP" checkout --quiet --detach "$CORE_REVISION"
    echo "Intel Homebrew core snapshot: $CORE_REVISION"
    INSTALL_OPTIONS+=(--force-bottle)
fi

RUNTIME=$(brew deps --topological openconnect | tr '\n' ' ')
echo "openconnect runtime formulas: $RUNTIME"

# shellcheck disable=SC2086
brew install ${INSTALL_OPTIONS[@]+"${INSTALL_OPTIONS[@]}"} $RUNTIME openconnect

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
