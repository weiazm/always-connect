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
# Homebrew's portable CPU baseline for bottles. Older copies preinstalled
# on the runner are upgraded the same way. Afterwards each runtime
# formula must be the formula's current version and have been poured
# from a bottle or built as one; anything else fails the build.
set -euo pipefail
export HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ENV_HINTS=1

# Fresh formula data, so "current" means the same thing on every build
# machine at the same moment (runner images carry an older snapshot).
brew update --quiet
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
[ -z "${BUILD// /}" ] || echo "no $ARCH bottle, building portable: $BUILD"

# One formula's state: "ok" (current version, poured or built portable),
# "redo" (installed but outdated or built for this CPU), "absent".
state() {
    brew info --json=v2 --formula "$1" | python3 -I -c '
import json, sys
f = json.load(sys.stdin)["formulae"][0]
inst = f.get("installed") or []
if not inst:
    print("absent"); sys.exit()
want = f["versions"]["stable"] + ("_%d" % f["revision"] if f.get("revision") else "")
i = inst[-1]
ok = i.get("version") == want and (i.get("poured_from_bottle") or i.get("built_as_bottle"))
print("ok" if ok else "redo")'
}

# Dependencies first (topological order), so each one is current before
# anything that links it is installed. Runner images come with older
# copies of some of these: a formula with a bottle is upgraded by
# `brew install`; one without is removed and built portable, because
# brew upgrade/reinstall have no --build-bottle.
for f in $RUNTIME openconnect; do
    case " $BUILD " in
        *" $f "*)
            case "$(state "$f")" in
                ok) echo "$f: current and portable" ;;
                redo) brew uninstall --ignore-dependencies --force "$f"
                      brew install --build-bottle "$f" ;;
                *) brew install --build-bottle "$f" ;;
            esac ;;
        *) brew install "$f" ;;
    esac
done

# Every shipped formula must be the current version and portable:
# poured from a bottle, or built as one. The arm64 and x86_64 packages
# then carry the same versions (verify-release.sh compares their
# source lists).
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
    elif not (inst.get("poured_from_bottle") or inst.get("built_as_bottle")):
        bad.append(f["name"] + " built for this CPU only")
    else:
        how = "bottle" if inst.get("poured_from_bottle") else "built portable"
        print("  %-16s %-12s %s" % (f["name"], current, how))
if want:
    sys.exit("not installed: " + " ".join(sorted(want)))
if bad:
    sys.exit("not current or not portable: " + "; ".join(bad))
' $RUNTIME openconnect
command -v openconnect
openconnect --version | head -2
