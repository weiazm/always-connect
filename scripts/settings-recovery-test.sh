#!/bin/bash
# Settings recovery contract (DESIGN.md §139, F-29): unreadable settings
# are backed up verbatim, never overwritten with defaults, readable fields
# are salvaged, and the user is notified. Uses an isolated suite and temp
# backup path; touches no real settings or files.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
(cd "$ROOT/core" && cargo build --release --quiet)
sed "s|group\.com\.alwaysconnect\.app|$WORK/recoverytest|g" \
    "$ROOT/Sources/Shared/Models.swift" > "$WORK/Models.swift"
SHARED=()
for f in "$ROOT"/Sources/Shared/*.swift; do [ "$(basename "$f")" = Models.swift ] || SHARED+=("$f"); done
swiftc -O -parse-as-library \
    "$ROOT/Sources/App/ListRules.swift" \
    "$ROOT/Sources/App/DirectSites.swift" \
    "$ROOT/Sources/App/ProxyRoutes.swift" \
    "$ROOT/Sources/App/KeychainStore.swift" \
    "$ROOT/Sources/App/OnDemand.swift" \
    "$ROOT/Sources/App/ProfileStore.swift" \
    "$ROOT/Sources/App/DropHistory.swift" \
    "$ROOT/Sources/App/CiscoProfiles.swift" \
    "$WORK/Models.swift" ${SHARED[@]+"${SHARED[@]}"} \
    "$ROOT/core/scripts/SettingsRecoveryTest.swift" \
    "$ROOT/core/target/release/libalwaysconnect_core.a" \
    -o "$WORK/test" 2>&1 | grep -v "built for newer" || true
"$WORK/test" "$WORK/settings-backup.json"
DONE=1
