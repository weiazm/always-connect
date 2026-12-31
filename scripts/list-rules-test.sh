#!/bin/bash
# The split list's rule syntax and bundled data (DESIGN.md §26.13).
# Pure logic plus the bundled files; touches no network or settings.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT
# The proxy-link parser and Cisco profile reader use the Rust static library.
MAIN=ListRulesTest
if [[ ${1:-} == --proxy-interop ]]; then
    MAIN=ManagedProxyRoutes
    shift
fi
(cd "$ROOT/core" && cargo build --locked --release --quiet)
swiftc -O -D ALWAYSCONNECT_TEST_ENV -parse-as-library "$ROOT/Sources/App/ListRules.swift" "$ROOT/Sources/App/DirectSites.swift" "$ROOT/Sources/App/ProxyRoutes.swift" "$ROOT/Sources/App/KeychainStore.swift" \
    "$ROOT/Sources/App/OnDemand.swift" "$ROOT/Sources/App/ProfileStore.swift" "$ROOT/Sources/App/DropHistory.swift" "$ROOT/Sources/App/CiscoProfiles.swift" "$ROOT"/Sources/Shared/*.swift \
    "$ROOT/core/scripts/$MAIN.swift" "$ROOT/core/target/release/libalwaysconnect_core.a" \
    -o "$WORK/test" 2>&1 | awk '!/built for newer/'
ALWAYSCONNECT_GEODATA="$ROOT/core/scripts/fixtures/geodata" "$WORK/test" "$@"
DONE=1
