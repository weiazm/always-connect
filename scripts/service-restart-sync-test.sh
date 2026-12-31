#!/bin/bash
# Unit harness for unified background-service restart state re-read (DESIGN §162).
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$work"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

python3 "$repo/core/scripts/service-restart-sync-fixture.py" "$repo" "$work/Client.swift"
extra=()
link_flags=()
if [ -f "$repo/Sources/App/ServiceSync.swift" ]; then
    cargo build --manifest-path "$repo/core/Cargo.toml" --release --lib >/dev/null
    extra+=("$repo/Sources/App/ServiceSync.swift")
    link_flags+=("$repo/core/target/release/libalwaysconnect_core.a")
fi
swiftc -target "$(uname -m)-apple-macos15.0" -parse-as-library -module-name ServiceRestartSyncHarness \
    "$work/Client.swift" ${extra[@]+"${extra[@]}"} "$repo/core/scripts/ServiceRestartSyncHarness.swift" \
    ${link_flags[@]+"${link_flags[@]}"} -o "$work/check"
"$work/check"
DONE=1
