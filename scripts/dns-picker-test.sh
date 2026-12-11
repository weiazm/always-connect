#!/bin/bash
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
(cd "$root/core" && cargo build --release --quiet)
swiftc -O -parse-as-library "$root/Sources/Shared/EgressProtection.swift" \
    "$root/Sources/App/RouteDNSDraft.swift" "$root/Sources/App/DNSPickerHistory.swift" \
    "$root/core/scripts/DNSPickerTest.swift" "$root/core/target/release/libalwaysconnect_core.a" \
    -framework Security -framework SystemConfiguration -o "$work/test"
"$work/test"
