#!/bin/bash
# C-15 Four-surface display consistency matrix (DESIGN.md §146.5):
# Verifies Menu bar icon, Panel header (offscreen NSHostingView), Settings
# ConnectPage (after remoteSnapshot round-trip + offscreen render), and CLI
# `status --json` across all 12 connection states + 4 critical substates.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

cd "$ROOT"
(cd core && cargo build --release --quiet)
sed "s|group\.com\.alwaysconnect\.app|$WORK/settings|g" Sources/Shared/Models.swift > "$WORK/Models.swift"
sed 's|"/opt/cisco/|"/nonexistent/display-consistency-test/|g' Sources/App/CiscoProfiles.swift > "$WORK/CiscoProfiles.swift"
SOURCES=("$WORK/Models.swift" "$WORK/CiscoProfiles.swift")
for file in Sources/App/*.swift Sources/Shared/*.swift; do
    case "$file" in
        */AlwaysConnectApp.swift|*/Models.swift|*/CiscoProfiles.swift) ;;
        *) SOURCES+=("$file") ;;
    esac
done
swiftc -target "$(uname -m)-apple-macos15.0" -parse-as-library -module-name DisplayConsistencyHarness ${SOURCES[@]+"${SOURCES[@]}"} \
    core/scripts/DisplayConsistencyHarness.swift core/target/release/libalwaysconnect_core.a \
    -o "$WORK/DisplayConsistencyHarness" > "$WORK/swift.log" 2>&1 || { cat "$WORK/swift.log"; exit 1; }
ALWAYSCONNECT_GEODATA="$ROOT/core/scripts/fixtures/geodata" ALWAYSCONNECT_GEO_DIR="$WORK/geo" \
    "$WORK/DisplayConsistencyHarness" "$@"

# Verify AlwaysConnectApp subscribes to $pfConfirmed so menu bar icon/tooltip
# updates immediately when PF confirmation state flips (review-a #5).
python3 - "$ROOT" <<'PY'
from pathlib import Path
import sys
app = (Path(sys.argv[1]) / "Sources/App/AlwaysConnectApp.swift").read_text()
assert "HelperClient.shared.$pfConfirmed" in app, (
    "AlwaysConnectApp must subscribe to HelperClient.shared.$pfConfirmed to refresh menu bar icon/tooltip"
)
print("PASS AlwaysConnectApp subscribes to $pfConfirmed")
PY
DONE=1
