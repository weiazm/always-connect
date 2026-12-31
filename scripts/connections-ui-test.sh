#!/bin/bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

cd "$ROOT"
(cd core && cargo build --release --quiet)
sed "s|group\.com\.alwaysconnect\.app|$WORK/settings|g" Sources/Shared/Models.swift > "$WORK/Models.swift"
sed 's|"/opt/cisco/|"/nonexistent/connections-ui-test/|g' Sources/App/CiscoProfiles.swift > "$WORK/CiscoProfiles.swift"
SOURCES=("$WORK/Models.swift" "$WORK/CiscoProfiles.swift")
for file in Sources/App/*.swift Sources/Shared/*.swift; do
    case "$file" in
        */AlwaysConnectApp.swift|*/Models.swift|*/CiscoProfiles.swift) ;;
        *) SOURCES+=("$file") ;;
    esac
done
swiftc -D ALWAYSCONNECT_TEST_ENV -target "$(uname -m)-apple-macos15.0" -parse-as-library -module-name ConnectionsUITest ${SOURCES[@]+"${SOURCES[@]}"} \
    core/scripts/ConnectionsUITest.swift core/scripts/NetworkCardTest.swift core/scripts/UpdatePreviewRender.swift core/target/release/libalwaysconnect_core.a \
    -o "$WORK/ConnectionsUITest" > "$WORK/swift.log" 2>&1 || { cat "$WORK/swift.log"; exit 1; }
ALWAYSCONNECT_GEODATA="$ROOT/core/scripts/fixtures/geodata" ALWAYSCONNECT_GEO_DIR="$WORK/geo" \
    "$WORK/ConnectionsUITest" --settings -AppleShowScrollBars Always

codesign --force --sign - --identifier com.example.proxy-health-test "$WORK/ConnectionsUITest"
# A settings domain given as a file path keeps returning the values the file had
# when this process first opened it (DESIGN §168.1): every process that writes
# settings starts without the file the previous one left.
rm -f "$WORK/settings.plist"
AC_PROXY_HEALTH_MARKER="$WORK/health-result" "$WORK/ConnectionsUITest"
DONE=1
