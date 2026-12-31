#!/bin/bash
# Runtime matrix coverage for system notifications, IOKit wake, NWPathMonitor,
# and SIGINT/SIGHUP/SIGTERM handling (spec/test-matrix.toml, DESIGN §147).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

# 1. alwaysconnect-gate SIGHUP / SIGINT / SIGTERM handler tests (Rust bin unit tests).
(cd "$ROOT/core" && cargo test --bin alwaysconnect-gate signal_handler_sets_stop_on_sighup_sigint_and_sigterm --quiet)
echo "PASS gate-signals-sighup-sigint-sigterm"

# 2. HelperMain SIGINT handling in `run-once` (non-root fake openconnect).
(cd "$ROOT/core" && cargo build --release --quiet)
HELPER="$WORK/AlwaysConnectHelper"
swiftc -O -parse-as-library -module-name AlwaysConnectHelper \
    "$ROOT"/Sources/Helper/*.swift "$ROOT"/Sources/Shared/*.swift \
    "$ROOT/core/target/release/libalwaysconnect_core.a" \
    -o "$HELPER" 2>&1 | awk '!/was built for newer/'
[ -x "$HELPER" ] || { echo "FAIL helper build"; exit 1; }

T="$WORK/helper-sigint"
mkdir -p "$T/support"
cp "$ROOT/core/scripts/fake-openconnect.sh" "$T/openconnect"
cp "$ROOT/core/scripts/fake-pfctl.sh" "$T/pfctl"
chmod +x "$T/openconnect" "$T/pfctl"
set +e
(
    printf 'pw\n' | ALWAYSCONNECT_TEST_ROOT="$T" ALWAYSCONNECT_NO_ROUTES=1 FAKE_UP_SECONDS=60 \
        "$HELPER" run-once --server vpn.example --user u --phys en0 --openconnect "$T/openconnect" \
        --support-dir "$T/support" --no-routes > "$T/run.log" 2>&1 &
    PID=$!
    for _ in $(seq 1 40); do
        grep -q '^STATE ' "$T/run.log" 2>/dev/null && break
        kill -0 "$PID" 2>/dev/null || break
        sleep 0.1
    done
    kill -INT "$PID" 2>/dev/null || true
    for _ in $(seq 1 150); do
        kill -0 "$PID" 2>/dev/null || break
        sleep 0.1
    done
    if kill -0 "$PID" 2>/dev/null; then
        echo "TIMEOUT: HelperMain run-once did not exit within 15 s after SIGINT" >&2
        kill -9 "$PID" 2>/dev/null || true
        wait "$PID" 2>/dev/null || true
        exit 124
    fi
    wait "$PID"
)
RC=$?
set -e
if [ "$RC" -eq 0 ]; then
    echo "PASS helper-main-sigint-clean-exit"
else
    echo "FAIL helper-main-sigint-clean-exit (rc=$RC)"
    cat "$T/run.log" || true
    exit 1
fi

# 3. App & Helper notification/monitor matrix harness.
sed "s|group\.com\.alwaysconnect\.app|$WORK/settings|g" "$ROOT/Sources/Shared/Models.swift" > "$WORK/Models.swift"
sed 's|"/opt/cisco/|"/nonexistent/notify-matrix/|g' "$ROOT/Sources/App/CiscoProfiles.swift" > "$WORK/CiscoProfiles.swift"
SOURCES=("$WORK/Models.swift" "$WORK/CiscoProfiles.swift" "$ROOT/Sources/Helper/SystemWake.swift")
for file in "$ROOT"/Sources/App/*.swift "$ROOT"/Sources/Shared/*.swift; do
    case "$file" in
        */AlwaysConnectApp.swift|*/Models.swift|*/CiscoProfiles.swift) ;;
        *) SOURCES+=("$file") ;;
    esac
done
swiftc -O -target "$(uname -m)-apple-macos15.0" -parse-as-library -module-name NotifyMatrixTest \
    ${SOURCES[@]+"${SOURCES[@]}"} "$ROOT/core/scripts/NotifyMatrixTest.swift" \
    "$ROOT/core/target/release/libalwaysconnect_core.a" \
    -o "$WORK/NotifyMatrixTest" 2>&1 | awk '!/was built for newer/'
[ -x "$WORK/NotifyMatrixTest" ] || { echo "FAIL notify harness build"; exit 1; }
"$WORK/NotifyMatrixTest"
DONE=1
