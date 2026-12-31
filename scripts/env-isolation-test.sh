#!/bin/bash
# Production environment-variable isolation & install.sh env whitelist check
# (DESIGN.md §149). Compiles production Swift + Rust without test flags and
# proves test env vars have zero effect; also verifies URL protocol rules under
# -D ALWAYSCONNECT_TEST_ENV.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/scripts/test-jail.sh"
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

(cd "$ROOT/core" && cargo build --release --quiet)

COMMON_SOURCES=(
    "$ROOT/Sources/App/UpdateChecker.swift"
    "$ROOT/Sources/App/AppQuit.swift"
    "$ROOT/Sources/App/ListRules.swift"
    "$ROOT/Sources/App/DirectSites.swift"
    "$ROOT/Sources/App/ProxyRoutes.swift"
    "$ROOT/Sources/App/KeychainStore.swift"
    "$ROOT/Sources/App/OnDemand.swift"
    "$ROOT/Sources/App/ProfileStore.swift"
    "$ROOT/Sources/App/DropHistory.swift"
    "$ROOT/Sources/App/CiscoProfiles.swift"
    "$ROOT"/Sources/Shared/*.swift
    "$ROOT/core/scripts/EnvIsolationTest.swift"
    "$ROOT/core/target/release/libalwaysconnect_core.a"
)

# Production-mode build (NO -D ALWAYSCONNECT_TEST_ENV, NO --features test-stubs).
swiftc -O -parse-as-library ${COMMON_SOURCES[@]+"${COMMON_SOURCES[@]}"} \
    -o "$WORK/prod-test" 2>&1 | awk '!/built for newer/'
[ -x "$WORK/prod-test" ] || { echo "FAIL prod-test build"; exit 1; }

# Verify production-built libalwaysconnect_core.a contains neither compiled-out var.
python3 -I - "$WORK/prod-test" <<'PY'
import pathlib, sys
raw = pathlib.Path(sys.argv[1]).read_bytes()
for forbidden in (b"ALWAYSCONNECT_TEST_PROXY_ENGINE", b"ALWAYSCONNECT_RELAY_LOG"):
    if forbidden in raw:
        sys.exit(f"FAIL production test binary still contains {forbidden.decode()}")
print("PASS prod-binary-omits-compiled-out-env-vars")
PY

ALWAYSCONNECT_GEO_FEED="http://127.0.0.1:1" \
ALWAYSCONNECT_UPDATE_URL="http://127.0.0.1:1/releases" \
ALWAYSCONNECT_GEO_DIR="$WORK/trap-geo" \
ALWAYSCONNECT_GEODATA="$WORK/trap-geodata" \
ALWAYSCONNECT_RELAY_LOG="$WORK/trap-relay.log" \
ALWAYSCONNECT_TEST_PROXY_ENGINE="$WORK/trap-proxy" \
ALWAYSCONNECT_RELEASE_SIGNER="deadbeef" \
ALWAYSCONNECT_DOWNLOAD_PREFIX="http://127.0.0.1:1/" \
ALWAYSCONNECT_INSTALL_NO_OPEN="1" \
    "$WORK/prod-test"

# Test-flag build: verifies 127.0.0.1 HTTP allowed only when opted in, external HTTP still refused.
swiftc -O -D ALWAYSCONNECT_TEST_ENV -parse-as-library ${COMMON_SOURCES[@]+"${COMMON_SOURCES[@]}"} \
    -o "$WORK/flag-test" 2>&1 | awk '!/built for newer/'
[ -x "$WORK/flag-test" ] || { echo "FAIL flag-test build"; exit 1; }
"$WORK/flag-test"
DONE=1
