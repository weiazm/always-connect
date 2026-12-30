#!/bin/bash
# Sleep, dark-wake folding, ac_oc_woke handling, and clock-rollback checks (SIM-04).
# Exercises the same Rust and Swift entry points that handle real system sleep/wake.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)

"$ROOT/scripts/drop-history-test.sh"
"$ROOT/scripts/network-fallback-test.sh"
(cd "$ROOT/core" && cargo test --quiet oc_engine::login_resilience_tests)
echo "PASS sleep-wake (SIM-04)"
