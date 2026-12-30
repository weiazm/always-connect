#!/bin/bash
# Seeded random/malformed input test runner (C-11, DESIGN §147.4).
# Usage:
#   scripts/fuzz-test.sh                      # CI short run (256 iters/target)
#   scripts/fuzz-test.sh --long               # Local extended run (5000 iters x 3 seeds)
#   AC_FUZZ_SEED=0x1234 AC_FUZZ_ITERS=1000 scripts/fuzz-test.sh
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
LONG=0
if [ "${1:-}" = "--long" ]; then
    LONG=1
fi

run_seed() {
    local seed=$1 iters=$2
    echo "== fuzz_tests seed=$seed iters=$iters"
    (cd "$ROOT/core" && AC_FUZZ_SEED="$seed" AC_FUZZ_ITERS="$iters" cargo test --lib fuzz_tests)
}

if [ "$LONG" -eq 1 ]; then
    for seed in 0xAC20261230000001 0xAC20261230000002 0xAC20261230000003; do
        run_seed "$seed" "${AC_FUZZ_ITERS:-5000}"
    done
else
    run_seed "${AC_FUZZ_SEED:-0xAC20261230000001}" "${AC_FUZZ_ITERS:-256}"
fi
