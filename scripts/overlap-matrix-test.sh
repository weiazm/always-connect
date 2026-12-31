#!/bin/bash
# Table-driven slow-command overlap matrix (DESIGN §145).
# Exercises HelperSession + NetworkGuard + CLIOrchestrator with controllable
# slow pfctl windows crossed with user & system actions.
# Usage:
#   scripts/overlap-matrix-test.sh [--profile full|ci] [--shard K/N] [--phase P] [--action A] [--jobs J] [--repeat R] [--list]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PROFILE="full"
SHARD=""
FILTER_PHASE=""
FILTER_ACTION=""
JOBS="${OVERLAP_JOBS:-2}"
REPEAT="${OVERLAP_REPEAT:-1}"
LIST_ONLY=0
NO_BUILD=0

while [ $# -gt 0 ]; do
    case "$1" in
        --profile) PROFILE="$2"; shift 2 ;;
        --shard) SHARD="$2"; shift 2 ;;
        --phase) FILTER_PHASE="$2"; shift 2 ;;
        --action) FILTER_ACTION="$2"; shift 2 ;;
        --jobs) JOBS="$2"; shift 2 ;;
        --repeat) REPEAT="$2"; shift 2 ;;
        --list) LIST_ONLY=1; shift ;;
        --no-build) NO_BUILD=1; shift ;;
        *) echo "Unknown arg: $1" >&2; exit 2 ;;
    esac
done
case "$PROFILE" in
    full|ci) ;;
    *) echo "Unknown profile: $PROFILE (expected full or ci)" >&2; exit 2 ;;
esac

WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

LIB="$ROOT/core/target/release/libalwaysconnect_core.a"
if [ "$NO_BUILD" = "0" ] || [ ! -f "$LIB" ]; then
    CARGO_JOBS="${OVERLAP_CARGO_JOBS:-2}"
    (cd "$ROOT/core" && nice -n 10 cargo build --release --quiet -j "$CARGO_JOBS")
fi

SOURCES=()
for f in "$ROOT"/Sources/Helper/*.swift; do
    [ "$(basename "$f")" = HelperMain.swift ] || SOURCES+=("$f")
done
nice -n 10 swiftc -O -parse-as-library -module-name OverlapMatrixHarness ${SOURCES[@]+"${SOURCES[@]}"} \
    "$ROOT"/Sources/Shared/*.swift "$ROOT/core/scripts/OverlapMatrixHarness.swift" "$LIB" \
    -o "$WORK/harness" 2>&1 | grep -v "was built for newer 'macOS' version" || true
[ -x "$WORK/harness" ] || { echo "FAIL build"; exit 1; }

ALL_CELLS=()
while IFS= read -r line; do
    [ -n "$line" ] || continue
    p=${line%% *}
    a=${line#* }
    if [ -n "$FILTER_PHASE" ] && [ "$p" != "$FILTER_PHASE" ]; then continue; fi
    if [ -n "$FILTER_ACTION" ] && [ "$a" != "$FILTER_ACTION" ]; then continue; fi
    ALL_CELLS+=("$line")
done < <("$WORK/harness" --list)

if [ "$PROFILE" = "ci" ] && [ -z "$FILTER_PHASE" ] && [ -z "$FILTER_ACTION" ]; then
    # Representative CI subset: keep every high-risk disconnect/drop/network-change/status
    # action across every phase, plus round-robin coverage so every action appears at least once.
    CI_CELLS=()
    while IFS= read -r line; do
        [ -n "$line" ] && CI_CELLS+=("$line")
    done < <(printf '%s\n' ${ALL_CELLS[@]+"${ALL_CELLS[@]}"} | python3 -c '
import sys
cells = [line.strip().split(" ", 1) for line in sys.stdin if line.strip()]
priority_actions = {"status", "disconnect", "drop-off", "connect-switch", "network-change"}
chosen = []
seen = set()
covered_actions = set()
for p, a in cells:
    if a in priority_actions:
        chosen.append((p, a))
        seen.add((p, a))
        covered_actions.add(a)
for idx, (p, a) in enumerate(cells):
    if (p, a) in seen:
        continue
    if a not in covered_actions:
        chosen.append((p, a))
        seen.add((p, a))
        covered_actions.add(a)
for p, a in chosen:
    print(f"{p} {a}")
')
    ALL_CELLS=(${CI_CELLS[@]+"${CI_CELLS[@]}"})
fi

CELLS=()
if [ -n "$SHARD" ]; then
    K=${SHARD%%/*}
    N=${SHARD#*/}
    idx=0
    for cell in ${ALL_CELLS[@]+"${ALL_CELLS[@]}"}; do
        if [ $(( idx % N + 1 )) -eq "$K" ]; then
            CELLS+=("$cell")
        fi
        idx=$((idx + 1))
    done
else
    CELLS=(${ALL_CELLS[@]+"${ALL_CELLS[@]}"})
fi

if [ "$LIST_ONLY" = "1" ]; then
    printf '%s\n' ${CELLS[@]+"${CELLS[@]}"}
    DONE=1
    exit 0
fi

TOTAL=${#CELLS[@]}
echo "Running $TOTAL cells x $REPEAT repeat(s) with jobs=$JOBS${SHARD:+ shard=$SHARD}"

run_cell() {
    local run_id=$1 phase=$2 action=$3
    local key="${run_id}_${phase}__${action}"
    local T="$WORK/$key"
    mkdir -p "$T"
    cp "$ROOT/core/scripts/fake-pfctl.sh" "$T/pfctl"
    cp "$ROOT/core/scripts/fake-openconnect.sh" "$T/openconnect"
    chmod +x "$T/pfctl" "$T/openconnect"
    local t0 t1
    t0=$(date +%s)
    if ! ALWAYSCONNECT_TEST_ROOT="$T" ALWAYSCONNECT_NO_ROUTES=1 ALWAYSCONNECT_TEST_GRACE=2 FAKE_UP_SECONDS=600 \
        nice -n 10 "$WORK/harness" "$phase" "$action" > "$T/stdout.log" 2> "$T/stderr.log"; then
        t1=$(date +%s)
        touch "$T/failed"
        {
            echo "FAIL [$run_id] $phase x $action ($((t1 - t0))s)"
            sed 's/^/  /' "$T/stdout.log"
            echo "  pfctl.log:"
            sed 's/^/    /' "$T/pfctl.log" 2>/dev/null || true
            echo "  stderr tail:"
            tail -10 "$T/stderr.log" | sed 's/^/    /' 2>/dev/null || true
        } > "$WORK/$key.report"
    else
        t1=$(date +%s)
        echo "PASS [$run_id] $phase x $action ($((t1 - t0))s)" > "$WORK/$key.report"
    fi
}

STARTED=$(date +%s)
for r in $(seq 1 "$REPEAT"); do
    for cell in ${CELLS[@]+"${CELLS[@]}"}; do
        p=${cell%% *}
        a=${cell#* }
        while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do sleep 0.05; done
        run_cell "$r" "$p" "$a" &
    done
done
wait

PASSED=0
FAILED=0
for r in $(seq 1 "$REPEAT"); do
    for cell in ${CELLS[@]+"${CELLS[@]}"}; do
        p=${cell%% *}
        a=${cell#* }
        key="${r}_${p}__${a}"
        if [ -e "$WORK/$key/failed" ]; then
            FAILED=$((FAILED + 1))
            cat "$WORK/$key.report"
        else
            PASSED=$((PASSED + 1))
        fi
    done
done
ELAPSED=$(( $(date +%s) - STARTED ))
echo "overlap-matrix summary: total=$((PASSED + FAILED)) passed=$PASSED failed=$FAILED elapsed=${ELAPSED}s"
[ "$FAILED" -eq 0 ]
DONE=1
