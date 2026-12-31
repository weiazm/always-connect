#!/bin/bash
# Repeat timing & concurrency tests N times with zero retries on failure (C-13, DESIGN §147.3).
# Any single failed iteration aborts immediately (a rerun turning green is NOT a pass).
# Usage:
#   scripts/timing-stress-test.sh --mode rust  --runs 10   # CI rust-linux (~30s)
#   scripts/timing-stress-test.sh --mode swift --runs 10   # CI macos-harness (~90s)
#   scripts/timing-stress-test.sh --mode all   --runs 100  # Pre-release local stress run
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
MODE="rust"
RUNS=10

while [ $# -gt 0 ]; do
    case "$1" in
        --mode) MODE=$2; shift 2 ;;
        --runs) RUNS=$2; shift 2 ;;
        *) echo "usage: $0 [--mode rust|swift|all] [--runs N]" >&2; exit 2 ;;
    esac
done

case "$MODE" in rust|swift|all) ;; *) echo "invalid mode: $MODE" >&2; exit 2 ;; esac
case "$RUNS" in ''|*[!0-9]*) echo "invalid runs: $RUNS" >&2; exit 2 ;; esac
[ "$RUNS" -ge 1 ] || { echo "runs must be >= 1" >&2; exit 2; }

run_rust() {
    echo "== timing-stress (rust) x$RUNS"
    local bin
    bin=$(cd "$ROOT/core" && cargo test --lib --no-run --message-format=json | python3 -c '
import json, sys
for line in sys.stdin:
    item = json.loads(line)
    if item.get("executable") and item.get("profile", {}).get("test"):
        print(item["executable"])
')
    [ -x "$bin" ] || { echo "FAIL rust test binary missing" >&2; exit 1; }

    local filters=(
        "lock_order::tests::"
        "dns_forwarder::self_probe::tests::probe_and_upstream_updates_never_deadlock"
        "network_guard::tests::status_reads_do_not_wait_for_slow_pfctl"
        "network_guard::tests::decision_ops_wait_for_slow_pfctl_and_return_locked_truth"
        "split_proxy::tunnel::tests::snapshot_does_not_wait_while_supervisor_state_is_busy"
        "proxy_only::tests::status_view_does_not_wait_for_slow_network_update"
        "split_proxy::managed::tests::idle_watcher_"
        "oc_engine::storm_tests::stop_aborts_inflight_network_change_and_signals_child_immediately"
    )

    local i
    for i in $(seq 1 "$RUNS"); do
        if ! "$bin" --quiet ${filters[@]+"${filters[@]}"} >/dev/null 2>&1; then
            echo "FAIL timing-stress (rust) on run $i/$RUNS:" >&2
            "$bin" ${filters[@]+"${filters[@]}"} || true
            exit 1
        fi
    done
    echo "PASS timing-stress (rust) $RUNS/$RUNS"
}

run_swift() {
    echo "== timing-stress (swift SessionHarness) x$RUNS"
    local work lib
    work=$(mktemp -d)
    trap 'rm -rf "$work"' RETURN
    lib="$ROOT/core/target/release/libalwaysconnect_core.a"
    if [ ! -f "$lib" ]; then
        (cd "$ROOT/core" && cargo build --release --quiet)
    fi
    local sources=()
    local f
    for f in "$ROOT"/Sources/Helper/*.swift; do
        [ "$(basename "$f")" = HelperMain.swift ] || sources+=("$f")
    done
    swiftc -O -parse-as-library -module-name SessionHarness ${sources[@]+"${sources[@]}"} \
        "$ROOT"/Sources/Shared/*.swift "$ROOT/core/scripts/SessionHarness.swift" "$lib" \
        -o "$work/harness" 2>&1 | grep -v "was built for newer 'macOS' version" || true
    [ -x "$work/harness" ] || { echo "FAIL timing-stress swift build" >&2; exit 1; }

    local scenarios=(
        own-replace
        own-replace-mid-load
        status-reads-never-wait-for-slow-pfctl
        drop-protection-off-flushes-before-egress-restart
        drop-protection-off-mid-load
        proxy-only-mid-load
        resolve-gateway-mid-load
        update-allow-networks-mid-load
        owner-gone-mid-load
    )

    local jobs=${SESSION_JOBS:-4}
    local i s
    for i in $(seq 1 "$RUNS"); do
        local round_dir="$work/r$i"
        mkdir -p "$round_dir"
        for s in ${scenarios[@]+"${scenarios[@]}"}; do
            while [ "$(jobs -rp | wc -l)" -ge "$jobs" ]; do sleep 0.05; done
            (
                t="$round_dir/$s"
                mkdir -p "$t"
                cp "$ROOT/core/scripts/fake-pfctl.sh" "$t/pfctl"
                cp "$ROOT/core/scripts/fake-openconnect.sh" "$t/openconnect"
                chmod +x "$t/pfctl" "$t/openconnect"
                sleep_on_load=""
                [ "$s" = "own-replace-mid-load" ] && sleep_on_load="0.3"
                if ! ALWAYSCONNECT_TEST_ROOT="$t" ALWAYSCONNECT_NO_ROUTES=1 ALWAYSCONNECT_TEST_GRACE=2 \
                    FAKE_UP_SECONDS=600 FAKE_PFCTL_SLEEP_ON_LOAD="$sleep_on_load" \
                    "$work/harness" "$s" >"$t/out.log" 2>"$t/err.log"; then
                    touch "$t/failed"
                fi
            ) &
        done
        wait
        for s in ${scenarios[@]+"${scenarios[@]}"}; do
            if [ -e "$round_dir/$s/failed" ]; then
                echo "FAIL timing-stress (swift) scenario=$s on run $i/$RUNS:" >&2
                cat "$round_dir/$s/out.log" "$round_dir/$s/err.log" >&2 || true
                exit 1
            fi
        done
    done
    echo "PASS timing-stress (swift) $RUNS/$RUNS (${#scenarios[@]} scenarios each)"
}

if [ "$MODE" = "rust" ] || [ "$MODE" = "all" ]; then
    run_rust
fi
if [ "$MODE" = "swift" ] || [ "$MODE" = "all" ]; then
    run_swift
fi
