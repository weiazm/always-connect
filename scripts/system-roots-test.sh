#!/bin/bash
# Direct-login CA bundle check (DESIGN.md §137, F-17): Apple built-in roots
# plus admin-trusted CAs from /Library/Keychains/System.keychain; never user
# trust, never non-CA leaves, never hostname-scoped overrides, never disabled
# verification. Uses synthetic certificates and loopback sockets only.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
HELPER=${1:-$ROOT/.local-build/AlwaysConnectHelper}
WORK=$(mktemp -d)
PIDS=()
DONE=0
cleanup() {
    local rc=$?
    set +e
    for p in "${PIDS[@]:-}"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
    rm -rf "$WORK"
    [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1
    exit "$rc"
}
trap cleanup EXIT

LIB="$ROOT/core/target/release/libalwaysconnect_core.a"
if [ ! -f "$LIB" ]; then
    (cd "$ROOT/core" && cargo build --release --quiet)
fi
swiftc -O -parse-as-library -module-name SystemRootsTest \
    "$ROOT/Sources/Shared/PrivatePipe.swift" \
    "$ROOT/Sources/Helper/SystemRoots.swift" \
    "$ROOT/core/scripts/SystemRootsTest.swift" \
    "$LIB" -o "$WORK/test" 2>&1 | grep -v "was built for newer 'macOS' version" || true
[ -x "$WORK/test" ] || { echo "FAIL system-roots test build"; exit 1; }

ssl() { /usr/bin/openssl "$@" >/dev/null 2>&1; }
ssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=Private Company Test CA' \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$WORK/ca.key" -out "$WORK/ca.pem"
ssl req -newkey rsa:2048 -nodes -subj '/CN=localhost' \
    -keyout "$WORK/server.key" -out "$WORK/server.csr"
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > "$WORK/server.ext"
ssl x509 -req -in "$WORK/server.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial \
    -days 2 -extfile "$WORK/server.ext" -out "$WORK/server.pem"

"$WORK/test" "$WORK/ca.pem" "$WORK/server.pem" "$WORK/apple-only.pem" "$WORK/merged.pem" "$WORK"

# End-to-end check with real openconnect when the Helper binary is present.
if [ -x "$HELPER" ]; then
    PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
    python3 -I "$ROOT/core/scripts/mock-anyconnect.py" "$PORT" "$WORK/server.pem" "$WORK/server.key" "$WORK/ca.pem" \
        > "$WORK/mock.log" 2>&1 &
    PIDS+=($!)
    for _ in $(seq 1 20); do nc -z 127.0.0.1 "$PORT" 2>/dev/null && break; sleep 0.25; done
    OCARG=(); [ -n "${ALWAYSCONNECT_TEST_OPENCONNECT:-}" ] && OCARG=(--openconnect "$ALWAYSCONNECT_TEST_OPENCONNECT")

    # Control: Apple roots alone must reject the private CA gateway.
    set +e
    printf 'testpass\n' | "$HELPER" run-once --server "https://localhost:$PORT" --user testuser \
        ${OCARG[@]+"${OCARG[@]}"} --cafile "$WORK/apple-only.pem" --script /usr/bin/true --max-attempts 1 --no-routes \
        --cookie-store "$WORK/rej.json" --support-dir "$WORK/rej" > "$WORK/rej.out" 2>&1
    set -e
    grep -q '^STATE .*Cisco 网关证书校验失败' "$WORK/rej.out" || {
        echo "FAIL apple-only CA bundle did not reject private CA gateway"
        tail -20 "$WORK/rej.out"
        exit 1
    }
    echo "PASS apple-only CA bundle rejects private CA gateway"

    # Merged bundle: Apple roots + admin-trusted private CA succeeds and captures cookie.
    set +e
    printf 'testpass\n' | "$HELPER" run-once --server "https://localhost:$PORT" --user testuser \
        ${OCARG[@]+"${OCARG[@]}"} --cafile "$WORK/merged.pem" --script /usr/bin/true --max-attempts 1 --no-routes \
        --cookie-store "$WORK/ok.json" --support-dir "$WORK/ok" > "$WORK/ok.out" 2>&1
    set -e
    grep -q mockcookie123 "$WORK/ok.json" 2>/dev/null || {
        echo "FAIL merged CA bundle did not authenticate against private CA gateway"
        tail -20 "$WORK/ok.out"
        exit 1
    }
    echo "PASS merged Apple + admin-trusted CA bundle authenticates private CA gateway"
fi
DONE=1
