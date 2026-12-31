#!/bin/bash
# Unified 7-protocol real loopback interop test for the minimal sing-box proxy engine
# (spec/sing-box-proxy.md §2, §5, §8):
#   - Trojan, Hysteria2 (plain + salamander), VLESS-Reality, AnyTLS, SS2022, TUIC v5, VMess-WS & WSS
#   - Leaf DER SHA-256 pinning: valid pin, wrong pin, same-key re-signed leaf, and CA (non-leaf) pin
#   - Shared single sing-box process serving all 9 entrances (PID count == 1)
#   - TCP bidirectional + UDP ASSOCIATE (all UDP-capable protocols)
#   - Handover reuse, physical network loss recovery, bad-node isolation, in-flight stream survival
#   - Trojan classified retry (0x81/0x82/0x01 never retry tunnel; 0x83/0x84 retry & prefer 60s)
# Touches only loopback and a temporary directory.
set -euo pipefail
umask 077

ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
PIDS=()
DONE=0

cleanup() {
    local rc=$?
    set +e
    for p in "${PIDS[@]:-}"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    rm -rf "$WORK"
    [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1
    exit "$rc"
}
trap cleanup EXIT

# shellcheck source=../third_party/sing-box/VERSION
. "$ROOT/third_party/sing-box/VERSION"
CACHE_DIR=${PROXY_ENGINE_CACHE_DIR:-"$ROOT/.local-build/sing-box-cache"}
OUT_DIR="$WORK/engine-out"
SERVER_BIN="$CACHE_DIR/sing-box-test-server-${UPSTREAM_VERSION}-$(uname -s | tr '[:upper:]' '[:lower:]')-$(uname -m)"

echo "== 1 build minimal proxy engine + test-only sing-box reference server"
if [ -x "$SERVER_BIN" ]; then
    PROXY_ENGINE_CACHE_DIR="$CACHE_DIR" \
        bash "$ROOT/scripts/bundle-proxy-engine.sh" "$OUT_DIR" -
else
    PROXY_ENGINE_CACHE_DIR="$CACHE_DIR" \
    PROXY_ENGINE_BUILD_TEST_SERVER="$SERVER_BIN" \
        bash "$ROOT/scripts/bundle-proxy-engine.sh" "$OUT_DIR" -
fi
ENGINE_BIN="$OUT_DIR/bin/alwaysconnect-proxy"
[ -x "$ENGINE_BIN" ] || { echo "engine binary missing: $ENGINE_BIN" >&2; exit 1; }
[ -x "$SERVER_BIN" ] || { echo "test server binary missing: $SERVER_BIN" >&2; exit 1; }

echo "== 2 generate CA + leaf + same-key re-signed leaf + Reality keypair"
sha256_der() {
    if command -v sha256sum >/dev/null 2>&1; then
        openssl x509 -in "$1" -outform DER | sha256sum | awk '{print tolower($1)}'
    else
        openssl x509 -in "$1" -outform DER | shasum -a 256 | awk '{print tolower($1)}'
    fi
}

# CA cert
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$WORK/ca.key" -out "$WORK/ca.crt" \
    -days 2 -nodes -subj "/CN=Test Interop CA" 2>/dev/null
CA_PIN=$(sha256_der "$WORK/ca.crt")

# Leaf key + CSR (RSA-2048 so Reality handshake target cert length matches real HTTPS servers)
openssl genrsa -out "$WORK/leaf.key" 2048 2>/dev/null
openssl req -new -key "$WORK/leaf.key" -out "$WORK/leaf.csr" -subj "/CN=localhost" 2>/dev/null
cat > "$WORK/leaf.ext" <<'EOF'
subjectAltName=DNS:localhost,IP:127.0.0.1
basicConstraints=CA:FALSE
EOF

# Leaf cert #1 (served by test server)
openssl x509 -req -in "$WORK/leaf.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" \
    -CAcreateserial -out "$WORK/leaf.crt" -days 2 -extfile "$WORK/leaf.ext" 2>/dev/null
cat "$WORK/leaf.crt" "$WORK/ca.crt" > "$WORK/fullchain.crt"
LEAF_PIN=$(sha256_der "$WORK/leaf.crt")

# Leaf cert #2 (exact SAME public/private key, different serial -> tests leaf DER vs SPKI pinning!)
openssl x509 -req -in "$WORK/leaf.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" \
    -CAcreateserial -out "$WORK/resigned.crt" -days 3 -extfile "$WORK/leaf.ext" 2>/dev/null
RESIGNED_PIN=$(sha256_der "$WORK/resigned.crt")
[ "$LEAF_PIN" != "$RESIGNED_PIN" ] || { echo "resigned leaf pin unexpectedly matched" >&2; exit 1; }

# Reality keypair
REALITY_OUT=$("$SERVER_BIN" generate reality-keypair)
REALITY_PRIV=$(echo "$REALITY_OUT" | awk '/PrivateKey:/ {print $2}')
REALITY_PUB=$(echo "$REALITY_OUT" | awk '/PublicKey:/ {print $2}')
REALITY_SID="a1b2c3d4"

echo "== 3 start loopback TLS responders (probe target + Reality handshake target)"
PORTS_FILE="$WORK/ports.json"
python3 - "$WORK/fullchain.crt" "$WORK/leaf.key" "$PORTS_FILE" <<'PY' &
import json, socket, ssl, sys, threading

cert, key, out_path = sys.argv[1:4]

# 1. Probe responder: reads TLS ClientHello, replies with a valid TLS handshake record header (0x16)
probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
probe_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
probe_sock.bind(("127.0.0.1", 0))
probe_sock.listen(64)
probe_port = probe_sock.getsockname()[1]

def serve_probe():
    while True:
        try:
            conn, _ = probe_sock.accept()
        except OSError:
            break
        def handle(c):
            try:
                c.settimeout(3)
                c.recv(1024)
                c.sendall(b"\x16\x03\x03\x00\x02\x02\x00")
            except Exception:
                pass
            finally:
                c.close()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()

# 2. Real TLS 1.3 server on loopback for Reality handshake fallback
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.set_alpn_protocols(["h2", "http/1.1"])
ctx.load_cert_chain(cert, key)
reality_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
reality_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
reality_sock.bind(("127.0.0.1", 0))
reality_sock.listen(64)
reality_port = reality_sock.getsockname()[1]

def serve_reality():
    while True:
        try:
            raw, _ = reality_sock.accept()
        except OSError:
            break
        def handle(r):
            try:
                r.settimeout(3)
                with ctx.wrap_socket(r, server_side=True) as tls:
                    tls.recv(1024)
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            except Exception:
                pass
            finally:
                try:
                    r.close()
                except Exception:
                    pass
        threading.Thread(target=handle, args=(raw,), daemon=True).start()

# Reserve 9 free loopback ports (TCP/UDP) for sing-box inbounds
def free_port(kind):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p

ports = {
    "probe_tls_port": probe_port,
    "reality_handshake_port": reality_port,
    "hy2_port": free_port(socket.SOCK_DGRAM),
    "hy2_obfs_port": free_port(socket.SOCK_DGRAM),
    "trojan_port": free_port(socket.SOCK_STREAM),
    "vless_port": free_port(socket.SOCK_STREAM),
    "anytls_port": free_port(socket.SOCK_STREAM),
    "ss_port": free_port(socket.SOCK_STREAM),
    "tuic_port": free_port(socket.SOCK_DGRAM),
    "vmess_ws_port": free_port(socket.SOCK_STREAM),
    "vmess_wss_port": free_port(socket.SOCK_STREAM),
}
with open(out_path, "w") as f:
    json.dump(ports, f)

t1 = threading.Thread(target=serve_probe, daemon=True)
t2 = threading.Thread(target=serve_reality, daemon=True)
t1.start()
t2.start()
t1.join()
PY
PY_PID=$!
PIDS+=("$PY_PID")

for _ in $(seq 1 40); do
    [ -s "$PORTS_FILE" ] && break
    sleep 0.1
done
[ -s "$PORTS_FILE" ] || { echo "helper TLS responders did not start" >&2; exit 1; }

echo "== 4 start reference sing-box server with all 7 protocols (9 endpoints)"
SERVER_CFG="$WORK/server.json"
MANIFEST="$WORK/manifest.json"
python3 - "$PORTS_FILE" "$WORK/fullchain.crt" "$WORK/leaf.key" \
    "$LEAF_PIN" "$RESIGNED_PIN" "$CA_PIN" \
    "$REALITY_PRIV" "$REALITY_PUB" "$REALITY_SID" \
    "$SERVER_CFG" "$MANIFEST" <<'PY'
import base64, json, os, sys, uuid

(ports_file, cert, key, leaf_pin, resigned_pin, ca_pin,
 r_priv, r_pub, r_sid, cfg_out, manifest_out) = sys.argv[1:12]

with open(ports_file) as f:
    p = json.load(f)

hy2_auth = "hy2-interop-secret"
hy2_obfs_auth = "hy2-obfs-interop-secret"
hy2_obfs_pass = "salamander-interop-pass"
trojan_auth = "trojan-interop-secret"
vless_uuid = str(uuid.uuid4())
anytls_auth = "anytls-interop-secret"
ss_method = "2022-blake3-aes-128-gcm"
ss_auth = base64.b64encode(os.urandom(16)).decode()
tuic_uuid = str(uuid.uuid4())
tuic_auth = "tuic-interop-secret"
vmess_uuid = str(uuid.uuid4())
vmess_path = "/interop-ws"

tls_cfg = {
    "enabled": True,
    "certificate_path": cert,
    "key_path": key,
}

cfg = {
    "log": {"level": "info"},
    "inbounds": [
        {
            "type": "hysteria2", "tag": "hy2-in",
            "listen": "127.0.0.1", "listen_port": p["hy2_port"],
            "users": [{"password": hy2_auth}],
            "tls": tls_cfg,
        },
        {
            "type": "hysteria2", "tag": "hy2-obfs-in",
            "listen": "127.0.0.1", "listen_port": p["hy2_obfs_port"],
            "users": [{"password": hy2_obfs_auth}],
            "obfs": {"type": "salamander", "password": hy2_obfs_pass},
            "tls": tls_cfg,
        },
        {
            "type": "trojan", "tag": "trojan-in",
            "listen": "127.0.0.1", "listen_port": p["trojan_port"],
            "users": [{"password": trojan_auth}],
            "tls": tls_cfg,
        },
        {
            "type": "vless", "tag": "vless-in",
            "listen": "127.0.0.1", "listen_port": p["vless_port"],
            "users": [{"uuid": vless_uuid, "flow": "xtls-rprx-vision"}],
            "tls": {
                "enabled": True,
                "server_name": "localhost",
                "reality": {
                    "enabled": True,
                    "handshake": {"server": "127.0.0.1", "server_port": p["reality_handshake_port"]},
                    "private_key": r_priv,
                    "short_id": [r_sid],
                },
            },
        },
        {
            "type": "anytls", "tag": "anytls-in",
            "listen": "127.0.0.1", "listen_port": p["anytls_port"],
            "users": [{"password": anytls_auth}],
            "tls": tls_cfg,
        },
        {
            "type": "shadowsocks", "tag": "ss-in",
            "listen": "127.0.0.1", "listen_port": p["ss_port"],
            "method": ss_method,
            "password": ss_auth,
        },
        {
            "type": "tuic", "tag": "tuic-in",
            "listen": "127.0.0.1", "listen_port": p["tuic_port"],
            "users": [{"uuid": tuic_uuid, "password": tuic_auth}],
            "congestion_control": "bbr",
            "tls": {**tls_cfg, "alpn": ["h3"]},
        },
        {
            "type": "vmess", "tag": "vmess-ws-in",
            "listen": "127.0.0.1", "listen_port": p["vmess_ws_port"],
            "users": [{"uuid": vmess_uuid, "alterId": 0}],
            "transport": {"type": "ws", "path": "/interop-ws"},
        },
        {
            "type": "vmess", "tag": "vmess-wss-in",
            "listen": "127.0.0.1", "listen_port": p["vmess_wss_port"],
            "users": [{"uuid": vmess_uuid, "alterId": 0}],
            "tls": tls_cfg,
            # Keep the query separate from early data. With its default
            # setting the reference server treats every suffix as Base64.
            "transport": {"type": "ws", "path": "/interop-ws",
                          "early_data_header_name": "Sec-WebSocket-Protocol"},
        },
    ],
    "outbounds": [
        {"type": "direct", "tag": "direct"},
        {"type": "block", "tag": "block"},
    ],
    "route": {
        "rules": [
            {
                "domain": ["probe.interop.local"],
                "action": "route",
                "outbound": "direct",
                "override_address": "127.0.0.1",
                "override_port": p["probe_tls_port"],
            },
            {
                "domain": ["tj-post.interop.example", "good-node.interop.example"],
                "action": "route",
                "outbound": "direct",
                "override_address": "127.0.0.1",
            },
            {"ip_cidr": ["127.0.0.1/32"], "outbound": "direct"},
        ],
        "final": "block",
    },
}
# A generic echo would also pass if two local entrances were accidentally
# swapped. Each name below is reachable from exactly one reference inbound.
for index, inbound in enumerate(cfg["inbounds"]):
    names = [f"node{index}.interop.example"]
    if inbound["tag"] == "trojan-in":
        names.append("switch.interop.example")
    cfg["route"]["rules"].insert(0, {
        "inbound": [inbound["tag"]], "domain": names, "action": "route",
        "outbound": "direct", "override_address": "127.0.0.1",
    })
with open(cfg_out, "w") as f:
    json.dump(cfg, f, indent=2)

manifest = {
    "pin": leaf_pin,
    "resigned_pin": resigned_pin,
    "ca_pin": ca_pin,
    "hy2_port": p["hy2_port"],
    "hy2_auth": hy2_auth,
    "hy2_obfs_port": p["hy2_obfs_port"],
    "hy2_obfs_auth": hy2_obfs_auth,
    "hy2_obfs_pass": hy2_obfs_pass,
    "trojan_port": p["trojan_port"],
    "trojan_auth": trojan_auth,
    "vless_port": p["vless_port"],
    "vless_uuid": vless_uuid,
    "vless_sni": "localhost",
    "vless_pbk": r_pub,
    "vless_sid": r_sid,
    "anytls_port": p["anytls_port"],
    "anytls_auth": anytls_auth,
    "ss_port": p["ss_port"],
    "ss_method": ss_method,
    "ss_auth": ss_auth,
    "tuic_port": p["tuic_port"],
    "tuic_uuid": tuic_uuid,
    "tuic_auth": tuic_auth,
    "vmess_ws_port": p["vmess_ws_port"],
    "vmess_wss_port": p["vmess_wss_port"],
    "vmess_uuid": vmess_uuid,
    "vmess_path": vmess_path,
}
with open(manifest_out, "w") as f:
    json.dump(manifest, f, indent=2)
PY

if [ "$(uname -s)" = Darwin ]; then
    echo "== SGP-02 generate relay rules through the App, in-memory vault and plist"
    "$ROOT/scripts/list-rules-test.sh" --proxy-interop "$MANIFEST"
    test -s "$WORK/app-rules.json"
fi

SERVER_LOG="$WORK/server.log"
"$SERVER_BIN" run -c "$SERVER_CFG" >"$SERVER_LOG" 2>&1 &
SRV_PID=$!
PIDS+=("$SRV_PID")

for _ in $(seq 1 50); do
    grep -q "sing-box started" "$SERVER_LOG" 2>/dev/null && break
    sleep 0.1
done
if ! grep -q "sing-box started" "$SERVER_LOG" 2>/dev/null; then
    echo "reference sing-box server did not start:" >&2
    cat "$SERVER_LOG" >&2
    exit 1
fi

echo "== 5 run Rust 7-protocol interop & classified retry suite"
if ! (cd "$ROOT/core" && \
        AC_PROXY_ENGINE_BIN="$ENGINE_BIN" \
        AC_INTEROP_MANIFEST="$MANIFEST" \
        cargo test --locked --lib -- split_proxy::tests::interop_with_managed_proxy_engine \
            --exact --ignored --nocapture) 2>&1 | tee "$WORK/results.log"; then
    echo "--- reference sing-box server log ---" >&2
    tail -60 "$SERVER_LOG" >&2
    exit 1
fi

# cargo reports success even if a renamed filter selects zero tests, and
# every named E2E regression milestone must be observed explicitly.
grep -q '^test result: ok. 1 passed; 0 failed;' "$WORK/results.log" || {
    echo "Expected exactly one completed interop suite" >&2
    exit 1
}
for marker in "PASS SGP-02" "PASS SGP-06A" "PASS SGP-06B" "PASS SGP-06" "PASS TRJ-02"; do
    grep -q "$marker" "$WORK/results.log" || {
        echo "Missing expected interop milestone: $marker" >&2
        exit 1
    }
done
if [ "$(uname -s)" = Darwin ]; then
    grep -q "PASS SGP-03" "$WORK/results.log" || {
        echo "Missing expected macOS interop milestone: PASS SGP-03" >&2
        exit 1
    }
fi
echo "PASS all 7 managed proxy protocols + leaf cert pinning + shared process + classified retry"
DONE=1
