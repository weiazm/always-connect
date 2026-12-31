#!/bin/bash
# End-to-end real macOS install, signed daemon, mock CSTP tunnel, real pf
# protection/recovery, managed proxy engine, and clean uninstall on GitHub
# Actions macOS runners (macos-15, macos-15-intel, macos-26; DESIGN §149,
# C-14, HWR-01..HWR-03, N1..N6).
#
# Safety:
#   - Refuses to run outside GitHub Actions (GITHUB_ACTIONS=true).
#   - Uses a throwaway self-signed code-signing identity created on the fly
#     and destroyed on exit (never touches release signing secrets).
#   - Installs a 60-second root recovery watchdog before touching pf/routes,
#     and scopes tunnel/pf blocking checks so runner control traffic to GitHub
#     is never severed.
set -euo pipefail

[ "${GITHUB_ACTIONS:-}" = true ] || {
    echo "FAIL: ci-macos-e2e-runner.sh is GitHub Actions only (it installs to /Applications and /Library)" >&2
    exit 2
}

ROOT=$(cd "$(dirname "$0")/.." && pwd)
ARCH=$(uname -m)
OS_VER=$(sw_vers -productVersion)
echo "== macOS OS E2E on macOS $OS_VER ($ARCH)"

W=$(mktemp -d)
ORIG_KEYCHAINS=$(security list-keychains -d user | sed -e 's/^ *"//' -e 's/"$//')
SIGNING_KEYCHAIN=""
SIGNING_DIR=""
WATCHDOG_PID=""
MOCK_PID=""
OC_PID=""
PF_TOKEN=""
E2E_COMPLETE=0

cleanup() {
    local rc=$?
    set +e
    [ -n "$OC_PID" ] && sudo kill "$OC_PID" 2>/dev/null || true
    [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null || true
    [ -n "$WATCHDOG_PID" ] && sudo kill "$WATCHDOG_PID" 2>/dev/null || true
    if [ -n "$PF_TOKEN" ]; then
        printf '' | sudo /sbin/pfctl -a com.apple/300.AlwaysConnect -f - >/dev/null 2>&1 || true
        sudo /sbin/pfctl -X "$PF_TOKEN" >/dev/null 2>&1 || true
    fi
    sudo /sbin/route -n delete -net 198.18.200.0/24 >/dev/null 2>&1 || true
    if [ -x /Applications/AlwaysConnect.app/Contents/Resources/uninstall.sh ]; then
        sudo /bin/bash /Applications/AlwaysConnect.app/Contents/Resources/uninstall.sh >/dev/null 2>&1 || true
    fi
    if [ -n "$SIGNING_KEYCHAIN" ] && [ -n "$SIGNING_DIR" ]; then
        SIGNING_KEYCHAIN="$SIGNING_KEYCHAIN" SIGNING_DIR="$SIGNING_DIR" "$ROOT/scripts/release-keychain.sh" delete >/dev/null 2>&1 || true
    fi
    local IFS=$'\n'
    # shellcheck disable=SC2086
    security list-keychains -d user -s $ORIG_KEYCHAINS >/dev/null 2>&1 || true
    rm -rf "$W"
    if [ "$rc" -eq 0 ] && [ "${E2E_COMPLETE:-0}" -ne 1 ]; then
        echo "FAIL: ci-macos-e2e-runner.sh exited before PASS [7/7]" >&2
        rc=1
    fi
    exit "$rc"
}
trap cleanup EXIT

# 1. Create throwaway self-signed code-signing certificate in an isolated keychain.
CERT_NAME="AlwaysConnect CI Ephemeral $ARCH"
cat >"$W/sign.cnf" <<CNF
[req]
distinguished_name=dn
prompt=no
[dn]
CN=$CERT_NAME
[ext]
basicConstraints=critical,CA:false
keyUsage=critical,digitalSignature
extendedKeyUsage=critical,codeSigning
CNF
/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -keyout "$W/sign.key" -out "$W/sign.pem" \
    -config "$W/sign.cnf" -extensions ext 2>/dev/null
/usr/bin/openssl pkcs12 -export -inkey "$W/sign.key" -in "$W/sign.pem" \
    -keypbe PBE-SHA1-3DES -certpbe PBE-SHA1-3DES -macalg sha1 \
    -out "$W/sign.p12" -passout pass:ci-ephemeral
CERTIFICATE_P12=$(base64 < "$W/sign.p12" | tr -d '\n') CERTIFICATE_PASSWORD=ci-ephemeral \
    RUNNER_TEMP="$W" GITHUB_ENV="$W/kc.env" "$ROOT/scripts/release-keychain.sh" import
# shellcheck disable=SC1091
set -a; . "$W/kc.env"; set +a
rm -f "$W/sign.key" "$W/sign.p12"

# 2. Build and sign full App bundle with bundled openconnect & proxy-engine.
SIGN_IDENTITY="$CERT_NAME" "$ROOT/scripts/build-local.sh"
BUNDLE_CHECK_EXTRA=()
OS_MAJOR=$(printf '%s' "$OS_VER" | cut -d. -f1)
if [ "${OS_MAJOR:-15}" -gt 15 ] 2>/dev/null; then
    # Newer macOS runners pour host-OS Homebrew openconnect bottles (e.g. minos 26.0);
    # release packages still build on macOS 15 and check every Mach-O against 15.0.
    BUNDLE_CHECK_EXTRA=(--allow-host-openconnect-minos)
fi
"$ROOT/scripts/check-app-bundle.sh" "$ROOT/.local-build/AlwaysConnect.app" "$ARCH" ${BUNDLE_CHECK_EXTRA[@]+"${BUNDLE_CHECK_EXTRA[@]}"}
lipo -archs "$ROOT/.local-build/AlwaysConnect.app/Contents/MacOS/AlwaysConnect" | grep -qw "$ARCH"
lipo -archs "$ROOT/.local-build/AlwaysConnect.app/Contents/Resources/proxy-engine/bin/alwaysconnect-proxy" | grep -qw "$ARCH"
echo "PASS [1/7] signed bundle built and verified for $ARCH on macOS $OS_VER"

# 3. Negative control: manual sudo dev-helper.sh install MUST reject an ad-hoc
#    signed App (valid signature, no leaf certificate) without installing files.
HELPER_BIN=/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper
OC_BIN=/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect
PROXY_BIN="/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy"
PLIST=/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist
FALLBACK_PLIST=/Library/LaunchDaemons/com.alwaysconnect.app.network-fallback.plist
FALLBACK_RESET="/Library/Application Support/AlwaysConnect/network-fallback/reset-network.sh"

mkdir -p "$W/AdhocApp"
ditto "$ROOT/.local-build/AlwaysConnect.app" "$W/AdhocApp/AlwaysConnect.app"
codesign --force --sign - --timestamp=none --identifier com.alwaysconnect.app.helper \
    "$W/AdhocApp/AlwaysConnect.app/Contents/Library/LaunchDaemons/AlwaysConnectHelper"
codesign --force --sign - --timestamp=none "$W/AdhocApp/AlwaysConnect.app"
codesign --verify --strict "$W/AdhocApp/AlwaysConnect.app"
if sudo "$W/AdhocApp/AlwaysConnect.app/Contents/Resources/dev-helper.sh" install \
    "$W/AdhocApp/AlwaysConnect.app/Contents/Library/LaunchDaemons/AlwaysConnectHelper" >"$W/adhoc-install.log" 2>&1; then
    echo "FAIL manual sudo dev-helper.sh install accepted an ad-hoc signed App!" >&2
    cat "$W/adhoc-install.log" >&2
    exit 1
fi
for absent in "$HELPER_BIN" "$PLIST" "$FALLBACK_PLIST"; do
    [ ! -e "$absent" ] || { echo "FAIL rejected ad-hoc install left behind: $absent" >&2; exit 1; }
done
echo "PASS [2/7] manual sudo dev-helper.sh install rejected ad-hoc bundle with zero residue"

# 3b. Read-only macOS 15/26 Skywalk contract check (DESIGN §163):
#     verify net.filter_state sysctl and skywalkctl flow -n header format
#     WITHOUT printing any raw flow rows or IP addresses to CI logs.
FILTER_BEFORE=$(sysctl -n net.filter_state 2>&1 || printf '<missing>')
echo "INFO [skywalk] macOS $OS_VER ($ARCH) net.filter_state before helper: '$FILTER_BEFORE'"
if [ -x /usr/sbin/skywalkctl ]; then
    SW_OUT=$(sudo /usr/sbin/skywalkctl flow -n 2>&1 || true)
    SW_HEADER=$(printf '%s\n' "$SW_OUT" | head -n 1)
    SW_LINES=$(printf '%s\n' "$SW_OUT" | wc -l | tr -d ' ')
    echo "INFO [skywalk] skywalkctl flow -n header ($SW_LINES lines): $SW_HEADER"
    printf '%s\n' "$SW_HEADER" | grep -qi "Proto" && \
        printf '%s\n' "$SW_HEADER" | grep -qi "NetIf" && \
        printf '%s\n' "$SW_HEADER" | grep -qi "Port" && \
        printf '%s\n' "$SW_HEADER" | grep -qi "Flags" && \
        printf '%s\n' "$SW_HEADER" | grep -qi "Process" || {
        echo "WARN [skywalk] unrecognized skywalkctl flow -n header on macOS $OS_VER ($ARCH)" >&2
    }
else
    echo "INFO [skywalk] /usr/sbin/skywalkctl absent on macOS $OS_VER ($ARCH)"
fi

# 4. Real manual sudo install into /Applications and LaunchDaemon helper + fallback install.
[ ! -e /Applications/AlwaysConnect.app ] || { echo "FAIL unexpected existing /Applications/AlwaysConnect.app" >&2; exit 1; }
sudo ditto "$ROOT/.local-build/AlwaysConnect.app" /Applications/AlwaysConnect.app
codesign --verify --strict --deep /Applications/AlwaysConnect.app
sudo /Applications/AlwaysConnect.app/Contents/Resources/dev-helper.sh install \
    /Applications/AlwaysConnect.app/Contents/Library/LaunchDaemons/AlwaysConnectHelper

[ -x "$HELPER_BIN" ] && [ -x "$OC_BIN" ] && [ -x "$PROXY_BIN" ] && [ -f "$PLIST" ]
[ -f "$FALLBACK_PLIST" ] && sudo test -x "$FALLBACK_RESET"
sudo launchctl print system/com.alwaysconnect.app.helper >/dev/null
sudo launchctl print system/com.alwaysconnect.app.network-fallback >/dev/null
APP_HASH=$(shasum -a 256 /Applications/AlwaysConnect.app/Contents/Library/LaunchDaemons/AlwaysConnectHelper | awk '{print $1}')
INST_HASH=$(sudo shasum -a 256 "$HELPER_BIN" | awk '{print $1}')
[ "$APP_HASH" = "$INST_HASH" ]
"$OC_BIN" --version | grep -qi "GnuTLS"
"$OC_BIN" --version | grep -qi "DTLS"
FILTER_AFTER=$(sysctl -n net.filter_state 2>&1 || printf '<missing>')
echo "INFO [skywalk] macOS $OS_VER ($ARCH) net.filter_state after helper: '$FILTER_AFTER'"
echo "PASS [3/7] manual sudo App + LaunchDaemon helper + fallback installed and matched ($ARCH)"

# 4. Arm independent 60s root recovery watchdog before touching routes or pf.
sudo /bin/sh -c 'sleep 60; printf "" | /sbin/pfctl -a com.apple/300.AlwaysConnect -f - 2>/dev/null || true; printf "" | /sbin/pfctl -a com.apple/301.AlwaysConnectProxy -f - 2>/dev/null || true; /sbin/route -n delete -net 198.18.200.0/24 2>/dev/null || true' &
WATCHDOG_PID=$!

# 5. Real utun tunnel against mock_cstp_gateway.py using installed bundled openconnect.
mkdir -p "$W/gw-certs" "$W/gw-ctrl"
cat >"$W/gw-certs/ca.cnf" <<'CNF'
[req]
distinguished_name=dn
prompt=no
x509_extensions=ca
[dn]
CN=Runner CSTP CA
[ca]
basicConstraints=critical,CA:TRUE
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
CNF
/usr/bin/openssl req -new -x509 -nodes -newkey rsa:2048 -days 1 \
    -config "$W/gw-certs/ca.cnf" -keyout "$W/gw-certs/ca.key" -out "$W/gw-certs/ca.pem" 2>/dev/null
cat >"$W/gw-certs/server.ext" <<'EXT'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
authorityKeyIdentifier=keyid:always
subjectAltName=IP:127.0.0.1,DNS:localhost
EXT
/usr/bin/openssl req -new -nodes -newkey rsa:2048 -subj "/CN=localhost" \
    -keyout "$W/gw-certs/server.key" -out "$W/gw-certs/server.csr" 2>/dev/null
/usr/bin/openssl x509 -req -in "$W/gw-certs/server.csr" -CA "$W/gw-certs/ca.pem" -CAkey "$W/gw-certs/ca.key" \
    -set_serial 1 -days 1 -extfile "$W/gw-certs/server.ext" -out "$W/gw-certs/server.pem" 2>/dev/null

python3 -B "$ROOT/scripts/vm-tests/mock_cstp_gateway.py" \
    --listen 127.0.0.1 --port 0 \
    --cert "$W/gw-certs/server.pem" --key "$W/gw-certs/server.key" \
    --control-dir "$W/gw-ctrl" >"$W/gw.log" 2>&1 &
MOCK_PID=$!

GW_PORT=""
for _ in $(seq 1 40); do
    if [ -f "$W/gw-ctrl/ready.json" ]; then
        GW_PORT=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["port"])' "$W/gw-ctrl/ready.json")
        break
    fi
    sleep 0.1
done
[ -n "$GW_PORT" ] || { echo "FAIL mock_cstp_gateway did not start" >&2; cat "$W/gw.log" >&2; exit 1; }

AUTH_OUT=$(printf 'fixture\n' | "$OC_BIN" --authenticate --non-inter \
    --server="https://127.0.0.1:$GW_PORT" --cafile="$W/gw-certs/ca.pem" \
    --user=fixture --passwd-on-stdin 2>"$W/auth.err")
COOKIE=$(printf '%s\n' "$AUTH_OUT" | sed -n "s/^COOKIE='\([^']*\)'$/\1/p")
[ -n "$COOKIE" ] || { echo "FAIL no cookie from mock_cstp_gateway" >&2; cat "$W/auth.err" >&2; exit 1; }

cat >"$W/runner-vpnc.sh" <<'VPNC'
#!/bin/sh
set -e
case "$reason" in
    connect)
        /sbin/ifconfig "$TUNDEV" inet "$INTERNAL_IP4_ADDRESS" "$INTERNAL_IP4_ADDRESS" netmask "$INTERNAL_IP4_NETMASK" mtu "${INTERNAL_IP4_MTU:-1300}" up
        /sbin/route -n add -net 198.18.200.0/24 -interface "$TUNDEV" >/dev/null
        printf '%s\n' "$TUNDEV" > "$AC_RUNNER_TUN_FILE"
        ;;
    disconnect)
        /sbin/route -n delete -net 198.18.200.0/24 >/dev/null 2>&1 || true
        ;;
esac
VPNC
chmod 755 "$W/runner-vpnc.sh"

printf '%s\n' "$COOKIE" | sudo AC_RUNNER_TUN_FILE="$W/tundev" "$OC_BIN" \
    --non-inter --cookie-on-stdin \
    --server="https://127.0.0.1:$GW_PORT" --cafile="$W/gw-certs/ca.pem" \
    --script="$W/runner-vpnc.sh" >"$W/oc.log" 2>&1 &
OC_PID=$!

for _ in $(seq 1 50); do
    [ -s "$W/tundev" ] && break
    sleep 0.2
done
[ -s "$W/tundev" ] || { echo "FAIL real utun tunnel did not come up" >&2; cat "$W/oc.log" >&2; exit 1; }
TUNDEV=$(cat "$W/tundev")
ifconfig "$TUNDEV" | grep -q "198.18.200.2"
ping -c 2 -t 5 198.18.200.1 >/dev/null
ping -c 2 -t 5 198.18.200.20 >/dev/null
python3 - <<'PY'
import socket, struct
q = struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x0bcorp-tunnel\x07example\x00" + struct.pack("!HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(5)
s.sendto(q, ("198.18.200.1", 53))
data, _ = s.recvfrom(512)
assert data[-4:] == socket.inet_aton("198.18.200.20"), f"unexpected DNS reply: {data!r}"
PY
sudo kill -TERM "$OC_PID"
wait "$OC_PID" 2>/dev/null || true
OC_PID=""
# Verify active sign-off invalidated cookie (401).
if printf '%s\n' "$COOKIE" | "$OC_BIN" --non-inter --cookie-on-stdin \
    --server="https://127.0.0.1:$GW_PORT" --cafile="$W/gw-certs/ca.pem" \
    --script-tun --script=/usr/bin/true >"$W/reuse.log" 2>&1; then
    echo "FAIL signed-off cookie was still accepted" >&2
    exit 1
fi
grep -q "401" "$W/reuse.log"
echo "PASS [4/7] real utun CSTP tunnel ($TUNDEV), ICMP/DNS data plane, and sign-off cleanup"

# 6. Real pf rules validation, UID DNS barrier, loopback split-set, scoped block + recover.
RULES=$(sudo -n /sbin/pfctl -s rules)
if ! printf '%s\n' "$RULES" | grep -q 'anchor "com.apple/\*"'; then
    test -z "$RULES" || { echo "FAIL non-default existing PF rules" >&2; exit 1; }
    sudo -n /sbin/pfctl -f /etc/pf.conf
fi
for flags in "" "--connected" "--dns 192.168.1.1,fd00::1 --direct-table"; do
    # shellcheck disable=SC2086
    "$HELPER_BIN" generate-pf --phys en0 --tun utun9 --gateway 203.0.113.10 --allow 192.168.0.0/16 $flags > "$W/pf.conf"
    /sbin/pfctl -n -a com.apple/300.AlwaysConnect -f "$W/pf.conf"
done
"$ROOT/scripts/pf-dns-uid-test.sh" --ci "$HELPER_BIN"
sudo "$ROOT/scripts/pf-loopback-test.sh" "$HELPER_BIN"

# Scoped real block on TEST-NET-3 (203.0.113.0/24) keeps runner GitHub traffic intact.
PF_TOKEN=$(sudo /sbin/pfctl -E 2>&1 | sed -n 's/.*Token : \([0-9][0-9]*\).*/\1/p')
printf 'block drop out quick inet to 203.0.113.0/24\n' | sudo /sbin/pfctl -a com.apple/300.AlwaysConnect -f -
sudo /sbin/pfctl -a com.apple/300.AlwaysConnect -sr | grep -q "203.0.113.0/24"
BLOCKED_ERRNO=$(python3 - <<'PY'
import errno, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(1.0)
try:
    s.sendto(b"probe", ("203.0.113.31", 443))
    print("sent")
except OSError as exc:
    if exc.errno in (errno.EPERM, errno.EACCES):
        print("blocked")
    else:
        raise
PY
)
if [ "$BLOCKED_ERRNO" != "blocked" ]; then
    sudo /sbin/pfctl -a com.apple/300.AlwaysConnect -v -sr | grep -Eq 'Packets: [1-9]' || {
        echo "FAIL scoped pf block rule did not match probe packet" >&2
        sudo /sbin/pfctl -a com.apple/300.AlwaysConnect -v -sr >&2 || true
        exit 1
    }
fi
sudo /Applications/AlwaysConnect.app/Contents/Resources/dev-helper.sh recover
[ -z "$(sudo /sbin/pfctl -a com.apple/300.AlwaysConnect -sr 2>/dev/null)" ]
if [ -n "$PF_TOKEN" ]; then
    sudo /sbin/pfctl -X "$PF_TOKEN" >/dev/null 2>&1 || true
    PF_TOKEN=""
fi
echo "PASS [5/7] real pf rules, UID DNS barrier, loopback keep-alive, scoped block and recover"

# 7. Real installed proxy-engine through real utun (including nobody privilege drop).
PROXY_ENGINE_STRICT_GO=1 PROXY_ENGINE_BUILD_TEST_SERVER="$W/proxy-test-server" \
    "$ROOT/scripts/bundle-proxy-engine.sh" "$W/proxy-staging" >/dev/null
(cd "$ROOT/core" && cargo build --example proxy-only-check --quiet)
sudo GITHUB_ACTIONS=true \
    AC_PROXY_ENGINE_BIN="$PROXY_BIN" \
    AC_PROXY_TEST_SERVER="$W/proxy-test-server" \
    "$ROOT/scripts/proxy-redirect-test.sh" "$ROOT/core/target/debug/examples/proxy-only-check"
echo "PASS [6/7] installed proxy-engine real utun + exit protection ($ARCH)"

# 8. Clean uninstall and zero-residue verification.
/Applications/AlwaysConnect.app/Contents/Resources/uninstall.sh --dry-run | grep -q "AlwaysConnect"
sudo /bin/bash /Applications/AlwaysConnect.app/Contents/Resources/uninstall.sh
for gone in /Applications/AlwaysConnect.app "$HELPER_BIN" /Library/PrivilegedHelperTools/AlwaysConnect-openconnect \
            "/Library/Application Support/AlwaysConnect-proxy-engine" "$PLIST" "$FALLBACK_PLIST" "$FALLBACK_RESET"; do
    ! sudo test -e "$gone" || { echo "FAIL uninstall left behind: $gone" >&2; exit 1; }
done
if sudo launchctl print system/com.alwaysconnect.app.helper >/dev/null 2>&1; then
    echo "FAIL LaunchDaemon still loaded after uninstall" >&2
    exit 1
fi
if sudo launchctl print system/com.alwaysconnect.app.network-fallback >/dev/null 2>&1; then
    echo "FAIL network-fallback LaunchDaemon still loaded after uninstall" >&2
    exit 1
fi
[ -z "$(sudo /sbin/pfctl -a com.apple/300.AlwaysConnect -sr 2>/dev/null)" ]
echo "PASS [7/7] clean uninstall verified with zero residue on macOS $OS_VER ($ARCH)"
E2E_COMPLETE=1
