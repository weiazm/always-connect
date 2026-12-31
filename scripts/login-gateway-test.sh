#!/bin/bash
# Gateway preparation harness: synthetic certificates and loopback sockets only.
# Pass an already built libalwaysconnect_core.a to test an isolated build.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "$#" -eq 0 ]; then
    cargo build --manifest-path "$ROOT/core/Cargo.toml" --locked --release
fi
LIB=${1:-$ROOT/core/target/release/libalwaysconnect_core.a}
WORK=$(mktemp -d)
DONE=0
trap 'rc=$?; rm -rf "$WORK"; [ "$DONE" = 1 ] || [ "$rc" != 0 ] || rc=1; exit "$rc"' EXIT

swiftc -D LOGIN_GATEWAY_PREPARATION_TEST -parse-as-library -module-name LoginGatewayHarness \
    "$ROOT/Sources/Shared/GatewayAddress.swift" "$ROOT/Sources/App/LoginGatewayPreparation.swift" \
    "$ROOT/Sources/Helper/LoginGatewayCache.swift" "$ROOT/core/scripts/LoginGatewayHarness.swift" \
    "$LIB" -o "$WORK/harness"

cd "$WORK"
ssl() { /usr/bin/openssl "$@" >/dev/null 2>&1; }
ssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=Login Gateway Test CA' \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout ca.key -out ca.pem
ssl x509 -in ca.pem -outform DER -out ca.der
ssl req -newkey rsa:2048 -nodes -subj '/CN=localhost' -keyout server.key -out server.csr
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\n' > server.ext
ssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
    -extfile server.ext -out server.pem
printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' > redirect.ext
ssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
    -extfile redirect.ext -out redirect.pem
mkdir -m 700 support

python3 -I - <<'PY'
from socketserver import BaseRequestHandler, ThreadingTCPServer
import errno
import ssl
import subprocess
from threading import Thread
import time

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('server.pem', 'server.key')
redirect_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
redirect_context.load_cert_chain('redirect.pem', 'server.key')
mutual_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
mutual_context.load_cert_chain('server.pem', 'server.key')
mutual_context.load_verify_locations('ca.pem')
mutual_context.verify_mode = ssl.CERT_REQUIRED
# In TLS 1.2 the handshake cannot complete before client authentication.
mutual_context.maximum_version = ssl.TLSVersion.TLSv1_2


class TLS(BaseRequestHandler):
    context = context

    def handle(self):
        self.request.settimeout(3)
        try:
            with self.context.wrap_socket(self.request, server_side=True) as stream:
                stream.recv(1)
        except (ssl.SSLError, TimeoutError, ConnectionResetError):
            pass


class MutualTLS(TLS):
    context = mutual_context


class DelayedTLS(TLS):
    def handle(self):
        time.sleep(2.25)
        try:
            super().handle()
        except OSError as error:
            # Darwin can return EINVAL from getpeername after the client
            # forcibly closes the socket at the preparation deadline.
            if error.errno != errno.EINVAL:
                raise


class Silent(BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            while self.request.recv(4096):
                pass
        except (TimeoutError, ConnectionResetError):
            pass


class Hangup(BaseRequestHandler):
    def handle(self):
        self.request.close()


class Reset(BaseRequestHandler):
    def handle(self):
        import socket, struct
        self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
        self.request.close()


class RedirectTLS(BaseRequestHandler):
    context = redirect_context
    delay = 0

    def handle(self):
        self.request.settimeout(3)
        try:
            with self.context.wrap_socket(self.request, server_side=True) as stream:
                req = stream.recv(4096).decode('latin1', errors='replace')
                port = self.server.server_address[1]
                if f'Host: localhost:{port}' in req:
                    time.sleep(self.delay)
                    reply = (
                        f'HTTP/1.0 302 Temporary moved\r\n'
                        f'Location: https://127.0.0.1:{port}/\r\n'
                        f'Content-Length: 0\r\n\r\n'
                    )
                else:
                    reply = 'HTTP/1.0 404 Not Found\r\nContent-Length: 0\r\n\r\n'
                stream.sendall(reply.encode('ascii'))
        except (ssl.SSLError, TimeoutError, ConnectionResetError):
            pass


class BadCertRedirectTLS(RedirectTLS):
    # Valid for DNS:localhost, invalid for the redirected IP:127.0.0.1 target.
    context = context


class SlowRedirectTLS(RedirectTLS):
    delay = 0.65

    def handle(self):
        # Two handshakes and one delayed header exceed the protected window.
        time.sleep(0.85)
        super().handle()


class DifferentLeafTLS(RedirectTLS):
    # Both leaves are issued by the trusted CA. Only the second covers the IP.
    def handle(self):
        self.context = context if self.server.first else redirect_context
        self.server.first = False
        super().handle()


with (
    ThreadingTCPServer(('127.0.0.1', 0), TLS) as tls,
    ThreadingTCPServer(('127.0.0.1', 0), Silent) as stalled,
    ThreadingTCPServer(('127.0.0.1', 0), MutualTLS) as mutual,
    ThreadingTCPServer(('127.0.0.1', 0), DelayedTLS) as delayed,
    ThreadingTCPServer(('127.0.0.1', 0), RedirectTLS) as redirect,
    ThreadingTCPServer(('127.0.0.1', 0), BadCertRedirectTLS) as bad_redirect,
    ThreadingTCPServer(('127.0.0.1', 0), SlowRedirectTLS) as slow,
    ThreadingTCPServer(('127.0.0.1', 0), DifferentLeafTLS) as different,
    ThreadingTCPServer(('127.0.0.1', 0), Hangup) as hangup,
    ThreadingTCPServer(('127.0.0.1', 0), Reset) as reset,
):
    import socket
    closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_sock.bind(('127.0.0.1', 0))
    refused_port = closed_sock.getsockname()[1]
    closed_sock.close()
    different.first = True
    for server in (tls, stalled, mutual, delayed, redirect, bad_redirect, slow, different, hangup, reset):
        server.daemon_threads = True
        Thread(target=server.serve_forever, daemon=True).start()
    subprocess.run(['./harness', 'ca.der', str(tls.server_address[1]), str(stalled.server_address[1]),
                    str(mutual.server_address[1]), str(delayed.server_address[1]), 'support',
                    str(redirect.server_address[1]), str(bad_redirect.server_address[1]),
                    str(slow.server_address[1]), str(different.server_address[1]),
                    str(hangup.server_address[1]), str(reset.server_address[1]), str(refused_port)],
                   check=True, timeout=35)
PY
DONE=1
