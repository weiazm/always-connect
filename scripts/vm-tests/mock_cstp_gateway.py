#!/usr/bin/env python3
"""Local AnyConnect-compatible fixture for disposable guest and protocol tests."""

import argparse
import http.cookies
import http.server
import json
import secrets
import socket
import socketserver
import ssl
import struct
import threading
import xml.etree.ElementTree as ET
from pathlib import Path


DNS_IP = socket.inet_aton("198.18.200.1")
HOST_IP = socket.inet_aton("198.18.200.20")
TUNNEL_NAME = "corp-tunnel.example"
CSTP_HEADERS = {
    "X-CSTP-Version": "1",
    "X-CSTP-Address": "198.18.200.2",
    "X-CSTP-Netmask": "255.255.255.0",
    "X-CSTP-DNS": "198.18.200.1",
    "X-CSTP-MTU": "1300",
    "X-CSTP-DPD": "30",
    "X-CSTP-Keepalive": "20",
    "X-CSTP-Split-Include": "0.0.0.0/0.0.0.0",
}
FRAME = struct.Struct("!4sHBB")
MAGIC = b"STF\x01"
DATA, DPD_REQ, DPD_RESP, DISCONNECT, KEEPALIVE = 0, 3, 4, 5, 7


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xffff) + (total >> 16)
    return total ^ 0xffff


def ipv4(source, destination, protocol, payload):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64,
                         protocol, 0, source, destination)
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + payload


def udp(source, destination, sport, dport, payload):
    segment = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    pseudo = struct.pack("!4s4sBBH", source, destination, 0, socket.IPPROTO_UDP, len(segment))
    return segment[:6] + struct.pack("!H", checksum(pseudo + segment) or 0xffff) + segment[8:]


def dns_answer(query, record):
    if len(query) < 17:
        return None
    ident, flags, questions, _, _, _ = struct.unpack_from("!6H", query)
    if questions != 1 or flags & 0xf800:
        return None
    cursor, labels = 12, []
    while query[cursor:cursor + 1] != b"\0":
        if cursor >= len(query) or cursor >= 267:
            return None
        length = query[cursor]
        cursor += 1
        if length > 63 or cursor + length >= len(query):
            return None
        labels.append(query[cursor:cursor + length].decode("ascii", errors="backslashreplace"))
        cursor += length
    cursor += 1
    if cursor + 4 > len(query):
        return None
    kind, cls = struct.unpack_from("!HH", query, cursor)
    name = ".".join(labels).lower()
    record(name)
    # An empty successful reply to AAAA keeps IPv4 usable with dual-stack resolvers.
    known = name == TUNNEL_NAME
    answer = struct.pack("!HHHIH4s", 0xc00c, 1, 1, 0, 4, HOST_IP) if known and kind == cls == 1 else b""
    flags = 0x8080 | (flags & 0x0100) | (0 if known else 3)
    return struct.pack("!6H", ident, flags, 1, bool(answer), 0, 0) + query[12:cursor + 4] + answer


def echo_answer(packet, gateway):
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    offset = (packet[0] & 0xf) * 4
    length, _, fragment = struct.unpack_from("!3H", packet, 2)
    if not 20 <= offset <= length <= len(packet) or fragment & 0x3fff:
        return None
    source, destination, protocol = packet[12:16], packet[16:20], packet[9]
    payload = packet[offset:length]
    if protocol == socket.IPPROTO_UDP and destination == DNS_IP and len(payload) >= 8:
        sport, dport, size, _ = struct.unpack_from("!4H", payload)
        if dport != 53 or size != len(payload):
            return None
        response = dns_answer(payload[8:], lambda name: gateway.record("dns", name=name))
        if response and not gateway.flag("dns-down"):
            return ipv4(destination, source, protocol, udp(destination, source, 53, sport, response))
    if (protocol == socket.IPPROTO_ICMP and destination in (DNS_IP, HOST_IP)
            and len(payload) >= 8 and payload[:2] == b"\x08\0"):
        reply = b"\0" * 4 + payload[4:]
        reply = reply[:2] + struct.pack("!H", checksum(reply)) + reply[4:]
        return ipv4(destination, source, protocol, reply)
    return None


def login_form(field):
    kind = "password" if field == "password" else "text"
    return f"""<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version><auth id="main"><form method="post" action="/auth">
<input type="{kind}" name="{field}" label="{field.capitalize()}:" />
</form></auth></config-auth>"""


LOGIN_COMPLETE = """<config-auth client="vpn" type="complete">
<version who="sg">0.1(1)</version><auth id="success"><title>SSL VPN Service</title></auth>
</config-auth>"""


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    # Keep reads unbuffered across the HTTP upgrade. The frame loop polls
    # independently and preserves partial frames while waiting for more bytes.
    rbufsize = 0

    def log_message(self, *_):
        pass  # The fixture records events without cookies, headers or login forms.

    def cookie(self, name):
        cookies = http.cookies.SimpleCookie()
        try:
            cookies.load(self.headers.get("Cookie", ""))
        except http.cookies.CookieError:
            return None
        return cookies[name].value if name in cookies else None

    def xml(self, body, *cookies):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("X-Transcend-Version", "1")
        for cookie in cookies:
            self.send_header("Set-Cookie", cookie + "; Path=/; Secure; HttpOnly")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= 16384:
                raise ValueError
            body = bytearray()
            while len(body) < length:
                chunk = self.rfile.read(length - len(body))
                if not chunk:
                    raise ValueError
                body.extend(chunk)
        except ValueError:
            self.send_error(400)
            return
        if self.path == "/":
            self.server.record("login-username-form")
            self.xml(login_form("username"), f"webvpncontext={self.server.user_context}")
            return
        if self.path != "/auth":
            self.send_error(404)
            return
        try:
            form = ET.fromstring(body)
        except ET.ParseError:
            self.send_error(400)
            return
        # OpenConnect can reopen TLS between the form requests.
        context = self.cookie("webvpncontext")
        if context == self.server.user_context and form.findtext(".//username"):
            self.server.record("login-password-form")
            self.xml(login_form("password"), f"webvpncontext={self.server.context_cookie}")
        elif context == self.server.context_cookie and form.findtext(".//password"):
            self.server.record("login-complete")
            self.xml(LOGIN_COMPLETE, f"webvpn={self.server.cookie}", f"webvpncontext={self.server.context_cookie}")
        else:
            self.send_error(401)

    def do_CONNECT(self):
        self.close_connection = True
        if self.path != "/CSCOSSLC/tunnel":
            self.send_error(404)
            return
        # OpenConnect only sends webvpn in CONNECT, including on cookie reconnect.
        if self.cookie("webvpn") != self.server.cookie:
            self.send_error(401)
            return
        if self.server.flag("reject-connect") or self.server.flag("drop-tunnel"):
            self.server.record("connect-rejected")
            self.send_error(503)
            return
        self.send_response_only(200, "CONNECTED")
        for key, value in CSTP_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()
        self.server.record("connected", client_certificate=bool(self.connection.getpeercert()))
        try:
            self.tunnel()
        finally:
            self.server.record("disconnected")

    def tunnel(self):
        self.connection.settimeout(0.1)
        pending = bytearray()
        while not self.server.flag("drop-tunnel"):
            try:
                chunk = self.connection.recv(16384)
            except socket.timeout:
                continue
            if not chunk:
                return
            pending.extend(chunk)
            while len(pending) >= FRAME.size:
                magic, size, kind, reserved = FRAME.unpack_from(pending)
                if magic != MAGIC or reserved:
                    return
                end = FRAME.size + size
                if len(pending) < end:
                    break
                payload = bytes(pending[FRAME.size:end])
                del pending[:end]
                if kind == DISCONNECT:
                    return
                if kind == DATA:
                    response = echo_answer(payload, self.server)
                    if response:
                        self.frame(DATA, response)
                elif kind == DPD_REQ:
                    self.frame(DPD_RESP, payload)
                elif kind == KEEPALIVE:
                    self.frame(KEEPALIVE, payload)
        self.server.record("tunnel-dropped")

    def frame(self, kind, payload):
        self.connection.sendall(FRAME.pack(MAGIC, len(payload), kind, 0) + payload)


class Gateway(http.server.ThreadingHTTPServer):
    def __init__(self, address, tls, control_dir):
        self.tls = tls
        self.control_dir = control_dir
        self.event_lock = threading.Lock()
        self.cookie = secrets.token_hex(16)
        self.user_context = secrets.token_hex(16)
        self.context_cookie = secrets.token_hex(16)
        super().__init__(address, Handler)

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def process_request_thread(self, raw, address):
        # Keep slow TLS clients off the listener thread, and bound the handshake.
        raw.settimeout(12)
        try:
            try:
                stream = self.tls.wrap_socket(raw, server_side=True)
            except OSError as error:
                reason = error.reason if isinstance(error, ssl.SSLError) else type(error).__name__
                self.record("tls-handshake-failed", reason=reason)
                return
            with stream:
                self.record("tls-established", client_certificate=bool(stream.getpeercert()))
                self.finish_request(stream, address)
        except OSError:
            pass
        finally:
            raw.close()

    def flag(self, name):
        return (self.control_dir / name).is_file()

    def record(self, kind, **fields):
        line = json.dumps({"event": kind, **fields}) + "\n"
        with self.event_lock:
            with (self.control_dir / "events.jsonl").open("a", encoding="utf-8") as log:
                log.write(line)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--cert", required=True, type=Path)
    parser.add_argument("--key", required=True, type=Path)
    parser.add_argument("--require-client-cert", type=Path, metavar="CA.PEM")
    parser.add_argument("--expected-server-name", help="Record whether TLS SNI matches this fixture hostname")
    parser.add_argument("--control-dir", required=True, type=Path)
    args = parser.parse_args()

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(args.cert, args.key)
    if args.require_client_cert:
        tls.load_verify_locations(cafile=str(args.require_client_cert))
        tls.verify_mode = ssl.CERT_REQUIRED
    args.control_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with Gateway((args.listen, args.port), tls, args.control_dir) as gateway:
        if args.expected_server_name:
            expected = args.expected_server_name.casefold()

            def observe_server_name(_stream, server_name, _context):
                outcome = "absent"
                if server_name:
                    outcome = "match" if server_name.casefold() == expected else "mismatch"
                gateway.record("tls-server-name", outcome=outcome)

            tls.set_servername_callback(observe_server_name)
        ready = args.control_dir / "ready.json"
        staging = ready.with_suffix(".partial")
        staging.write_text(json.dumps({"port": gateway.server_port}), encoding="utf-8")
        staging.replace(ready)
        try:
            gateway.serve_forever()
        finally:
            ready.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
