#!/usr/bin/env python3
"""Local AnyConnect-compatible fixture for disposable guest and protocol tests."""

import argparse
import base64
import http.cookies
import http.server
import json
import os
import secrets
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
from urllib.parse import parse_qs, urlsplit
import xml.etree.ElementTree as ET
from pathlib import Path

# The staged interpreter uses -I. Load only the peer beside this fixture.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from cstp_https import BACKUP_IP, HTTPSPeer, NAMES, ORIGIN_IP, PRIMARY_IP, WEB_NAMES


DNS_IP = socket.inet_aton("198.18.200.1")
ALTERNATE_DNS_IP = socket.inet_aton("198.18.200.3")
HOST_IP = socket.inet_aton("198.18.200.20")
ALTERNATE_HOST_IP = socket.inet_aton("198.18.200.21")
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
# Networks a company may keep out of its VPN: every 192.168 one (the App sends
# those by the local router, DESIGN 28.5) and a public one (it must not).
SPLIT_EXCLUDES = ("192.168.0.0/255.255.0.0", "203.0.113.0/255.255.255.0")
FRAME = struct.Struct("!4sHBB")
MAGIC = b"STF\x01"
DATA, DPD_REQ, DPD_RESP, DISCONNECT, REKEY, KEEPALIVE = 0, 3, 4, 5, 6, 7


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


def dns_answer(query, record, *, tunnel_answer=HOST_IP, ttl=0, extra=None):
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
    address = tunnel_answer if name == TUNNEL_NAME else (extra or {}).get(name)
    known = address is not None
    answer = struct.pack("!HHHIH4s", 0xc00c, 1, 1, ttl, 4, address) if known and kind == cls == 1 else b""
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
    if protocol == socket.IPPROTO_UDP and destination in (DNS_IP, ALTERNATE_DNS_IP) and len(payload) >= 8:
        cache_dns = gateway.flag("cache-dns")
        alternate = destination == ALTERNATE_DNS_IP
        if alternate and not cache_dns:
            return None
        sport, dport, size, _ = struct.unpack_from("!4H", payload)
        if dport != 53 or size != len(payload):
            return None
        extra = {}
        if gateway.flag("serve-web"):
            extra.update(WEB_NAMES)
        if gateway.flag("serve-doh"):
            extra.update(NAMES)
        response = dns_answer(payload[8:], lambda name: gateway.record("dns", name=name, alternate=alternate),
                              tunnel_answer=ALTERNATE_HOST_IP if alternate else HOST_IP, ttl=60 if cache_dns else 0,
                              extra=extra or None)
        if response and not gateway.flag("dns-down"):
            return ipv4(destination, source, protocol, udp(destination, source, 53, sport, response))
    if (protocol == socket.IPPROTO_ICMP and destination in (DNS_IP, HOST_IP)
            and len(payload) >= 8 and payload[:2] == b"\x08\0"):
        reply = b"\0" * 4 + payload[4:]
        reply = reply[:2] + struct.pack("!H", checksum(reply)) + reply[4:]
        return ipv4(destination, source, protocol, reply)
    return None


def proxied_destination(packet):
    """The proxy's own address (198.19.128.0/17) a tunnelled packet is for, if any.

    Such an address means something only on the Mac. In the tunnel it is a
    connection that took the wrong road (DESIGN §178).
    """
    if len(packet) < 20 or packet[0] >> 4 != 4 or packet[16] != 198 or packet[17] != 19 or packet[18] < 128:
        return None
    return socket.inet_ntoa(packet[16:20])


def login_form(field, message=None):
    kind = "password" if field == "password" else "text"
    msg = f"<message>{message}</message>" if message else ""
    return f"""<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version><auth id="main">{msg}<form method="post" action="/auth">
<input type="{kind}" name="{field}" label="{field.capitalize()}:" />
</form></auth></config-auth>"""


# A second step at login (DESIGN §126), chosen by the word in the control file
# "second-factor": a code after the password, a code in the password's own
# form, or a choice of ways first. The raw ">" is what a real gateway sends.
CODE = "246810"
SECOND_STEPS = {
    "code": """<message id="2" param1="请打开手机上的验证 App -> 工作台 -> 动态口令，输入六位验证码." param2="">%s</message>""",
    "menu": "<message>Choose how to verify:&#x0A;1 - Push to phone&#x0A;2 - Text message</message>",
    "sms": "<message>Enter the code from the text message</message>",
}


def second_step(kind):
    return f"""<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version><auth id="challenge">
{SECOND_STEPS[kind]}
<form method="post" action="/auth"><input type="password" name="answer" label="Response:"></input></form>
</auth></config-auth>"""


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
            self.server.record_login("username", form)
            self.server.record("login-password-form")
            page = login_form("password")
            if self.server.second_factor() == "beside":
                page = page.replace("</form>", '<input type="password" name="secondary_password" label="Second Password:" /></form>')
            self.xml(page, f"webvpncontext={self.server.context_cookie}")
        elif context == self.server.context_cookie and self.server.asked:
            self.second_answer(form.findtext(".//password") or "")
        elif context == self.server.context_cookie and form.findtext(".//password"):
            matched = self.server.record_login("password", form)
            if self.server.flag("reject-password") or (self.server.flag("enforce-password") and matched is False):
                self.server.record("login-rejected")
                self.xml(login_form("password", "Login failed."), f"webvpncontext={self.server.context_cookie}")
                return
            kind = self.server.second_factor()
            if kind == "beside":
                self.second_answer(form.findtext(".//secondary_password") or "")
                return
            if kind:
                self.ask(kind)
                return
            # Waiting for the phone: a real gateway keeps this answer back
            # until someone approves (DESIGN §30.9).
            self.complete()
        else:
            self.send_error(401)

    def complete(self):
        if self.server.flag("hold-approval"):
            self.server.record("approval-pending")
            deadline = time.monotonic() + 90
            while self.server.flag("hold-approval") and time.monotonic() < deadline:
                time.sleep(0.1)
        self.server.record("login-complete")
        self.xml(LOGIN_COMPLETE, f"webvpn={self.server.cookie}", f"webvpncontext={self.server.context_cookie}")

    def ask(self, kind):
        self.server.asked = kind
        self.server.record("second-step", step=kind)
        self.xml(second_step(kind), f"webvpncontext={self.server.context_cookie}")

    def second_answer(self, answer):
        """Records whether the answer was right, never what it was."""
        asked, self.server.asked = self.server.asked, None
        if asked == "menu" and answer == "2":
            self.ask("sms")
        elif asked == "menu" and answer == "1":
            self.complete()
        else:
            self.server.record("second-answer", matches=answer == CODE)
            if answer == CODE:
                self.complete()
            else:
                self.xml(login_form("password"), f"webvpncontext={self.server.context_cookie}")

    def do_CONNECT(self):
        self.close_connection = True
        if self.path != "/CSCOSSLC/tunnel":
            self.send_error(404)
            return
        # OpenConnect only sends webvpn in CONNECT, including on cookie reconnect.
        if self.cookie("webvpn") != self.server.cookie:
            self.send_error(401)
            return
        if self.server.flag("reject-session"):
            self.server.record("session-rejected")
            self.server.record("connect-rejected")
            self.send_error(401)
            return
        if self.server.flag("reject-connect") or self.server.flag("unavailable-connect") or self.server.flag("drop-tunnel"):
            self.server.record("connect-rejected")
            retry_after = self.server.retry_after_header()
            if retry_after is not None:
                self.send_response(503, "Service Unavailable")
                self.send_header("Retry-After", retry_after)
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self.send_error(503)
            return
        self.send_response_only(200, "CONNECTED")
        mtu_cap = self.server.mtu_cap()
        session_timeout = self.server.session_timeout()
        for key, value in CSTP_HEADERS.items():
            if key == "X-CSTP-MTU" and mtu_cap is not None:
                self.send_header(key, str(mtu_cap))
            else:
                self.send_header(key, value)
        if session_timeout is not None:
            self.send_header("X-CSTP-Session-Timeout", str(session_timeout))
            self.send_header("X-CSTP-Idle-Timeout", str(session_timeout))
        for network in SPLIT_EXCLUDES if self.server.flag("split-exclude") else ():
            self.send_header("X-CSTP-Split-Exclude", network)
        self.end_headers()
        self.server.record("connected", client_certificate=bool(self.connection.getpeercert()))
        try:
            self.tunnel(mtu_cap=mtu_cap, session_timeout=session_timeout)
        finally:
            self.server.record("disconnected")

    def tunnel(self, *, mtu_cap=None, session_timeout=None):
        self.connection.settimeout(0.1)
        pending = bytearray()
        started = time.monotonic()
        https = (HTTPSPeer(self.server.https, self.server.https_request, checksum, ipv4)
                 if self.server.flag("serve-doh") or self.server.flag("serve-web") else None)
        expire_at = (time.monotonic() + session_timeout) if session_timeout is not None else None
        while not self.server.flag("drop-tunnel"):
            kick = self.server.kick_spec()
            if kick is not None and time.monotonic() - started >= kick[0]:
                reason = kick[1]
                try:
                    self.frame(DISCONNECT, bytes([0xb0]) + reason.encode("utf-8"))
                except OSError:
                    pass
                self.server.record("server-kicked", has_reason=bool(reason))
                return
            if expire_at is not None and time.monotonic() >= expire_at:
                # Gateway session time limit reached (DESIGN §148, TIME-03):
                # invalidate the cookie and send a CSTP DISCONNECT frame (ocserv 0xb0 byte).
                self.server.cookie = secrets.token_hex(16)
                self.server.record("session-timeout", seconds=session_timeout)
                try:
                    self.frame(DISCONNECT, bytes([0xb0]) + b"Session timeout")
                except OSError:
                    pass
                return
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
                    # The client signed off: its cookie is worth nothing now,
                    # while one that merely lost the connection may come back.
                    self.server.cookie = secrets.token_hex(16)
                    self.server.record("signed-off")
                    return
                if kind == DATA:
                    stray = proxied_destination(payload)
                    if stray:
                        self.server.record("proxied-address-in-tunnel", destination=stray)
                    if mtu_cap is not None and len(payload) > mtu_cap:
                        self.server.record("mtu-dropped", size=len(payload), cap=mtu_cap)
                        continue
                    response = echo_answer(payload, self.server)
                    if response:
                        self.frame(DATA, response)
                    elif https:
                        for reply in https.reply(payload):
                            self.frame(DATA, reply)
                elif kind == DPD_REQ:
                    self.frame(DPD_RESP, payload)
                elif kind == REKEY:
                    self.server.record("rekey")
                    self.frame(REKEY, b"")
                elif kind == KEEPALIVE:
                    self.frame(KEEPALIVE, payload)
        self.server.record("tunnel-dropped")

    def frame(self, kind, payload):
        self.connection.sendall(FRAME.pack(MAGIC, len(payload), kind, 0) + payload)


class Gateway(http.server.ThreadingHTTPServer):
    def __init__(self, address, tls, control_dir, https=None):
        self.tls = tls
        self.https = https
        self.control_dir = control_dir
        self.event_lock = threading.Lock()
        self.events = []
        self._stop_snapshots = threading.Event()
        self.cookie = secrets.token_hex(16)
        self.user_context = secrets.token_hex(16)
        self.context_cookie = secrets.token_hex(16)
        # The second step the login in progress was asked for.
        self.asked = None
        super().__init__(address, Handler)

    def https_request(self, address, first_line, body):
        method, target, _ = first_line.decode("ascii").split()
        url = urlsplit(target)
        if address in (PRIMARY_IP, BACKUP_IP) and url.path == "/dns-query":
            if method == "GET":
                text = parse_qs(url.query)["dns"][0]
                body = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
            peer = "primary" if address == PRIMARY_IP else "backup"
            records = {**NAMES, "example.com": HOST_IP} if self.flag("picker-dns") else NAMES
            answer = dns_answer(body, lambda name: self.record("doh", peer=peer, name=name), extra=records)
            if answer and not self.flag(f"{peer}-doh-down"):
                return "200 OK", "application/dns-message", answer
            return "503 Service Unavailable", "text/plain", b"fixture endpoint unavailable\n"
        if address == ORIGIN_IP and url.path == "/cdn-cgi/trace":
            self.record("exit-trace", country="US")
            return "200 OK", "text/plain", b"loc=US\nip=198.18.200.20\n"
        if address == ORIGIN_IP and url.path == "/":
            self.record("exit-business")
            return "200 OK", "text/plain", b"alwaysconnect-cstp-origin\n"
        if address == ORIGIN_IP and url.path == "/large":
            self.record("exit-large")
            return "200 OK", "text/plain", b"alwaysconnect-cstp-large:" + (b"X" * 8192) + b"\n"
        if address == ORIGIN_IP and self.flag("serve-web"):
            self.record("web-request")
            return "204 No Content", "text/plain", b""
        return "404 Not Found", "text/plain", b"not a fixture endpoint\n"

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def process_request_thread(self, raw, address):
        if self.flag("gateway-down"):
            # Nobody there, as opposed to a gateway that turns someone down.
            self.record("unanswered")
            raw.close()
            return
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

    def second_factor(self):
        path = self.control_dir / "second-factor"
        return path.read_text(encoding="utf-8").strip() if path.is_file() else None

    def _control_int(self, name, low, high):
        path = self.control_dir / name
        if not path.is_file():
            return None
        try:
            value = int(path.read_text(encoding="utf-8").strip(), 10)
        except (OSError, ValueError):
            return None
        return value if low <= value <= high else None

    def mtu_cap(self):
        return self._control_int("mtu-cap", 576, 1500)

    def session_timeout(self):
        return self._control_int("session-timeout", 1, 3600)

    def flag(self, name):
        return (self.control_dir / name).is_file()

    def retry_after_header(self):
        for name in ("reject-connect", "unavailable-connect"):
            path = self.control_dir / name
            if not path.is_file():
                continue
            raw = path.read_text(encoding="utf-8").strip()
            if raw:
                return raw
        return None

    def kick_spec(self):
        path = self.control_dir / "kick-reason"
        if not path.is_file():
            return None
        lines = path.read_text(encoding="utf-8").splitlines()
        if not lines:
            return (0.1, "")
        try:
            delay = float(lines[0].strip())
            reason = lines[1] if len(lines) > 1 else ""
            return (max(0.0, delay), reason)
        except ValueError:
            return (0.1, lines[0])

    def record_login(self, field, form):
        """Whether a login used what expected-login.json asks for, never what it used."""
        expected = self.control_dir / "expected-login.json"
        if expected.is_file():
            matches = form.findtext(f".//{field}") == json.loads(expected.read_text(encoding="utf-8"))[field]
            self.record("login-field", field=field, matches=matches)
            return matches
        return None

    def record(self, kind, **fields):
        line = json.dumps({"event": kind, **fields}) + "\n"
        with self.event_lock:
            self.events.append(line)
            with (self.control_dir / "events.jsonl").open("a", encoding="utf-8") as log:
                log.write(line)
                log.flush()

    def serve_event_snapshots(self):
        """Answer guest snapshot requests with a fresh filename so VirtioFS
        never returns a stale cached view of host-appended events.jsonl."""
        while not self._stop_snapshots.is_set():
            try:
                entries = list(os.scandir(self.control_dir))
            except OSError:
                break
            for entry in entries:
                name = entry.name
                if not (name.startswith("events-sync-") and name.endswith(".req")):
                    continue
                stem = name[:-4]
                with self.event_lock:
                    payload = "".join(self.events)
                tmp = self.control_dir / f"{stem}.tmp"
                reply = self.control_dir / f"{stem}.jsonl"
                try:
                    tmp.write_text(payload, encoding="utf-8")
                    # Remove the request marker before exposing the reply so the
                    # guest never races with host cleanup on VirtioFS.
                    try:
                        Path(entry.path).unlink(missing_ok=True)
                    except OSError:
                        pass
                    tmp.replace(reply)
                except OSError:
                    try:
                        tmp.unlink(missing_ok=True)
                    except OSError:
                        pass
                    try:
                        Path(entry.path).unlink(missing_ok=True)
                    except OSError:
                        pass
            self._stop_snapshots.wait(0.01)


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
    https = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    https.load_cert_chain(args.cert, args.key)
    if args.require_client_cert:
        tls.load_verify_locations(cafile=str(args.require_client_cert))
        tls.verify_mode = ssl.CERT_REQUIRED
    args.control_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    with Gateway((args.listen, args.port), tls, args.control_dir, https) as gateway:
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
        snapshots = threading.Thread(target=gateway.serve_event_snapshots, daemon=True)
        snapshots.start()
        try:
            gateway.serve_forever()
        finally:
            gateway._stop_snapshots.set()
            snapshots.join(timeout=1)
            ready.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
