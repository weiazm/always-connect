#!/usr/bin/env python3
"""Exercise the mock gateway over local TLS, without a VPN client or device."""

from contextlib import contextmanager
import http.client
import json
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from xml.etree import ElementTree as ET


GATEWAY = Path(__file__).resolve().parent / "vm-tests/mock_cstp_gateway.py"
CLIENT = socket.inet_aton("198.18.200.2")
DNS = socket.inet_aton("198.18.200.1")
TARGET = socket.inet_aton("198.18.200.20")
FRAME = struct.Struct("!4sHBB")
NAME = "corp-tunnel.example"
GATEWAY_NAME = "vm-cstp.example"


def openssl(directory, *args):
    subprocess.run(["openssl", *args], cwd=directory, capture_output=True, check=True, timeout=15)


def certificates(directory):
    directory.joinpath("ca.cnf").write_text(
        "[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ca\n"
        "[dn]\nCN=Mock CSTP test CA\n[ca]\n"
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n")
    openssl(directory, "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
            "-days", "1", "-config", "ca.cnf", "-keyout", "ca.key", "-out", "ca.pem")
    for index, (name, usage) in enumerate((("server", "serverAuth"), ("client", "clientAuth")), 1):
        ext = ("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
               f"extendedKeyUsage={usage}\nauthorityKeyIdentifier=keyid:always\n")
        if name == "server":
            ext += f"subjectAltName=DNS:{GATEWAY_NAME},IP:127.0.0.1\n"
        directory.joinpath("leaf.ext").write_text(ext)
        openssl(directory, "req", "-new", "-nodes", "-newkey", "rsa:2048",
                "-subj", f"/CN=Mock CSTP {name}", "-keyout", f"{name}.key", "-out", f"{name}.csr")
        openssl(directory, "x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-set_serial", str(index), "-days", "1", "-extfile", "leaf.ext", "-out", f"{name}.pem")


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(int.from_bytes(data[i:i + 2], "big") for i in range(0, len(data), 2))
    while total > 65535:
        total = (total >> 16) + (total & 65535)
    return 65535 - total


def packet(destination, protocol, payload):
    header = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(payload), 0, 0, 64, protocol, 0, CLIENT, destination)
    return header[:10] + struct.pack("!H", checksum(header)) + header[12:] + payload


def frame(kind, payload=b""):
    return FRAME.pack(b"STF\x01", len(payload), kind, 0) + payload


class GatewayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        scratch = tempfile.TemporaryDirectory(prefix="alwaysconnect-cstp-tests-")
        cls.addClassCleanup(scratch.cleanup)
        cls.certs = Path(scratch.name)
        certificates(cls.certs)

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix="alwaysconnect-cstp-control-")
        self.addCleanup(scratch.cleanup)
        self.control = Path(scratch.name)
        self.gateway = subprocess.Popen(
            [sys.executable, "-B", str(GATEWAY), "--cert", self.certs / "server.pem",
             "--key", self.certs / "server.key", "--require-client-cert", self.certs / "ca.pem",
             "--expected-server-name", GATEWAY_NAME,
             "--control-dir", self.control], stderr=subprocess.PIPE)
        self.addCleanup(self.stop_gateway)
        ready = self.control / "ready.json"
        deadline = time.monotonic() + 6
        while not ready.is_file():
            if self.gateway.poll() is not None:
                self.fail(self.gateway.stderr.read().decode())
            self.assertLess(time.monotonic(), deadline, "Gateway did not listen")
            time.sleep(0.02)
        self.port = json.loads(ready.read_text())["port"]

    def stop_gateway(self):
        self.gateway.terminate()
        try:
            self.gateway.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            self.gateway.kill()
            self.gateway.communicate(timeout=3)

    @contextmanager
    def connect_tls(self, identity="client", *, server_name="127.0.0.1"):
        context = ssl.create_default_context(cafile=str(self.certs / "ca.pem"))
        if identity:
            context.load_cert_chain(self.certs / f"{identity}.pem", self.certs / f"{identity}.key")
        with socket.create_connection(("127.0.0.1", self.port), timeout=2) as raw:
            with context.wrap_socket(raw, server_hostname=server_name) as stream:
                with stream.makefile("rb", buffering=0) as reply:
                    yield stream, reply

    def request(self, peer, method, path, body=b"", cookie=""):
        stream, reply = peer
        stream.sendall(f"{method} {path} HTTP/1.1\r\nHost: localhost\r\nCookie: {cookie}\r\n"
                       f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        status_line = reply.readline()
        self.assertTrue(status_line.startswith(b"HTTP/1.1 "), status_line)
        headers = http.client.parse_headers(reply)
        data = reply.read(int(headers.get("Content-Length", "0")))
        return int(status_line.split()[1]), headers, data

    def login(self, peer):
        context = ""
        for path, data, field in (("/", b"<config-auth/>", "username"),
                                  ("/auth", b"<auth><username>fixture</username></auth>", "password")):
            # OpenConnect may use a fresh TLS connection for each form request.
            with self.connect_tls() as session:
                status, headers, body = self.request(session, "POST", path, data, cookie=context)
            self.assertEqual(status, 200)
            self.assertEqual(ET.fromstring(body).find(".//input").get("name"), field)
            context = headers["Set-Cookie"].split(";", 1)[0]
        status, headers, body = self.request(peer, "POST", "/auth", b"<auth><password>fixture</password></auth>",
                                             cookie=context)
        self.assertEqual(status, 200)
        self.assertEqual(ET.fromstring(body).get("type"), "complete")
        cookies = dict(header.split(";", 1)[0].split("=", 1) for header in headers.get_all("Set-Cookie"))
        self.assertEqual(set(cookies), {"webvpn", "webvpncontext"})
        self.assertTrue(all(cookies.values()))
        return "webvpn=" + cookies["webvpn"]

    def tunnel(self, peer, cookie):
        return self.request(peer, "CONNECT", "/CSCOSSLC/tunnel", cookie=cookie)

    def read_frame(self, peer):
        stream, _ = peer
        header = self.read_bytes(stream, FRAME.size)
        magic, length, kind, reserved = FRAME.unpack(header)
        self.assertEqual((magic, reserved), (b"STF\x01", 0))
        return kind, self.read_bytes(stream, length)

    def read_bytes(self, stream, length):
        data = bytearray()
        while len(data) < length:
            chunk = stream.recv(length - len(data))
            self.assertTrue(chunk, "Premature TLS EOF")
            data.extend(chunk)
        return bytes(data)

    def events(self, kind):
        path = self.control / "events.jsonl"
        records = (json.loads(line) for line in path.read_text().splitlines()) if path.exists() else ()
        return [row for row in records if row["event"] == kind]

    def dns_request(self, name=NAME, kind=1, destination=DNS):
        question = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
        query = struct.pack("!6H", 1234, 0x0100, 1, 0, 0, 0) + question + b"\0" + struct.pack("!HH", kind, 1)
        payload = struct.pack("!4H", 31337, 53, len(query) + 8, 0) + query
        return frame(0, packet(destination, 17, payload)), query

    def assert_packet(self, reply, source, protocol):
        self.assertEqual(reply[0], 69)
        self.assertEqual(reply[9], protocol)
        self.assertEqual(struct.unpack_from("!H", reply, 2)[0], len(reply))
        self.assertEqual(reply[12:20], source + CLIENT)
        self.assertEqual(checksum(reply[:20]), 0)

    def test_tunnel_https_uses_the_requested_doh_peer(self):
        self.check_doh_failover("vm-proxy.example")

    def test_picker_query_is_answered_inside_the_fixture_tunnel(self):
        (self.control / "picker-dns").touch()
        self.check_doh_failover("example.com")

    def check_doh_failover(self, name):
        (self.control / "serve-doh").touch()
        (self.control / "primary-doh-down").touch()
        _, query = self.dns_request(name)
        with self.connect_tls() as peer:
            self.assertEqual(self.tunnel(peer, self.login(peer))[0], 200)
            for port, target, expected in ((31338, "198.18.200.4", 503), (31339, "198.18.200.5", 200)):
                address = socket.inet_aton(target)
                sequence, acknowledge = 218, 0

                def send(flags, content=b""):
                    nonlocal sequence
                    tcp = struct.pack("!HHIIBBHHH", port, 443, sequence, acknowledge, 0x50, flags, 16384, 0, 0)
                    peer[0].sendall(frame(0, packet(address, 6, tcp + content)))
                    sequence += len(content) + bool(flags & 3)

                def receive():
                    nonlocal acknowledge
                    kind, reply = self.read_frame(peer)
                    self.assertEqual(kind, 0)
                    self.assert_packet(reply, address, 6)
                    tcp = reply[20:]
                    _, _, remote_seq, remote_ack, offset, flags, *_ = struct.unpack_from("!HHIIBBHHH", tcp)
                    self.assertEqual(remote_ack, sequence)
                    pseudo = address + CLIENT + struct.pack("!BBH", 0, 6, len(tcp))
                    self.assertEqual(checksum(pseudo + tcp), 0)
                    data = tcp[(offset >> 4) * 4:]
                    acknowledge = (remote_seq + len(data) + bool(flags & 3)) & 0xffffffff
                    return flags, data

                send(2)
                self.assertEqual(receive(), (18, b""))
                send(16)
                incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
                context = ssl.create_default_context(cafile=str(self.certs / "ca.pem"))
                https = context.wrap_bio(incoming, outgoing, server_hostname=GATEWAY_NAME)
                for _ in range(12):
                    try:
                        https.do_handshake()
                        break
                    except ssl.SSLWantReadError:
                        if outgoing.pending:
                            send(24, outgoing.read())
                        _, data = receive()
                        if data:
                            incoming.write(data)
                else:
                    self.fail("Inner TLS did not complete")
                # Flush the final handshake flight before checking the HTTP reply.
                https.write(b"POST /dns-query HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\nContent-Length: " +
                            str(len(query)).encode() + b"\r\n\r\n" + query)
                send(24, outgoing.read())
                for _ in range(12):
                    _, data = receive()
                    if data:
                        incoming.write(data)
                    try:
                        reply = https.read()
                    except ssl.SSLWantReadError:
                        continue
                    self.assertEqual(int(reply.split(b" ", 2)[1]), expected)
                    if expected == 200:
                        self.assertTrue(reply.endswith(TARGET))
                    break
                else:
                    self.fail("No DoH response followed the inner TLS handshake")
                for _ in range(4):
                    flags, _ = receive()
                    if flags & 1:
                        break
                else:
                    self.fail("HTTPS peer did not close a connection that requested EOF")
        self.assertEqual([(item["peer"], item["name"]) for item in self.events("doh")],
                         [("primary", name), ("backup", name)])

    def test_authentication_upgrade_and_client_certificate(self):
        for identity in (None, "server"):
            with self.subTest(identity=identity):
                with self.assertRaises((ssl.SSLError, ConnectionError)):
                    with self.connect_tls(identity) as peer:
                        peer[0].sendall(b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                        peer[0].recv(1)
        for bad_cookie in ("", "webvpn=wrong"):
            with self.connect_tls() as peer:
                self.assertEqual(self.tunnel(peer, bad_cookie)[0], 401)
        with self.connect_tls() as peer:
            self.assertEqual(self.request(peer, "POST", "/auth", b"<auth/>")[0], 401)
        with self.connect_tls() as peer:
            cookie = self.login(peer)
        with self.connect_tls() as peer:
            status, headers, data = self.tunnel(peer, cookie)
            self.assertEqual((status, data), (200, b""))
            self.assertEqual(dict((key, headers[f"X-CSTP-{key}"]) for key in
                                  ("Version", "Address", "Netmask", "DNS", "MTU", "DPD", "Keepalive", "Split-Include")),
                             {"Version": "1", "Address": "198.18.200.2", "Netmask": "255.255.255.0",
                              "DNS": "198.18.200.1", "MTU": "1300", "DPD": "30", "Keepalive": "20",
                              "Split-Include": "0.0.0.0/0.0.0.0"})
            peer[0].sendall(frame(5))
            self.assertEqual(peer[0].recv(1), b"")
        self.assertEqual(self.events("connected"), [{"event": "connected", "client_certificate": True}])
        established = self.events("tls-established")
        self.assertTrue(established)
        self.assertTrue(all(event["client_certificate"] for event in established))

    def test_login_is_compared_and_never_recorded(self):
        for password, matches in (("fixture", True), ("another", False)):
            with self.subTest(matches=matches):
                expected = {"username": "fixture", "password": password}
                (self.control / "expected-login.json").write_text(json.dumps(expected))
                with self.connect_tls() as peer:
                    self.login(peer)
                self.assertEqual([(row["field"], row["matches"]) for row in self.events("login-field")][-2:],
                                 [("username", True), ("password", matches)])
        self.assertNotIn("another", (self.control / "events.jsonl").read_text())

    def second_login(self, kind, password=b"<auth><password>fixture</password></auth>"):
        """Up to the reply to the password. Returns the cookie and that reply."""
        (self.control / "second-factor").write_text(kind)
        context = ""
        for path, data in (("/", b"<config-auth/>"), ("/auth", b"<auth><username>fixture</username></auth>"),
                           ("/auth", password)):
            with self.connect_tls() as session:
                _, headers, body = self.request(session, "POST", path, data, cookie=context)
            context = headers["Set-Cookie"].split(";", 1)[0]
        return context, ET.fromstring(body)

    def second_reply(self, context, answer):
        with self.connect_tls() as session:
            _, _, body = self.request(session, "POST", "/auth",
                                      f"<auth><password>{answer}</password></auth>".encode(), cookie=context)
        return ET.fromstring(body)

    def test_second_step_after_the_password(self):
        context, asked = self.second_login("code")
        self.assertEqual(asked.find("auth").get("id"), "challenge")
        self.assertIn("App -> ", asked.find(".//message").get("param1"))
        refused = self.second_reply(context, "135790")
        self.assertEqual((refused.find("auth").get("id"), refused.find(".//input").get("name")), ("main", "password"))
        context, _ = self.second_login("code")
        self.assertEqual(self.second_reply(context, "246810").get("type"), "complete")
        self.assertEqual([row["matches"] for row in self.events("second-answer")], [False, True])
        self.assertNotIn("135790", (self.control / "events.jsonl").read_text())

    def test_second_step_with_a_choice_or_beside_the_password(self):
        context, _ = self.second_login("menu")
        self.assertIn("text message", self.second_reply(context, "2").findtext(".//message"))
        self.assertEqual(self.second_reply(context, "246810").get("type"), "complete")
        context, _ = self.second_login("menu")
        self.assertEqual(self.second_reply(context, "1").get("type"), "complete")
        both = b"<auth><password>fixture</password><secondary_password>246810</secondary_password></auth>"
        self.assertEqual(self.second_login("beside", both)[1].get("type"), "complete")

    def test_records_server_name_outcomes(self):
        for name in (GATEWAY_NAME, "127.0.0.1"):
            with self.connect_tls(server_name=name) as peer:
                self.assertEqual(self.tunnel(peer, "")[0], 401)
        with self.assertRaises(ssl.SSLCertVerificationError):
            with self.connect_tls(server_name="wrong.example"):
                self.fail("TLS accepted a certificate for the wrong hostname")
        self.assertEqual([row["outcome"] for row in self.events("tls-server-name")],
                         ["match", "absent", "mismatch"])

    def test_frames_and_tunnel_packets(self):
        with self.connect_tls() as peer:
            self.assertEqual(self.tunnel(peer, self.login(peer))[0], 200)
            stream, _ = peer
            dpd = frame(3, b"test")
            stream.sendall(dpd[:6])
            time.sleep(0.15)
            stream.sendall(dpd[6:] + frame(7))
            self.assertEqual(self.read_frame(peer), (4, b"test"))
            self.assertEqual(self.read_frame(peer), (7, b""))
            for kind, answer_count in ((1, 1), (28, 0)):
                request, query = self.dns_request(kind=kind)
                stream.sendall(request)
                frame_type, reply = self.read_frame(peer)
                self.assertEqual(frame_type, 0)
                self.assert_packet(reply, DNS, 17)
                segment = reply[20:]
                self.assertEqual(struct.unpack_from("!3H", segment), (53, 31337, len(segment)))
                pseudo = DNS + CLIENT + struct.pack("!BBH", 0, 17, len(segment))
                self.assertEqual(checksum(pseudo + segment), 0)
                self.assertEqual(struct.unpack_from("!6H", segment, 8), (1234, 0x8180, 1, answer_count, 0, 0))
                self.assertEqual(segment[20:8 + len(query)], query[12:])
                if answer_count:
                    self.assertEqual(segment[8 + len(query):], struct.pack("!HHHIH4s", 0xc00c, 1, 1, 0, 4, TARGET))
            for destination in (DNS, TARGET):
                echo = b"\x08\0\0\0" + b"\x11\x11\0\1odd"
                echo = echo[:2] + struct.pack("!H", checksum(echo)) + echo[4:]
                stream.sendall(frame(0, packet(destination, 1, echo)))
                frame_type, reply = self.read_frame(peer)
                self.assertEqual(frame_type, 0)
                self.assert_packet(reply, destination, 1)
                self.assertEqual(reply[20:22], b"\0\0")
                self.assertEqual(checksum(reply[20:]), 0)
                self.assertEqual(reply[24:], echo[4:])
        self.assertEqual([row["name"] for row in self.events("dns")], [NAME, NAME])

    def test_share_dns_switch_and_undo_use_distinct_cacheable_answers(self):
        (self.control / "cache-dns").touch()
        backup = socket.inet_aton("198.18.200.3")
        alternate_host = socket.inet_aton("198.18.200.21")
        with self.connect_tls() as peer:
            self.assertEqual(self.tunnel(peer, self.login(peer))[0], 200)
            for destination, expected in ((DNS, TARGET), (backup, alternate_host), (DNS, TARGET)):
                request, query = self.dns_request(destination=destination)
                peer[0].sendall(request)
                kind, reply = self.read_frame(peer)
                self.assertEqual(kind, 0)
                self.assert_packet(reply, destination, 17)
                self.assertEqual(reply[28 + len(query):], struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, expected))
        self.assertEqual([row["alternate"] for row in self.events("dns")], [False, True, False])

    def test_faults_clear_and_reconnect(self):
        with self.connect_tls() as first, self.connect_tls() as second:
            cookie = self.login(first)
            self.assertEqual(self.tunnel(first, cookie)[0], 200)
            self.assertEqual(self.tunnel(second, cookie)[0], 200)
            dns, _ = self.dns_request()
            (self.control / "dns-down").touch()
            first[0].sendall(dns + frame(3))
            self.assertEqual(self.read_frame(first), (4, b""))
            self.assertEqual(len(self.events("dns")), 1)
            (self.control / "dns-down").unlink()
            first[0].sendall(dns)
            self.assertEqual(self.read_frame(first)[0], 0)
            (self.control / "reject-connect").touch()
            (self.control / "drop-tunnel").touch()
            for peer in (first, second):
                self.assertEqual(peer[0].recv(1), b"")
            (self.control / "drop-tunnel").unlink()
        self.assertEqual(len(self.events("tunnel-dropped")), 2)
        with self.connect_tls() as rejected:
            self.assertEqual(self.tunnel(rejected, cookie)[0], 503)
        (self.control / "reject-connect").write_text("15\n", encoding="utf-8")
        with self.connect_tls() as retry_after:
            status, headers, _ = self.tunnel(retry_after, cookie)
            self.assertEqual(status, 503)
            self.assertEqual(headers.get("Retry-After"), "15")
        (self.control / "reject-connect").unlink()
        (self.control / "reject-session").touch()
        with self.connect_tls() as denied:
            self.assertEqual(self.tunnel(denied, cookie)[0], 401)
        self.assertEqual(len(self.events("session-rejected")), 1)
        (self.control / "reject-session").unlink()
        with self.connect_tls() as recovered:
            self.assertEqual(self.tunnel(recovered, cookie)[0], 200)
            recovered[0].sendall(dns)
            self.assertEqual(self.read_frame(recovered)[0], 0)

    def test_a_gateway_that_is_down_answers_nothing_and_keeps_the_session(self):
        with self.connect_tls() as peer:
            cookie = self.login(peer)
        (self.control / "gateway-down").touch()
        with self.assertRaises(OSError), self.connect_tls():
            pass
        (self.control / "gateway-down").unlink()
        with self.connect_tls() as back:
            self.assertEqual(self.tunnel(back, cookie)[0], 200)
        self.assertEqual(len(self.events("unanswered")), 1)

    def test_excluded_networks_are_only_declared_on_request(self):
        for declared in ([], ["192.168.0.0/255.255.0.0", "203.0.113.0/255.255.255.0"]):
            with self.connect_tls() as peer:
                status, headers, _ = self.tunnel(peer, self.login(peer))
                self.assertEqual(status, 200)
                self.assertEqual(headers.get_all("X-CSTP-Split-Exclude", []), declared)
            (self.control / "split-exclude").touch()

    def test_mtu_cap_header_and_oversized_packet_drop(self):
        (self.control / "mtu-cap").write_text("1200\n", encoding="utf-8")
        with self.connect_tls() as peer:
            status, headers, _ = self.tunnel(peer, self.login(peer))
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("X-CSTP-MTU"), "1200")
            # Oversized DATA frame (> 1200 bytes) is silently dropped; small DPD still answers.
            oversized = frame(0, packet(TARGET, 1, b"\x08\x00" + b"\x00" * 1220))
            peer[0].sendall(oversized + frame(3))
            self.assertEqual(self.read_frame(peer), (4, b""))
        dropped = self.events("mtu-dropped")
        self.assertEqual(len(dropped), 1)
        self.assertEqual(dropped[0]["cap"], 1200)
        self.assertGreater(dropped[0]["size"], 1200)

    def test_session_timeout_disconnects_and_invalidates_cookie(self):
        (self.control / "session-timeout").write_text("1\n", encoding="utf-8")
        with self.connect_tls() as peer:
            cookie = self.login(peer)
            status, headers, _ = self.tunnel(peer, cookie)
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("X-CSTP-Session-Timeout"), "1")
            kind, payload = self.read_frame(peer)
            self.assertEqual(kind, 5)  # CSTP DISCONNECT
            self.assertIn(b"Session timeout", payload)
        self.assertEqual(len(self.events("session-timeout")), 1)
        # Reusing the expired cookie must be rejected with 401.
        with self.connect_tls() as retry:
            self.assertEqual(self.tunnel(retry, cookie)[0], 401)
    def test_rekey_password_rejection_session_timeout_and_server_kick(self):
        # Password rejection matches ocserv: 200 auth-request with Login failed. and no webvpn cookie.
        (self.control / "reject-password").touch()
        context = ""
        for path, data in (("/", b"<config-auth/>"), ("/auth", b"<auth><username>fixture</username></auth>")):
            with self.connect_tls() as session:
                status, headers, _ = self.request(session, "POST", path, data, cookie=context)
                self.assertEqual(status, 200)
                context = headers["Set-Cookie"].split(";", 1)[0]
        with self.connect_tls() as session:
            status, headers, body = self.request(session, "POST", "/auth", b"<auth><password>bad</password></auth>", cookie=context)
        self.assertEqual(status, 200)
        root = ET.fromstring(body)
        self.assertEqual(root.get("type"), "auth-request")
        self.assertEqual(root.findtext(".//message"), "Login failed.")
        self.assertFalse(any(h.startswith("webvpn=") for h in headers.get_all("Set-Cookie", [])))
        (self.control / "reject-password").unlink()

        # Rekey frame is acknowledged with REKEY (6).
        with self.connect_tls() as peer:
            cookie = self.login(peer)
            self.assertEqual(self.tunnel(peer, cookie)[0], 200)
            peer[0].sendall(frame(6))
            self.assertEqual(self.read_frame(peer), (6, b""))
            peer[0].sendall(frame(5))
            self.assertEqual(peer[0].recv(1), b"")
        self.assertEqual(len(self.events("rekey")), 1)
        # Signed-off cookie must be rejected with 401.
        with self.connect_tls() as peer:
            self.assertEqual(self.tunnel(peer, cookie)[0], 401)

        # Server kick sends DISCONNECT (5) carrying reason byte + text.
        (self.control / "kick-reason").write_text("0.05\nSession terminated by administrator\n")
        with self.connect_tls() as peer:
            cookie = self.login(peer)
            self.assertEqual(self.tunnel(peer, cookie)[0], 200)
            self.assertEqual(self.read_frame(peer), (5, b"\xb0Session terminated by administrator"))
            self.assertEqual(peer[0].recv(1), b"")
        self.assertEqual(len(self.events("server-kicked")), 1)
        (self.control / "kick-reason").unlink()

        # Session timeout advertises X-CSTP-Session-Timeout, sends DISCONNECT and invalidates the cookie.
        (self.control / "session-timeout").write_text("1\n")
        with self.connect_tls() as peer:
            cookie = self.login(peer)
            status, headers, _ = self.tunnel(peer, cookie)
            self.assertEqual(status, 200)
            self.assertEqual(headers.get("X-CSTP-Session-Timeout"), "1")
            self.assertEqual(self.read_frame(peer), (5, b"\xb0Session timeout"))
            self.assertEqual(peer[0].recv(1), b"")
        self.assertEqual(len(self.events("session-timeout")), 1)
        with self.connect_tls() as peer:
            self.assertEqual(self.tunnel(peer, cookie)[0], 401)


if __name__ == "__main__":
    unittest.main(verbosity=2)
