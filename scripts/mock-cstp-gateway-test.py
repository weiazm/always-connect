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

    def dns_request(self, name=NAME, kind=1):
        question = b"".join(bytes([len(label)]) + label.encode() for label in name.split("."))
        query = struct.pack("!6H", 1234, 0x0100, 1, 0, 0, 0) + question + b"\0" + struct.pack("!HH", kind, 1)
        payload = struct.pack("!4H", 31337, 53, len(query) + 8, 0) + query
        return frame(0, packet(DNS, 17, payload)), query

    def assert_packet(self, reply, source, protocol):
        self.assertEqual(reply[0], 69)
        self.assertEqual(reply[9], protocol)
        self.assertEqual(struct.unpack_from("!H", reply, 2)[0], len(reply))
        self.assertEqual(reply[12:20], source + CLIENT)
        self.assertEqual(checksum(reply[:20]), 0)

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
        (self.control / "reject-connect").unlink()
        with self.connect_tls() as recovered:
            self.assertEqual(self.tunnel(recovered, cookie)[0], 200)
            recovered[0].sendall(dns)
            self.assertEqual(self.read_frame(recovered)[0], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
