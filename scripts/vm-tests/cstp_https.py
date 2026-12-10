"""Fixture-only HTTPS endpoint carried by the mock CSTP link.

The outer TLS tunnel supplies ordered, reliable delivery. Only the test
addresses are serviced. A socket from the guest never reaches an external
network through this peer.
"""

import secrets
import socket
import ssl
import struct


ORIGIN_IP = socket.inet_aton("198.18.200.20")
PRIMARY_IP = socket.inet_aton("198.18.200.4")
BACKUP_IP = socket.inet_aton("198.18.200.5")
NAMES = {"vm-proxy.example": ORIGIN_IP, "vm-dns-primary.example": PRIMARY_IP,
         "vm-dns-backup.example": BACKUP_IP}
SYN, ACK, FIN, RST, PUSH = 2, 16, 1, 4, 8


class HTTPSFlow:
    def __init__(self, context, request):
        self.server_seq = secrets.randbits(32)
        self.guest_seq = None
        self.inbound = ssl.MemoryBIO()
        self.outbound = ssl.MemoryBIO()
        self.tls = context.wrap_bio(self.inbound, self.outbound, server_side=True)
        self.request = request
        self.handshook = False
        self.closing = False
        self.buffer = bytearray()

    def receive(self, body):
        self.inbound.write(body)
        try:
            if not self.handshook:
                self.tls.do_handshake()
                self.handshook = True
            while True:
                data = self.tls.read(8192)
                if not data:
                    break
                self.buffer.extend(data)
                if len(self.buffer) > 16384:
                    raise ValueError("Fixture HTTPS request exceeded its limit")
                head, separator, content = self.buffer.partition(b"\r\n\r\n")
                if not separator:
                    continue
                lines = bytes(head).split(b"\r\n")
                headers = {name.lower(): value.strip() for name, value in (line.split(b":", 1) for line in lines[1:])}
                size = int(headers.get(b"content-length", b"0"))
                if not 0 <= size <= 4096:
                    raise ValueError("Invalid fixture HTTPS request length")
                if len(content) < size:
                    continue
                del self.buffer[:len(head) + 4 + size]
                status, mime, response = self.request(lines[0], bytes(content[:size]))
                self.closing = headers.get(b"connection", b"").lower() == b"close"
                connection = "Connection: close\r\n" if self.closing else ""
                self.tls.write(f"HTTP/1.1 {status}\r\nContent-Type: {mime}\r\nContent-Length: {len(response)}\r\n{connection}\r\n"
                               .encode() + response)
                if self.closing:
                    self.tls.unwrap()
                    break
        except ssl.SSLWantReadError:
            pass
        return self.outbound.read()


class HTTPSPeer:
    def __init__(self, context, request, checksum, packet):
        self.context = context
        self.request = request
        self.checksum = checksum
        self.packet = packet
        self.flows = {}

    def reply(self, packet):
        if len(packet) < 40 or packet[0] >> 4 != 4 or packet[9] != socket.IPPROTO_TCP:
            return []
        src, dst = packet[12:16], packet[16:20]
        if dst not in NAMES.values():
            return []
        offset = (packet[0] & 0xf) * 4
        length, fragment = struct.unpack_from("!H2xH", packet, 2)
        if fragment & 0x3fff or not 20 <= offset <= length - 20 <= len(packet) - 20 or length > len(packet):
            return []
        sport, dport, seq = struct.unpack_from("!HHI", packet, offset)
        flags = packet[offset + 13]
        header_size = (packet[offset + 12] >> 4) * 4
        if dport != 443 or not 20 <= header_size <= length - offset:
            return []
        key = (src, sport, dst)
        if flags & RST:
            self.flows.pop(key, None)
            return []
        if flags & SYN:
            if len(self.flows) >= 32 and key not in self.flows:
                return []
            flow = HTTPSFlow(self.context, lambda line, body: self.request(dst, line, body))
            flow.guest_seq = (seq + 1) & 0xffffffff
            self.flows[key] = flow
            return [self.segment(key, flow, SYN | ACK)]
        flow = self.flows.get(key)
        if flow is None:
            return []
        body = packet[offset + header_size:length]
        if (body or flags & FIN) and seq != flow.guest_seq:
            return [self.segment(key, flow, ACK)]
        if flags & FIN:
            flow.guest_seq = (seq + len(body) + 1) & 0xffffffff
            self.flows.pop(key)
            return [self.segment(key, flow, FIN | ACK)]
        if not body:
            return []
        flow.guest_seq = (seq + len(body)) & 0xffffffff
        try:
            data = flow.receive(body)
        except (KeyError, ValueError, ssl.SSLError):
            self.flows.pop(key)
            return [self.segment(key, flow, RST | ACK)]
        segments = [self.segment(key, flow, PUSH | ACK, data[i:i + 1024]) for i in range(0, len(data), 1024)]
        if flow.closing:
            segments.append(self.segment(key, flow, FIN | ACK))
            self.flows.pop(key, None)
        return segments or [self.segment(key, flow, ACK)]

    def segment(self, key, flow, flags, data=b""):
        dst, port, src = key
        tcp = struct.pack("!HHIIBBHHH", 443, port, flow.server_seq, flow.guest_seq, 0x50, flags, 16384, 0, 0) + data
        pseudo = struct.pack("!4s4sBBH", src, dst, 0, socket.IPPROTO_TCP, len(tcp))
        tcp = tcp[:16] + struct.pack("!H", self.checksum(pseudo + tcp)) + tcp[18:]
        flow.server_seq = (flow.server_seq + len(data) + bool(flags & (SYN | FIN))) & 0xffffffff
        return self.packet(src, dst, socket.IPPROTO_TCP, tcp)
