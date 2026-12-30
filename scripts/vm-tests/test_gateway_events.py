import json
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import mock_cstp_gateway as gateway_mod


class GatewayEventSnapshotTests(unittest.TestCase):
    def test_host_gateway_snapshot_serves_in_memory_events_via_fresh_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = Path(tmp)
            (control / "options.json").write_text(json.dumps({"host_gateway": True}), encoding="utf-8")
            (control / "ready.json").write_text(json.dumps({"port": 1}), encoding="utf-8")
            # Simulate a stale VirtioFS cached events.jsonl missing the newest event.
            (control / "events.jsonl").write_text('{"event":"connected"}\n', encoding="utf-8")

            gw = object.__new__(gateway_mod.Gateway)
            gw.control_dir = control
            gw.event_lock = threading.Lock()
            gw.events = ['{"event":"connected"}\n', '{"event":"exit-trace","country":"US"}\n', '{"event":"exit-business"}\n']
            gw._stop_snapshots = threading.Event()

            worker = threading.Thread(target=gw.serve_event_snapshots, daemon=True)
            worker.start()
            try:
                ruby = f"""
require 'json'
load {str(TESTS_DIR / 'cases_own_tunnel.rb')!r}
dir = {str(control)!r}
puts JSON.generate({{
  trace: own_tun_events(dir, 'exit-trace').size,
  business: own_tun_events(dir, 'exit-business').size,
  connected: own_tun_events(dir, 'connected').size,
}})
"""
                proc = subprocess.run(["/usr/bin/ruby", "-e", ruby], capture_output=True, text=True, timeout=10)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                counts = json.loads(proc.stdout)
                self.assertEqual(counts, {"trace": 1, "business": 1, "connected": 1})
                # Snapshot request and reply files must be cleaned up.
                leftovers = [p.name for p in control.iterdir() if p.name.startswith("events-sync-")]
                self.assertEqual(leftovers, [])
            finally:
                gw._stop_snapshots.set()
                worker.join(timeout=2)

    def test_events_sync_survives_concurrent_req_unlink_and_repeated_polls(self):
        with tempfile.TemporaryDirectory() as tmp:
            control = Path(tmp)
            (control / "options.json").write_text(json.dumps({"host_gateway": True}), encoding="utf-8")
            (control / "ready.json").write_text(json.dumps({"port": 1}), encoding="utf-8")
            (control / "events.jsonl").write_text("", encoding="utf-8")

            gw = object.__new__(gateway_mod.Gateway)
            gw.control_dir = control
            gw.event_lock = threading.Lock()
            gw.events = ['{"event":"connected"}\n']
            gw._stop_snapshots = threading.Event()

            worker = threading.Thread(target=gw.serve_event_snapshots, daemon=True)
            worker.start()
            try:
                ruby = f"""
require 'json'
load {str(TESTS_DIR / 'cases_own_tunnel.rb')!r}
dir = {str(control)!r}
# Direct TOCTOU: unlink an already-gone path must never raise ENOENT.
own_tun_unlink_quietly(File.join(dir, 'events-sync-gone.req'))
40.times do
  lines = own_tun_events(dir, 'connected')
  abort 'missing connected event' unless lines.size == 1
end
puts 'ok'
"""
                proc = subprocess.run(["/usr/bin/ruby", "-e", ruby], capture_output=True, text=True, timeout=15)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout.strip(), "ok")
                leftovers = [p.name for p in control.iterdir() if p.name.startswith("events-sync-")]
                self.assertEqual(leftovers, [])
            finally:
                gw._stop_snapshots.set()
                worker.join(timeout=2)

    def test_serve_doh_and_serve_web_resolve_simultaneously(self):
        import socket, struct
        with tempfile.TemporaryDirectory() as tmp:
            control = Path(tmp)
            (control / "serve-doh").touch()
            (control / "serve-web").touch()
            gw = object.__new__(gateway_mod.Gateway)
            gw.control_dir = control
            gw.event_lock = threading.Lock()
            gw.events = []

            def build_dns_query(name):
                q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
                return struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)

            for hostname in ("www.gstatic.com", "vm-proxy.example", "vm-dns-primary.example"):
                dns_payload = build_dns_query(hostname)
                udp_pkt = gateway_mod.udp(socket.inet_aton("198.18.200.2"), gateway_mod.DNS_IP, 55555, 53, dns_payload)
                ip_pkt = gateway_mod.ipv4(socket.inet_aton("198.18.200.2"), gateway_mod.DNS_IP, socket.IPPROTO_UDP, udp_pkt)
                reply = gateway_mod.echo_answer(ip_pkt, gw)
                self.assertIsNotNone(reply, f"Expected DNS answer for {hostname}")
                # UDP payload starts at byte 28; DNS header ancount is at offset 6..8.
                _, flags, _, ancount, _, _ = struct.unpack_from("!6H", reply, 28)
                self.assertEqual(flags & 0x000f, 0, f"Expected NOERROR for {hostname}")
                self.assertEqual(ancount, 1, f"Expected 1 A record for {hostname}")


if __name__ == "__main__":
    unittest.main()
