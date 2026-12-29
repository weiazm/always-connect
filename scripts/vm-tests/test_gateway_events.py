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


if __name__ == "__main__":
    unittest.main()
