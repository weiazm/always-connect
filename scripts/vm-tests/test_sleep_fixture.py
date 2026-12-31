"""Unit tests for the shared guest sleep/wake and power-cut fixtures."""

import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

RUNNER = Path(__file__).resolve().parent
sys.path.insert(0, str(RUNNER))

import host  # noqa: E402
import sleep_fixture  # noqa: E402
import usernet  # noqa: E402


class _FakeProcess:
    def __init__(self, pid=424242):
        self.pid = pid
        self.returncode = None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = -signal.SIGKILL
        return self.returncode


class SleepFixtureTest(unittest.TestCase):
    def _make_guest(self, tmp):
        guest = host.Guest.__new__(host.Guest)
        guest.name = "test-clone"
        guest.console_log = Path(tmp) / "console.log"
        guest.ssh_port = 22222
        guest.known_hosts = Path(tmp) / "known-hosts"
        guest.address = "127.0.0.1"
        guest.boot_session = "11111111-1111-1111-1111-111111111111"
        guest.ssh_control = None
        guest.vm_process = _FakeProcess()
        guest.vm_launch_spec = None
        return guest

    def test_guest_pause_sends_sigstop_and_sigcont_for_cycles(self):
        with tempfile.TemporaryDirectory() as tmp:
            guest = self._make_guest(tmp)
            walls = iter(["1000", "1004"])
            guest.call = mock.MagicMock(side_effect=lambda *a, **kw: mock.Mock(stdout=next(walls)))
            guest.connect = mock.MagicMock()
            guest.close_shared_ssh = mock.MagicMock()
            signals = []
            with mock.patch.object(host.os, "kill", side_effect=lambda pid, sig: signals.append((pid, sig))), \
                 mock.patch.object(host.time, "sleep"):
                result = guest.pause(1.0, cycles=3, awake_between=0.5)
            self.assertEqual(signals, [
                (424242, signal.SIGSTOP), (424242, signal.SIGCONT),
                (424242, signal.SIGSTOP), (424242, signal.SIGCONT),
                (424242, signal.SIGSTOP), (424242, signal.SIGCONT),
            ])
            guest.connect.assert_called_once_with(same_boot=True)
            self.assertEqual(result["cycles"], 3)
            self.assertEqual(result["guest_wall_delta_seconds"], 4)
            self.assertTrue(result["same_boot"])

    def test_guest_pause_always_resumes_on_sleep_interrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            guest = self._make_guest(tmp)
            guest.call = mock.MagicMock(return_value=mock.Mock(stdout="1000"))
            guest.close_shared_ssh = mock.MagicMock()
            signals = []
            with mock.patch.object(host.os, "kill", side_effect=lambda pid, sig: signals.append((pid, sig))), \
                 mock.patch.object(host.time, "sleep", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    guest.pause(5.0)
            self.assertEqual(signals, [(424242, signal.SIGSTOP), (424242, signal.SIGCONT)])

    def test_watch_pause_requests_services_req_and_writes_reply(self):
        with tempfile.TemporaryDirectory() as tmp:
            case_dir = Path(tmp)
            guest = mock.MagicMock()
            guest.pause.return_value = {"cycles": 2, "pause_seconds": 3.0, "same_boot": True}
            (case_dir / "host-pause-abc123.req").write_text(
                json.dumps({"seconds": 3.0, "cycles": 2, "awake_between": 0.5}), encoding="utf-8"
            )
            (case_dir / "exit-code").write_text("0\n", encoding="utf-8")
            handled = sleep_fixture.watch_pause_requests(guest, case_dir, timeout=5, poll_interval=0.01)
            self.assertEqual(handled, 1)
            guest.pause.assert_called_once_with(3.0, cycles=2, awake_between=0.5)
            reply = json.loads((case_dir / "host-pause-abc123.reply").read_text(encoding="utf-8"))
            self.assertEqual(reply["status"], "ok")
            self.assertEqual(reply["observed"]["cycles"], 2)
            self.assertFalse((case_dir / "host-pause-abc123.req").exists())

    def test_reopen_frames_rebinds_datagram_socket(self):
        with tempfile.TemporaryDirectory() as tmp:
            net = usernet.UserNetwork(tmp, Path(tmp) / "gvproxy.log", "02:00:00:00:00:01")
            net.directory = Path(tmp)
            net.process = _FakeProcess()
            old_sock = mock.MagicMock()
            net.frames = old_sock
            new_sock = mock.MagicMock()
            with mock.patch.object(usernet, "frame_socket", return_value=new_sock) as factory:
                result = net.reopen_frames()
            old_sock.close.assert_called_once()
            factory.assert_called_once_with(Path(tmp) / "gvproxy.sock", Path(tmp) / "vm.sock")
            self.assertIs(result, new_sock)
            self.assertIs(net.frames, new_sock)

    def test_faults_rb_syntax_and_negative_clock_jump(self):
        faults_rb = RUNNER / "faults.rb"
        check = subprocess.run(["/usr/bin/ruby", "-c", str(faults_rb)], capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stderr)
        text = faults_rb.read_text(encoding="utf-8")
        self.assertIn("offset.between?(-7200, 7200)", text)
        self.assertIn("def sleep_wake", text)
        self.assertIn("def block_udp", text)
        self.assertIn("def block_tcp", text)
        self.assertIn("def disk_full", text)
        self.assertIn("def vm_request_host_pause", text)


if __name__ == "__main__":
    unittest.main()
