"""Regression tests for VM harness false-positive fixes."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import host
import protection_cases


class HarnessSshAndIdentityTests(unittest.TestCase):
    def _guest(self, tmp):
        guest = object.__new__(host.Guest)
        guest.name = "alwaysconnect-test-unit"
        guest.console_log = Path(tmp) / "console.log"
        guest.ssh_port = 51234
        guest.known_hosts = Path(tmp) / "known-hosts"
        guest.address = "127.0.0.1"
        guest.boot_session = None
        guest.dns_fixture = None
        guest.ssh_control = None
        guest._graphical_uid = None
        return guest

    def test_reuse_ssh_is_reentrant_and_respects_dedicated_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            guest = self._guest(tmp)
            with patch.object(guest, "close_shared_ssh") as close_mock:
                with guest.reuse_ssh():
                    outer = guest.ssh_control
                    self.assertIsNotNone(outer)
                    shared = guest.ssh_args("/usr/bin/true")
                    self.assertIn("ControlMaster=auto", shared)
                    self.assertIn("ControlPersist=60s", shared)
                    self.assertIn("ServerAliveInterval=15", shared)
                    self.assertIn("ConnectTimeout=12", shared)
                    dedicated = guest.ssh_args("/usr/bin/true", dedicated=True)
                    self.assertNotIn("ControlMaster=auto", dedicated)
                    self.assertNotIn(outer, dedicated)
                    with guest.reuse_ssh():
                        self.assertEqual(guest.ssh_control, outer)
                    self.assertEqual(guest.ssh_control, outer)
                    close_mock.assert_not_called()
                close_mock.assert_called_once_with()
                self.assertIsNone(guest.ssh_control)

    def test_graphical_uid_caches_after_first_lookup(self):
        with tempfile.TemporaryDirectory() as tmp:
            guest = self._guest(tmp)
            reply = MagicMock(stdout="501\n")
            with patch.object(guest, "call", return_value=reply) as call_mock:
                self.assertEqual(guest.graphical_uid(), "501")
                self.assertEqual(guest.graphical_uid(), "501")
            call_mock.assert_called_once()

    def test_format_error_detail_preserves_stderr_and_redacts_secrets(self):
        err = subprocess.CalledProcessError(1, ["/usr/bin/security"], stderr="line1\nsec: item not found\n")
        self.assertEqual(host._format_error_detail(err), "CalledProcessError (exit 1: sec: item not found)")
        secret_err = subprocess.CalledProcessError(1, ["/usr/bin/security"], stderr=f"bad {host.CSTP_KEYCHAIN_PASSWORD}")
        self.assertEqual(host._format_error_detail(secret_err), "CalledProcessError (exit 1)")

    def test_cstp_guest_identity_runs_in_one_atomic_graphical_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            guest = self._guest(tmp)
            calls = []

            def fake_graphical_call(*args, **kwargs):
                calls.append(args)
                if args[:2] == ("/usr/bin/security", "list-keychains"):
                    return MagicMock(stdout='"/Users/vmtest/Library/Keychains/login.keychain-db"\n')
                return MagicMock(stdout="")

            signed = MagicMock(stderr="CDHash=" + ("a" * 40) + "\n")
            with patch.object(guest, "graphical_call", side_effect=fake_graphical_call), \
                 patch.object(guest, "call", return_value=signed):
                with host.cstp_guest_identity(guest, "/Volumes/My Shared Files/output/OWN-TUN-04/cstp/client.p12"):
                    # Setup is 1 list-keychains + 1 consolidated bash session.
                    self.assertEqual(len(calls), 2)
                    self.assertEqual(calls[1][0], "/bin/bash")
                    script = calls[1][2]
                    for step in ("create-keychain", "set-keychain-settings", "unlock-keychain",
                                 "import", "set-key-partition-list", "list-keychains"):
                        self.assertIn(step, script)
            # Cleanup restores keychain list and deletes disposable keychain.
            self.assertEqual(len(calls), 4)
            self.assertEqual(calls[2][:2], ("/usr/bin/security", "list-keychains"))
            self.assertEqual(calls[3][:2], ("/usr/bin/security", "delete-keychain"))


class RootObserverTests(unittest.TestCase):
    def test_root_observer_uses_guest_local_apfs_stop_file_and_dedicated_ssh(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            (output / "observer.reply").write_text('{"ready":true}', encoding="utf-8")
            guest = MagicMock()
            guest.root_args.return_value = ["/usr/bin/true"]

            proc = MagicMock()
            proc.stdin = MagicMock()
            proc.poll.return_value = None
            proc.communicate.return_value = ("", "")
            proc.returncode = 0

            fake_host = MagicMock()
            fake_host.password.return_value = "pw"
            fake_host.await_condition.side_effect = lambda _s, _m, fn: fn()

            with patch("protection_cases._host", return_value=fake_host), \
                 patch("protection_cases.subprocess.Popen", return_value=proc):
                with protection_cases.root_observer(guest, output, "OWN-TUN-04"):
                    pass

            self.assertTrue((output / "observer-stop").is_file())
            args, kwargs = guest.root_args.call_args
            self.assertTrue(kwargs.get("dedicated"))
            guest_stop = args[-1]
            self.assertRegex(guest_stop, r"^/private/var/root/alwaysconnect-observer-[0-9a-f]{12}\.stop$")
            guest.root.assert_called_once_with("/usr/bin/touch", guest_stop, timeout=6)

    def test_root_observer_terminates_stuck_process_without_hanging(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)
            (output / "observer.reply").write_text('{"ready":true}', encoding="utf-8")
            guest = MagicMock()
            guest.root_args.return_value = ["/usr/bin/true"]

            proc = MagicMock()
            proc.stdin = MagicMock()
            proc.poll.return_value = None
            proc.communicate.side_effect = [
                subprocess.TimeoutExpired(cmd="ssh", timeout=14),
                ("", "observer stuck on test\n"),
            ]
            proc.returncode = -15

            fake_host = MagicMock()
            fake_host.password.return_value = "pw"
            fake_host.await_condition.side_effect = lambda _s, _m, fn: fn()

            with patch("protection_cases._host", return_value=fake_host), \
                 patch("protection_cases.subprocess.Popen", return_value=proc):
                with self.assertRaisesRegex(RuntimeError, "timeout: observer stuck on test"):
                    with protection_cases.root_observer(guest, output, "OWN-TUN-04"):
                        pass
            proc.terminate.assert_called_once_with()


class Drop01PacketCaptureTests(unittest.TestCase):
    def _run_drop_01_ruby(self, before_pkts, held_pkts, after_pkts, *, ping_pkts=2, drops=0, tcp_blocked=True):
        ruby = f"""
require 'json'
require 'open3'
require 'socket'
module VMFaults
  class Error < StandardError
    def initialize(status, message, **data)
      super(message)
    end
  end
end
class FakeTcp
  def write_nonblock(_data); raise Errno::EPIPE if {str(tcp_blocked).lower()}; 10; end
  def read_nonblock(_n); 'HTTP/1.1 200 OK'; end
  def close; nil; end
end
class TCPSocket
  class << self
    def new(*_args); FakeTcp.new; end
  end
end
class IO
  class << self
    alias orig_select select
    def select(r, *_rest)
      r && r.first.is_a?(FakeTcp) ? r : orig_select(r, *_rest)
    end
  end
end
def check(cond, msg); raise msg unless cond; end
LIFECYCLE_CURL_NETWORK_FAILURES = [7, 28].freeze
load {str(TESTS_DIR / 'cases_protection.rb')!r}

def protection_guard(_scratch, _id); yield '203.0.113.10'; end
def protection_hold; true; end
def protection_block_rules(_id, _s); {{ 'rules' => 6, 'block_rules' => 1 }}; end
def protection_https(_addr, seconds: 2); 7; end
def protection_no_dns(_server); 9; end
def lifecycle_status; {{ holding: true }}; end
def protection_release(_id, _i, _addr, *_a); {{ recovered: true }}; end
def lifecycle_mark(_id, _name); true; end
def protection_request(_id, name, seconds: 8)
  {{ 'capture_started' => true, 'gateway' => '192.168.127.1', 'dns_target' => PROTECTION_DNS_PROBE }}
end
COUNTS = {{ '0' => {before_pkts}, '1' => {held_pkts}, '2' => {after_pkts} }}
def protection_message(_id, name, seconds: 8)
  idx = name[/\\d+\\z/]
  {{ 'dns_packets' => COUNTS.fetch(idx), 'gateway_ping_packets' => {ping_pkts}, 'kernel_drops' => {drops} }}
end
module Open3
  class << self
    alias orig_capture3 capture3
    def capture3(*_args)
      ['', '', Struct.new(:exitstatus, :success?).new(0, true)]
    end
  end
end
res = case_drop_01('/tmp')
puts JSON.generate(res)
"""
        return subprocess.run(["/usr/bin/ruby", "-e", ruby], capture_output=True, text=True, timeout=10)

    def test_drop_01_passes_when_udp53_leaves_direct_and_drops_to_zero_while_holding(self):
        proc = self._run_drop_01_ruby(2, 0, 2)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["dns_before_hold"]["dns_packets"], 2)
        self.assertEqual(data["dns_while_holding"]["dns_packets"], 0)
        self.assertEqual(data["dns_after_disconnect"]["dns_packets"], 2)

    def test_drop_01_fails_when_udp53_leaks_while_holding_or_missing_when_direct(self):
        self.assertNotEqual(self._run_drop_01_ruby(0, 0, 2).returncode, 0)
        self.assertNotEqual(self._run_drop_01_ruby(2, 1, 2).returncode, 0)
        self.assertNotEqual(self._run_drop_01_ruby(2, 0, 0).returncode, 0)
        self.assertNotEqual(self._run_drop_01_ruby(2, 0, 2, ping_pkts=0).returncode, 0)
        self.assertNotEqual(self._run_drop_01_ruby(2, 0, 2, drops=1).returncode, 0)
        self.assertNotEqual(self._run_drop_01_ruby(2, 0, 2, tcp_blocked=False).returncode, 0)


    def test_cfg12_select_dns_replacement_retries_click_without_reopen(self):
        from contextlib import contextmanager
        import sharing_cases

        clicks = []
        moves = []
        t = [0.0]

        class Screen:
            def move(self, x, y):
                moves.append((x, y))

        class FakeUI:
            def click(self, point):
                clicks.append(point)

            @contextmanager
            def connect(self):
                yield Screen()

            def capture_badge(self, _path, *, badge=None):
                # First click swallowed by focus; second click turns badge green.
                green = 200 if len(clicks) >= 2 else 0
                return (badge or {"x": 0.72, "y": 0.37}, green, b"frame")

        class FakeHost:
            def await_condition(self, _timeout, message, predicate):
                for _ in range(10):
                    val = predicate()
                    if val:
                        return val
                    t[0] += 1.0
                raise RuntimeError(message)

        with unittest.mock.patch.object(sharing_cases, "_switch_center_beside", return_value={"x": 0.76, "y": 0.37}):
            out = sharing_cases._select_dns_replacement(
                FakeHost(), FakeUI(), None, {"x": 0.72, "y": 0.37}, b"frame",
                timeout=12, retry_interval=1.5, max_retries=3, monotonic=lambda: t[0],
            )
        self.assertEqual(out[1], 200)
        self.assertEqual(out[3], 2)
        self.assertEqual(len(clicks), 2)
        self.assertEqual(moves, [(60, 1000), (60, 1000)])
        src = (Path(__file__).parent / "sharing_cases.py").read_text()
        self.assertNotIn('"/usr/bin/open", "-a"', src)

    def test_cfg12_select_dns_replacement_detects_green_badge_when_ocr_drops_green_pill(self):
        from contextlib import contextmanager
        import sharing_cases

        clicks = []
        ocr_calls = []
        t = [0.0]

        class Screen:
            def click(self, _x, _y):
                pass
            def move(self, _x, _y):
                pass
            def screenshot(self):
                return b"green-frame" if len(clicks) % 2 == 1 else b"grey-frame"

        class FakeUI(sharing_cases._ShareImportConsole):
            def __init__(self):
                pass
            @contextmanager
            def connect(self):
                yield Screen()
            def click(self, point):
                clicks.append(point)

        class FakeHost:
            def await_condition(self, _timeout, message, predicate):
                for _ in range(10):
                    val = predicate()
                    if val:
                        return val
                    t[0] += 1.0
                raise RuntimeError(message)

        def fake_ocr(_cmd):
            ocr_calls.append(1)
            return "[]"

        def fake_green(frame, _badge):
            return 400 if frame == b"green-frame" else 0

        with (
            unittest.mock.patch.object(sharing_cases, "_switch_center_beside", return_value={"x": 0.76, "y": 0.37}),
            unittest.mock.patch.object(sharing_cases, "run_ocr", side_effect=fake_ocr),
            unittest.mock.patch.object(sharing_cases, "_green_badge_pixels", side_effect=fake_green),
        ):
            out = sharing_cases._select_dns_replacement(
                FakeHost(), FakeUI(), None, {"x": 0.72, "y": 0.37}, b"grey-frame",
                timeout=12, retry_interval=1.5, max_retries=3, monotonic=lambda: t[0],
            )
        # Click #1 turned the pill green; must succeed immediately on click #1 without
        # calling OCR (which drops green-on-green "替换") or clicking a 2nd time to turn it off!
        self.assertEqual(out[1], 400)
        self.assertEqual(out[3], 1)
        self.assertEqual(len(clicks), 1)
        self.assertEqual(ocr_calls, [])

    def test_drop13_reads_hold_caption_from_cropped_panel_rows(self):
        import quality_ui_cases
        src = (Path(__file__).parent / "quality_ui_cases.py").read_text()
        start = src.index("def case_drop_13(")
        end = src.index("def case_prx_16(")
        body = src[start:end]
        self.assertNotIn("read=ui.panel()", body)
        self.assertIn("read=ui.panel_rows", body)
        # Full-screen Vision OCR can misread red small-print '网络已拦截' as '网给已拦截',
        # while cropped panel OCR reads '网络已拦截'. Verify _panel_caption matches cropped text.
        self.assertIsNone(quality_ui_cases._panel_caption([{"text": "希起时。网给已拦截，请伙复宜…"}], True))
        self.assertEqual(quality_ui_cases._panel_caption([{"text": "器超时。网络已拦截，请恢复直…"}], True), "网络已拦截")

    def test_rcv02_saves_and_restores_group_username(self):
        src = (Path(__file__).parent / "release_recovery_cases.py").read_text()
        start = src.index("def case_rcv_02(")
        end = src.index("def case_flt_05(")
        body = src[start:end]
        self.assertIn("defaults read group.com.alwaysconnect.app username", body)
        self.assertIn("defaults delete group.com.alwaysconnect.app username", body)
        self.assertIn('"username", "-string", prev_user', body)

    def test_off01_always_restores_dhcp_service_after_link_down(self):
        src = (Path(__file__).parent / "cases_protection.rb").read_text()
        start = src.index("def protection_cleanup(")
        end = src.index("def protection_guard(")
        body = src[start:end]
        self.assertIn("id == 'OFF-01' ||", body)
        self.assertNotIn("(id == 'OFF-01' && !https_probe", body)

    def test_modal_dismissal_waits_past_panel_cooldown_and_open_preview_uses_open_panel(self):
        import host
        import sharing_cases
        from unittest.mock import Mock, patch

        rows = [
            {"text": 'Allow "AlwaysConnect" to find', "x": 0.49, "y": 0.30},
            {"text": "devices on local networks?", "x": 0.49, "y": 0.33},
            {"text": "Don't Allow", "x": 0.44, "y": 0.44},
            {"text": "Allow", "x": 0.56, "y": 0.44},
        ]
        screen = Mock(width=2048, height=1536)
        sleeps = []
        with patch.object(host.time, "sleep", side_effect=sleeps.append):
            self.assertTrue(host.Guest._dismiss_blocking_prompt(screen, rows))
        self.assertGreaterEqual(sum(sleeps), 0.5)

        src = (Path(__file__).parent / "sharing_cases.py").read_text()
        start = src.index("def open_preview(")
        end = src.index("self.click(self.wait(\"通用\"", start)
        body = src[start:end]
        self.assertIn("_open_panel(self.guest)", body)
        self.assertNotIn("menu_button", body)
        self.assertNotIn("approve_local_network_prompt", body)


if __name__ == "__main__":
    unittest.main()
