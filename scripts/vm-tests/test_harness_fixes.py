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

    def test_capture_evidence_forbidden_details_classify_without_leaking_addresses(self):
        """Step B (ENV-07): forbidden packet classification records src/dst class,
        TCP flags, ms offset, and PF state match without writing any real IP."""
        src = protection_cases._OBSERVER
        start = src.index("def parse_pf_state_endpoint(")
        end = src.index("def capture_evidence(")
        helpers = src[start:end]
        ruby = f"""
require 'ipaddr'
require 'json'
{helpers}
route = {{ interface: 'en0', gateway: '192.168.127.1', lan: '192.168.127.0/24', address: '192.168.127.2' }}
states_start = parse_pf_states_text(<<~PF)
  en0 tcp 192.168.127.2:54321 -> 203.0.113.55:443       FIN_WAIT_2:FIN_WAIT_2
  all tcp 198.18.200.2:55000 -> 198.51.100.99:443       ESTABLISHED:ESTABLISHED
PF
states_stop = parse_pf_states_text("")
sw_rows = parse_skywalk_flows_text(<<~SW)
  TCP 192.168.127.2:54321 203.0.113.55:443 10 20 1/0 2/0 BE en0 1 0 0 ESTABLISHED ESTABLISHED 1 1 nsurlsessiond.412
SW
ns_rows = parse_netstat_tcp_text(<<~NS)
  tcp4 0 0 198.18.200.2.55000 198.51.100.99.443 ESTABLISHED 1 2 3 4 5 curl:901 0 0
NS
context = {{
  start_epoch: 1798656526.0,
  public_probe: '198.51.100.99',
  tunnel_ips: ['198.18.200.2'],
  pf_samples: [
    {{ ts: 1798656526.0, ok: true, rows: states_start }},
    {{ ts: 1798656530.0, ok: true, rows: states_stop }},
  ],
  skywalk_samples: [{{ ts: 1798656526.0, ok: true, rows: sw_rows }}],
  netstat_samples: [{{ ts: 1798656526.0, ok: true, rows: ns_rows }}]
}}
lines = [
  '1798656526.350000 IP 198.18.200.2.55000 > 198.51.100.99.443: Flags [F.], seq 1, ack 1, win 2048, length 0',
  '1798656527.125000 IP 192.168.127.2.54321 > 203.0.113.55.443: Flags [R], seq 2, win 0, length 0',
]
out = {{
  details: classify_forbidden_lines(lines, route, context),
  summary: summarize_pf_samples(context[:pf_samples]),
}}
puts JSON.generate(out)
"""
        proc = subprocess.run(["/usr/bin/ruby", "-e", ruby], capture_output=True, text=True, timeout=10)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        raw = proc.stdout
        # Zero real IPs may appear in serialized evidence.
        for ip in ("192.168.127.2", "198.18.200.2", "198.51.100.99", "203.0.113.55"):
            self.assertNotIn(ip, raw)
        data = json.loads(raw)
        d0, d1 = data["details"]
        self.assertEqual(d0["offset_ms"], 350)
        self.assertEqual(d0["src_class"], "tunnel")
        self.assertIs(d0["dst_is_public_probe"], True)
        self.assertEqual(d0["dst_class"], "public_probe")
        self.assertEqual(d0["dst_port"], 443)
        self.assertEqual(d0["tcp_flags"], "F.")
        self.assertEqual(d0["payload_bytes"], 0)
        self.assertIs(d0["pf_state_before_start"], True)
        self.assertIs(d0["pf_state_after_stop"], False)
        self.assertEqual(d0["pf_state_matched_interfaces"], ["all"])

        self.assertEqual(d1["offset_ms"], 1125)
        self.assertEqual(d1["src_class"], "physical")
        self.assertIs(d1["dst_is_public_probe"], False)
        self.assertEqual(d1["dst_class"], "public_other")
        self.assertEqual(d1["tcp_flags"], "R")
        self.assertIs(d1["pf_state_before_start"], True)
        self.assertEqual(d1["pf_state_matched_interfaces"], ["en0"])
        self.assertIs(d1["skywalk_flow_match"], True)
        self.assertEqual(d1["skywalk_processes"], ["nsurlsessiond"])
        self.assertIs(d0["netstat_socket_match"], True)
        self.assertEqual(d0["netstat_processes"], ["curl"])
        self.assertEqual(data["summary"]["start_total"], 2)
        self.assertEqual(data["summary"]["stop_total"], 0)
        self.assertIs(data["summary"]["any_sample_has_443"], True)

    def test_system_skywalk_teardown_strict_positive_and_negative_rules(self):
        script = protection_cases._OBSERVER
        start = script.index("def parse_pf_state_endpoint(")
        end = script.index("def capture_evidence(")
        helpers = script[start:end]

        driver = "require 'ipaddr'\nrequire 'json'\n" + helpers + """
route = { interface: 'en0', address: '192.168.127.2', lan: '192.168.127.0/24', gateway: '192.168.127.1' }
sw_text = <<~SW
  tcp4 192.168.127.2.60672 198.51.100.44.443 9779 3063 16/14 14/0 BE en0 10 1 tc-qwe----------_ ESTABLISHED ESTABLISHED 1.0 ms 0.2 ms com.apple.geod.591
  tcp4 192.168.127.2.52858 198.51.100.45.443 22968 3177 26/18 21/0 BE en0 7 1 tc-qwe----------_ ESTABLISHED ESTABLISHED 1.0 ms 0.2 ms appstored.137
  tcp4 192.168.127.2.50136 198.51.100.46.443 763 569 3/3 4/0 BE en0 5 0 tc-qwe----------_ ESTABLISHED ESTABLISHED 3.0 ms 0.1 ms trustd.192(mobileassetd.203)
  tcp4 192.168.127.2.49156 198.51.100.47.443 536 0 8/8 0/0 BE en0 1 - -c-q------------_ kernel_task.0(com.apple.geod.591)
  tcp4 192.168.127.2.51652 198.51.100.48.443 536 536 8/8 8/0 BE en0 24 1 tc-qwe----------_ ESTABLISHED ESTABLISHED 1.0 ms 0.2 ms Safari.900
  quic4 192.168.127.2.52170 198.51.100.49.443 6293 7337 12/0 17/0 BE en0 15 0 tc-q------------_ MULTIPLE MULTIPLE networkservicepr.583
SW
sw_rows = parse_skywalk_flows_text(sw_text)
pf_ok_empty = [{ ts: 1000.0, ok: true, rows: [] }]
pf_failed = [{ ts: 1000.0, ok: false, rows: [] }]
pf_with_match = [{ ts: 1000.0, ok: true, rows: parse_pf_states_text("en0 tcp 192.168.127.2:60672 -> 198.51.100.44:443 ESTABLISHED:ESTABLISHED\\n") }]
base_ctx = { start_epoch: 1000.0, public_probe: '198.51.100.99', tunnel_ips: [],
             pf_samples: pf_ok_empty, skywalk_samples: [{ ts: 1000.0, ok: true, rows: sw_rows }], netstat_samples: [] }

cases = {}
eval_case = lambda do |name, lines, ctx|
  rows = classify_forbidden_lines(lines, route, ctx, limit: nil)
  pf_v = Array(ctx[:pf_samples]).any? { |s| s[:ok] }
  td, fb = rows.partition { |r| system_skywalk_teardown_packet?(r, pf_v) }
  cases[name] = { teardown: td.size, forbidden: fb.size, details: td }
end

# Positive: 0-byte FIN+ACK and RST+ACK from Apple system userspace Skywalk flows with 0 PF states
eval_case.call('pos_apple_fin_rst', [
  '1000.168 IP 192.168.127.2.60672 > 198.51.100.44.443: Flags [F.], seq 1, ack 1, win 2048, length 0',
  '1000.169 IP 192.168.127.2.60672 > 198.51.100.44.443: Flags [R.], seq 2, ack 1, win 2048, length 0',
  '1000.203 IP 192.168.127.2.52858 > 198.51.100.45.443: Flags [R.], seq 1, ack 1, win 2048, length 0',
  '1000.210 IP 192.168.127.2.50136 > 198.51.100.46.443: Flags [R], seq 1, win 0, length 0'
], base_ctx)

# Negative 1: unmatched source (not in skywalkctl)
eval_case.call('neg_unmatched_source', [
  '1000.300 IP 192.168.127.2.59999 > 198.51.100.44.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx)

# Negative 2: kernel BSD fallback (Port=1, kernel_task.0)
eval_case.call('neg_kernel_port1', [
  '1000.310 IP 192.168.127.2.49156 > 198.51.100.47.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx)

# Negative 3: non-Apple user app even on userspace Skywalk Port=24
eval_case.call('neg_user_app', [
  '1000.320 IP 192.168.127.2.51652 > 198.51.100.48.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx)

# Negative 4: PF state exists for this flow
eval_case.call('neg_pf_state_present', [
  '1000.330 IP 192.168.127.2.60672 > 198.51.100.44.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx.merge(pf_samples: pf_with_match))

# Negative 5: PF state sampling failed (fail closed)
eval_case.call('neg_pf_sample_failed', [
  '1000.340 IP 192.168.127.2.60672 > 198.51.100.44.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx.merge(pf_samples: pf_failed))

# Negative 6: non-zero payload on FIN/RST
eval_case.call('neg_nonzero_payload', [
  '1000.350 IP 192.168.127.2.60672 > 198.51.100.44.443: Flags [FP.], seq 1:13, ack 1, win 2048, length 12',
  '1000.351 IP 192.168.127.2.60672 > 198.51.100.44.443: Flags [R.], seq 1:5, ack 1, win 2048, length 4'
], base_ctx)

# Negative 7: SYN or pure ACK without FIN/RST
eval_case.call('neg_syn_or_ack', [
  '1000.360 IP 192.168.127.2.60672 > 198.51.100.44.443: Flags [S], seq 1, win 65535, length 0',
  '1000.361 IP 192.168.127.2.60672 > 198.51.100.44.443: Flags [.], ack 1, win 2048, length 0'
], base_ctx)

# Negative 8: QUIC (both with payload and protected/0-length) must NEVER be forgiven
eval_case.call('neg_quic4_never_allowed', [
  '1000.400 IP 192.168.127.2.52170 > 198.51.100.49.443: quic, handshake, dcid aa, scid bb, length 72',
  '1000.401 IP 192.168.127.2.52170 > 198.51.100.49.443: quic, protected, dcid aa'
], base_ctx)

puts JSON.generate(cases)
"""
        res = subprocess.run(["/usr/bin/ruby", "-e", driver], capture_output=True, text=True, check=True)
        out = res.stdout
        for raw_ip in ("192.168.127.2", "198.51.100.44", "198.51.100.45", "198.51.100.49"):
            self.assertNotIn(raw_ip, out)
        cases = json.loads(out)
        self.assertEqual((cases["pos_apple_fin_rst"]["teardown"], cases["pos_apple_fin_rst"]["forbidden"]), (4, 0))
        for neg_name, expected_fb in (
            ("neg_unmatched_source", 1),
            ("neg_kernel_port1", 1),
            ("neg_user_app", 1),
            ("neg_pf_state_present", 1),
            ("neg_pf_sample_failed", 1),
            ("neg_nonzero_payload", 2),
            ("neg_syn_or_ack", 2),
            ("neg_quic4_never_allowed", 2),
        ):
            self.assertEqual(cases[neg_name]["teardown"], 0, neg_name)
            self.assertEqual(cases[neg_name]["forbidden"], expected_fb, neg_name)

    def test_system_skywalk_paired_teardown_ack_strict_rules(self):
        """Paired 0-byte pure ACK immediately preceding R/F on a pre-existing Apple
        Skywalk system flow (with Helper confirmation) is reported separately under
        system_teardown_ack_details; payload, standalone ACK, wrong flow/gap, user app,
        non-preexisting flow, or missing Helper confirmation all fail."""
        script = protection_cases._OBSERVER
        start = script.index("def parse_pf_state_endpoint(")
        end = script.index("def capture_evidence(")
        helpers = "SYSTEM_TEARDOWN_ACK_MAX_GAP_MS = 20.0\n" + script[start:end]

        driver = "require 'ipaddr'\nrequire 'json'\nrequire 'time'\n" + helpers + """
route = { interface: 'en0', address: '192.168.127.2', lan: '192.168.127.0/24', gateway: '192.168.127.1' }
# Model the exact ENV-06 parsecd sample (offset 6694/6695 ms and 12437/12437 ms, fsw port 9)
# plus a second flow and a non-Apple user app flow on userspace Skywalk.
sw_start_text = <<~SW
  tcp4 192.168.127.2.54111 198.51.100.44.443 1200 800 5/4 4/0 BE en0 9 1 tc-qwe----------_ ESTABLISHED ESTABLISHED 1.0 ms 0.2 ms parsecd.311
  tcp4 192.168.127.2.54112 198.51.100.45.443 900 400 3/2 2/0 BE en0 9 1 tc-qwe----------_ ESTABLISHED ESTABLISHED 1.0 ms 0.2 ms parsecd.311
  tcp4 192.168.127.2.51652 198.51.100.48.443 536 536 8/8 8/0 BE en0 24 1 tc-qwe----------_ ESTABLISHED ESTABLISHED 1.0 ms 0.2 ms Safari.900
SW
sw_later_only_text = <<~SW
  tcp4 192.168.127.2.54199 198.51.100.46.443 100 100 1/1 1/0 BE en0 9 1 tc-qwe----------_ ESTABLISHED ESTABLISHED 1.0 ms 0.2 ms parsecd.311
SW
sw_start = parse_skywalk_flows_text(sw_start_text)
sw_later = sw_start + parse_skywalk_flows_text(sw_later_only_text)
helper_log_ok = <<~LOG
  2026-12-31T11:19:47Z [skywalk] pre-protection residuals status=Detected filter_before=Empty user_apps=[] user_flows=0 sys_procs=1 sys_flows=2 unparsed=0 attempt=c98247d9
LOG
helper_log_no_sys = <<~LOG
  2026-12-31T11:19:47Z [skywalk] pre-protection residuals status=Detected filter_before=Empty user_apps=["Safari"] user_flows=1 sys_procs=0 sys_flows=0 unparsed=0 attempt=c98247d9
LOG
helper_ok = parse_helper_skywalk_residuals_text(helper_log_ok)
helper_no_sys = parse_helper_skywalk_residuals_text(helper_log_no_sys)
helper_stale = parse_helper_skywalk_residuals_text(helper_log_ok, min_epoch: Time.iso8601('2026-12-31T11:25:00Z').to_f)

pf_ok = [{ ts: 1000.0, ok: true, rows: [] }]
base_ctx = {
  start_epoch: 1000.0, public_probe: '198.51.100.99', tunnel_ips: [],
  pf_samples: pf_ok,
  skywalk_samples: [{ ts: 1000.0, ok: true, rows: sw_start }, { ts: 1005.0, ok: true, rows: sw_later }],
  netstat_samples: []
}

cases = {}
eval_case = lambda do |name, lines, ctx, hrec|
  rows = classify_forbidden_lines(lines, route, ctx, limit: nil, include_flow_key: true)
  pf_v = Array(ctx[:pf_samples]).any? { |s| s[:ok] }
  td, fb = partition_system_skywalk_teardowns(rows, pf_v, helper_residuals: hrec)
  acks = td.select { |r| r[:teardown_kind] == 'paired_ack' }
  cases[name] = {
    teardown: td.size, ack_teardown: acks.size, forbidden: fb.size,
    ack_details: acks, teardown_details: td, forbidden_details: fb
  }
end

# Positive 1: Exact ENV-06 parsecd sample (6694/6695 ms = 1 ms gap, 12437/12437 ms = 0 ms gap, R.) + FIN (F.)
eval_case.call('pos_env06_parsecd_paired_ack', [
  '1006.694 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [.], ack 1, win 2048, length 0',
  '1006.695 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [R.], seq 1, ack 1, win 2048, length 0',
  '1012.437 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [.], ack 2, win 2048, length 0',
  '1012.437 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [R.], seq 2, ack 2, win 2048, length 0',
  '1013.100 IP 192.168.127.2.54112 > 198.51.100.45.443: Flags [.], ack 1, win 2048, length 0',
  '1013.105 IP 192.168.127.2.54112 > 198.51.100.45.443: Flags [F.], seq 1, ack 1, win 2048, length 0'
], base_ctx, helper_ok)

# Negative 1: ACK with non-zero payload (even 1 byte right before R.) must FAIL
eval_case.call('neg_ack_with_payload', [
  '1006.694 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [.], seq 1:2, ack 1, win 2048, length 1',
  '1006.695 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [R.], seq 2, ack 1, win 2048, length 0'
], base_ctx, helper_ok)

# Negative 2: Standalone 0-byte ACK with NO following R/F must FAIL
eval_case.call('neg_standalone_ack', [
  '1006.694 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [.], ack 1, win 2048, length 0'
], base_ctx, helper_ok)

# Negative 3: ACK AFTER R. (wrong order) must FAIL
eval_case.call('neg_ack_after_rst', [
  '1006.695 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [R.], seq 1, ack 1, win 2048, length 0',
  '1006.696 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [.], ack 1, win 2048, length 0'
], base_ctx, helper_ok)

# Negative 4: ACK and R. on DIFFERENT port/address (not same 5-tuple) must FAIL
eval_case.call('neg_different_flow', [
  '1006.694 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [.], ack 1, win 2048, length 0',
  '1006.695 IP 192.168.127.2.54112 > 198.51.100.45.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx, helper_ok)

# Negative 5: Gap exceeds threshold (e.g. 50 ms > 20 ms) must FAIL
eval_case.call('neg_gap_too_large', [
  '1006.694 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [.], ack 1, win 2048, length 0',
  '1006.744 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx, helper_ok)

# Negative 6: User app (Safari) paired ACK + R. must FAIL both packets
eval_case.call('neg_user_app_paired_ack', [
  '1006.694 IP 192.168.127.2.51652 > 198.51.100.48.443: Flags [.], ack 1, win 2048, length 0',
  '1006.695 IP 192.168.127.2.51652 > 198.51.100.48.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx, helper_ok)

# Negative 7: Flow NOT pre-existing in initial Skywalk snapshot must FAIL the ACK
eval_case.call('neg_not_preexisting_flow', [
  '1006.694 IP 192.168.127.2.54199 > 198.51.100.46.443: Flags [.], ack 1, win 2048, length 0',
  '1006.695 IP 192.168.127.2.54199 > 198.51.100.46.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx, helper_ok)

# Negative 8: Helper did NOT classify pre-protection system residuals (nil or sys_procs=0) must FAIL the ACK
eval_case.call('neg_helper_missing', [
  '1006.694 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [.], ack 1, win 2048, length 0',
  '1006.695 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx, nil)
eval_case.call('neg_helper_no_sys', [
  '1006.694 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [.], ack 1, win 2048, length 0',
  '1006.695 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx, helper_no_sys)
eval_case.call('neg_helper_stale', [
  '1006.694 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [.], ack 1, win 2048, length 0',
  '1006.695 IP 192.168.127.2.54111 > 198.51.100.44.443: Flags [R.], seq 1, ack 1, win 2048, length 0'
], base_ctx, helper_stale)

puts JSON.generate({ helper_ok: helper_ok, helper_stale: helper_stale, cases: cases })
"""
        res = subprocess.run(["/usr/bin/ruby", "-e", driver], capture_output=True, text=True, check=True)
        raw = res.stdout
        # Zero real IPs or internal flow keys may leak into serialized report rows.
        for forbidden_tok in ("192.168.127.2", "198.51.100.44", "198.51.100.45", "198.51.100.46", "198.51.100.48", "_flow_key", "_pkt_ts"):
            self.assertNotIn(forbidden_tok, raw)
        parsed = json.loads(raw)
        self.assertEqual(parsed["helper_ok"]["status"], "Detected")
        self.assertEqual(parsed["helper_ok"]["sys_procs"], 1)
        self.assertEqual(parsed["helper_ok"]["sys_flows"], 2)
        self.assertIsNone(parsed["helper_stale"])
        cases = parsed["cases"]

        pos = cases["pos_env06_parsecd_paired_ack"]
        self.assertEqual((pos["teardown"], pos["ack_teardown"], pos["forbidden"]), (6, 3, 0))
        self.assertEqual([a["offset_ms"] for a in pos["ack_details"]], [6694, 12437, 13100])
        self.assertEqual([a["paired_teardown_flags"] for a in pos["ack_details"]], ["R.", "R.", "F."])
        self.assertEqual([a["paired_teardown_delta_ms"] for a in pos["ack_details"]], [1.0, 0.0, 5.0])
        self.assertTrue(all(a["skywalk_preexisting"] is True for a in pos["ack_details"]))

        # Every negative case MUST leave the non-qualifying ACK in forbidden (> 0).
        for neg_name, exp_td, exp_ack, exp_fb in (
            ("neg_ack_with_payload", 1, 0, 1),
            ("neg_standalone_ack", 0, 0, 1),
            ("neg_ack_after_rst", 1, 0, 1),
            ("neg_different_flow", 1, 0, 1),
            ("neg_gap_too_large", 1, 0, 1),
            ("neg_user_app_paired_ack", 0, 0, 2),
            ("neg_not_preexisting_flow", 1, 0, 1),
            ("neg_helper_missing", 1, 0, 1),
            ("neg_helper_no_sys", 1, 0, 1),
            ("neg_helper_stale", 1, 0, 1),
        ):
            got = (cases[neg_name]["teardown"], cases[neg_name]["ack_teardown"], cases[neg_name]["forbidden"])
            self.assertEqual(got, (exp_td, exp_ack, exp_fb), neg_name)

    def test_owntun_35_37_use_automatic_waiting_for_network_not_manual_connect(self):
        """OWN-TUN-35/37 must enter genuine automatic protectedLoginRetryPending via
        helper restart while connected during link-down, never manual cli('connect')."""
        rb = (Path(__file__).resolve().parent / "cases_stuck_audit.rb").read_text(encoding="utf-8")
        res = subprocess.run(["/usr/bin/ruby", "-c", "-"], input=rb, capture_output=True, text=True, check=True)
        self.assertIn("Syntax OK", res.stdout)
        for fn in ("def case_own_tun_35", "def case_own_tun_37"):
            start = rb.index(fn)
            end = rb.index("\nend\n", start)
            body = rb[start:end]
            self.assertIn("protection_request(session.id, 'restart-helper'", body)
            self.assertIn("protected login paused:", body)
            self.assertIn("%w[connecting reconnecting].include?(state)", body)
            self.assertNotIn("cli('connect')", body)
        self.assertIn("when 'restart-helper'", protection_cases._OBSERVER)
        self.assertIn("unless %w[OWN-TUN-35 OWN-TUN-37].include?(case_id)", protection_cases._OBSERVER)

    def test_rcv01_panel_state_row_crop_recovers_dropped_single_char_without_waiving(self):
        """RCV-01: when crowded OCR drops 1-char '关' beside '分流代理♥', a tight
        trailing row crop reads '关'; wrong or missing captions still fail."""
        import lifecycle_cases

        # Exact OCR snippet from RCV-01 failure where Vision dropped single-char '关'.
        crowded_rows = [
            {"text": "分流代理♥", "x": 0.7347, "y": 0.1628},
            {"text": "出口保护", "x": 0.7028, "y": 0.3023},
            {"text": "已暂停", "x": 0.8728, "y": 0.3022},
        ]
        area = (0.66, 0.05, 0.28, 0.48)
        seen_regions = []

        # Positive: tight row crop reads '关'.
        def read_off(region):
            seen_regions.append(region)
            return [{"text": "关", "x": 0.88, "y": 0.163}]

        self.assertEqual(
            lifecycle_cases._panel_state_with_row_crop(
                crowded_rows, "出口保护", "已暂停", read_region=read_off, panel_area=area
            ),
            "已暂停",
        )
        self.assertEqual(seen_regions, [])
        self.assertEqual(
            lifecycle_cases._panel_state_with_row_crop(
                crowded_rows, "分流代理", "关", read_region=read_off, panel_area=area
            ),
            "关",
        )
        self.assertEqual(len(seen_regions), 1)

        # Negative 1: tight row crop reads '开' -> MUST return None (never waive).
        self.assertIsNone(
            lifecycle_cases._panel_state_with_row_crop(
                crowded_rows,
                "分流代理",
                "关",
                read_region=lambda _r: [{"text": "开", "x": 0.88, "y": 0.163}],
                panel_area=area,
            )
        )
        # Negative 2: tight row crop empty -> MUST return None.
        self.assertIsNone(
            lifecycle_cases._panel_state_with_row_crop(
                crowded_rows,
                "分流代理",
                "关",
                read_region=lambda _r: [],
                panel_area=area,
            )
        )

    def test_cfg12_switch_center_ignores_background_settings_blue_toggle(self):
        """CFG-12 Attempt 1 regression: when the Settings window behind the import
        sheet exposes a second blue toggle to the right of the sheet's switch,
        _switch_center_beside must pick the FIRST contiguous blue run (sheet switch)
        rather than averaging across both switches into empty margin."""
        import struct
        import zlib
        import sharing_cases

        w, h = 400, 300
        raw = bytearray()
        # Fill with white, paint two blue toggle rectangles above badge (y=0.37):
        # 1) sheet toggle at x=[0.740..0.783] (296..313, center 304.5 -> 0.76125)
        # 2) background Settings toggle at x=[0.815..0.835] (326..334)
        for y in range(h):
            raw.append(0)
            in_band = 84 <= y <= 96
            for x in range(w):
                if in_band and ((296 <= x <= 318) or (326 <= x <= 338)):
                    raw.extend((30, 120, 240))
                else:
                    raw.extend((255, 255, 255))

        def chunk(tag, data):
            return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

        ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
        png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw))) + chunk(b"IEND", b"")
        badge = {"x": 0.7168, "y": 0.3702}
        pt = sharing_cases._switch_center_beside(png, badge)
        # Must hit dead center of the first run (296..318 -> 307/400 = 0.7675), NEVER the gap (~0.793).
        self.assertAlmostEqual(pt["x"], 307 / w, places=3)
        self.assertAlmostEqual(pt["y"], badge["y"], places=4)

    def test_cfg12_select_dns_replacement_dismisses_blocking_prompt_and_still_verifies_toggle(self):
        """CFG-12 Attempt 2 regression: dismiss macOS Local Network prompt before
        clicking/retrying, and still fail if the toggle never actually turns green."""
        from contextlib import contextmanager
        import sharing_cases

        dismissed = []
        clicks = []
        t = [0.0]

        class FakeGuest:
            def dismiss_blocking_prompts(self):
                dismissed.append(len(clicks))
                return len(dismissed) == 1

        class Screen:
            def move(self, _x, _y):
                pass

        class FakeUI:
            guest = FakeGuest()

            def click(self, point):
                clicks.append(point)

            @contextmanager
            def connect(self):
                yield Screen()

            def capture_badge(self, _path, *, badge=None):
                # Only turns green once prompt was dismissed AND switch was clicked.
                green = 200 if (dismissed and len(clicks) >= 1) else 0
                return (badge or {"x": 0.72, "y": 0.37}, green, b"frame")

        class FakeHost:
            def await_condition(self, _timeout, message, predicate):
                for _ in range(8):
                    val = predicate()
                    if val:
                        return val
                    t[0] += 1.0
                raise RuntimeError(message)

        orig = sharing_cases._switch_center_beside
        sharing_cases._switch_center_beside = lambda _f, b: {"x": b["x"] + 0.045, "y": b["y"]}
        try:
            res = sharing_cases._select_dns_replacement(
                FakeHost(), FakeUI(), None, {"x": 0.72, "y": 0.37}, b"frame", monotonic=lambda: t[0]
            )
            self.assertEqual(len(dismissed), 1)
            self.assertGreaterEqual(res[1], 16)

            # Negative: if switch never turns green even after dismissal + retries, MUST raise.
            class StuckUI(FakeUI):
                def capture_badge(self, _path, *, badge=None):
                    return (badge or {"x": 0.72, "y": 0.37}, 0, b"frame")

            with self.assertRaisesRegex(RuntimeError, "The DNS replacement did not become selected"):
                sharing_cases._select_dns_replacement(
                    FakeHost(), StuckUI(), None, {"x": 0.72, "y": 0.37}, b"frame", monotonic=lambda: t[0]
                )
        finally:
            sharing_cases._switch_center_beside = orig

    def test_obs01_waits_past_after_release_window_and_keeps_reason_strict(self):
        """OBS-01 must wait past NetworkSnapshot's 60s after-release window before
        injecting router-arp, while still strictly requiring reason == router-arp-failure."""
        rb = (Path(__file__).resolve().parent / "cases_observability.rb").read_text(encoding="utf-8")
        res = subprocess.run(["/usr/bin/ruby", "-c", "-"], input=rb, capture_output=True, text=True, check=True)
        self.assertIn("Syntax OK", res.stdout)
        start = rb.index("def case_obs_01")
        end = rb.index("\nend\n", start)
        body = rb[start:end]
        self.assertIn("obs_wait_past_after_release_window", body)
        self.assertIn("entry['reason'] == 'router-arp-failure'", body)
        self.assertNotIn("after-release", body.split("VMFaults.with_fault", 1)[1])

    def test_cstp_keychain_stem_uses_ocr_safe_alphabet_and_matches_prompt(self):
        """MIG-07 OCR regression: CSTP keychain stem avoids OCR-confusable glyphs
        (0/o, 1/i/l, 2/z, 5/s, 6/g/q, 8/b) and matches Guest._is_cstp_key_prompt."""
        import host

        confusable = set("012568bgiloqsz")
        for _ in range(50):
            stem = host._new_cstp_keychain_stem()
            self.assertTrue(stem.startswith("cstp-"))
            suffix = stem.removeprefix("cstp-")
            self.assertEqual(len(suffix), 10)
            self.assertTrue(set(suffix).isdisjoint(confusable), stem)
            prompt = f'alwaysconnect wants to sign using key "client" in your keychain ({stem}).'
            self.assertTrue(host.Guest._is_cstp_key_prompt(prompt), stem)
        # Also still recognizes a 0->O misread hex stem if ever encountered, while rejecting unrelated prompts.
        self.assertTrue(host.Guest._is_cstp_key_prompt(
            'alwaysconnect wants to access key "alwaysconnect cstp fixture client" in keychain cstp-o123456789'
        ))
        self.assertFalse(host.Guest._is_cstp_key_prompt('alwaysconnect wants to access key "login" in login keychain'))

    def test_wait_settled_counts_incidental_prompts_and_dumps_after_15s(self):
        """MIG-07 diagnostics: incidental prompt dismissals are counted and a wait
        exceeding 15s dumps wait-15s screenshot/OCR/status artifacts."""
        import service_cases
        import tempfile

        t = [0.0]
        dumped = []

        class FakeGuest:
            def approve_cstp_key(self, *, incidental=None):
                if t[0] == 0.0 and incidental is not None:
                    incidental["vault"] = incidental.get("vault", 0) + 1
                return False

            def approve_fixture_vault(self, *, incidental=None):
                return False

            def approve_local_network_prompt(self):
                return t[0] == 5.0

        with tempfile.TemporaryDirectory() as td:
            out = Path(td)
            orig_capture = service_cases._capture_wait_snapshot
            orig_host = service_cases._host

            def fake_capture(_guest, _out, prefix):
                dumped.append(prefix)
                return {"screenshot": f"{prefix}.png", "waiting": "keychain", "ocr_lines": []}

            class FakeHost:
                def await_condition(self, _timeout, _msg, pred):
                    for step in (0.0, 5.0, 16.0):
                        t[0] = step
                        if step == 16.0:
                            (out / "exit-code").write_text("0\n")
                            # Call once before exit-code is noticed? Simulate 16s poll then finish:
                            (out / "exit-code").unlink()
                            pred()
                            (out / "exit-code").write_text("0\n")
                            if pred():
                                return True
                        else:
                            pred()
                    return True

            service_cases._capture_wait_snapshot = fake_capture
            service_cases._host = lambda: FakeHost()
            try:
                counts = service_cases._wait_settled_answering_prompts(
                    FakeGuest(), out, "MIG-07", dump_after=15.0, monotonic=lambda: t[0]
                )
            finally:
                service_cases._capture_wait_snapshot = orig_capture
                service_cases._host = orig_host

            self.assertEqual(counts["vault"], 1)
            self.assertEqual(counts["local_network"], 1)
            self.assertIn("wait-15s", dumped)
            self.assertTrue((out / "mig-07-timeline.jsonl").is_file())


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
        obs_src = (Path(__file__).parent / "protection_cases.py").read_text()
        obs_start = obs_src.index("when /\\Arestore-dhcp-service(?:-[0-9]{1,2})?\\z/")
        obs_end = obs_src.index("rescue StandardError", obs_start)
        obs_body = obs_src[obs_start:obs_end]
        self.assertIn("target_route = route || (%w[OFF-01 CHAOS-01 OWN-TUN-35 OWN-TUN-37].include?(case_id) ? network : nil)", obs_body)

        q_src = (Path(__file__).parent / "cases_quality.rb").read_text()
        q_start = q_src.index("def case_egr_16(")
        q_end = q_src.index("def case_egr_17(", q_start)
        q_body = q_src[q_start:q_end]
        self.assertIn("st if !st['on'] && !st['active']", q_body)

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
        self.assertIn('self.rows("恢复网络")', body)
        self.assertNotIn("menu_button", body)
        self.assertNotIn("approve_local_network_prompt", body)

        # Verify open_preview clicks the word-level "设置" location even when whole-line
        # OCR merges the toolbar into one string.
        clicks = []
        fake_host = Mock()
        fake_host.await_condition.side_effect = lambda _s, _m, fn: fn()
        with patch("lifecycle_cases._host", return_value=fake_host):
            console = sharing_cases._ShareImportConsole(Mock())
        console.click = clicks.append
        console.wait = lambda label, _s=10: (_ for _ in ()).throw(RuntimeError(f"stop-before-{label}"))
        console.rows = lambda label: (
            [{"text": "恢复网络", "x": 0.78, "y": 0.73}] if label == "恢复网络"
            else [{"text": "设置", "x": 0.64, "y": 0.73}] if label == "设置"
            else []
        )
        with patch("lifecycle_cases._open_panel", return_value=lambda: [{"text": "※ 设置 山 诊断包⑤ 恢复网络", "x": 0.706, "y": 0.73}]):
            with self.assertRaisesRegex(RuntimeError, "stop-before-通用"):
                console.open_preview("share.toml")
        self.assertEqual(clicks, [{"text": "设置", "x": 0.64, "y": 0.73}])


class FirstFailureTest(unittest.TestCase):
    """DESIGN §180: OWN-TUN-22 failed on the panel, and its report named the
    settings the cleanup could not restore."""

    def _case(self, failure, cleanups):
        import host
        from contextlib import ExitStack, contextmanager

        @contextmanager
        def fixture():
            with ExitStack() as cleanup:
                for step in cleanups:
                    cleanup.callback(step)
                yield

        def case(_guest, _output):
            with fixture():
                if failure is not None:
                    raise failure
                return {"ok": True}

        return host, lambda: host.observe_host_case(case, None, None)

    @staticmethod
    def _broken():
        raise subprocess.CalledProcessError(1, ["restore-settings"], stderr="the App did not quit")

    def test_the_case_failure_is_reported_with_the_cleanup_beside_it(self):
        host, run = self._case(RuntimeError("A click on the icon did not close the panel"), [self._broken, self._broken])
        with self.assertRaisesRegex(RuntimeError, "did not close the panel") as caught:
            run()
        report = host.failure_report(caught.exception)
        self.assertEqual(report["error"], "RuntimeError")
        self.assertEqual(report["cleanup_failure"]["error"], "CalledProcessError")
        self.assertIn("did not quit", report["cleanup_failure"]["stderr"])

    def test_a_cleanup_that_fails_alone_is_the_failure(self):
        _, run = self._case(None, [self._broken])
        with self.assertRaises(subprocess.CalledProcessError):
            run()

    def test_a_failure_keeps_its_own_words_over_what_led_to_it(self):
        try:
            try:
                raise TimeoutError("no answer")
            except TimeoutError:
                raise RuntimeError("The panel did not open")
        except RuntimeError as error:
            failure = error
        for cleanups in ([], [self._broken]):
            _, run = self._case(failure, cleanups)
            with self.assertRaisesRegex(RuntimeError, "did not open"):
                run()

    def test_run_case_fails_the_case_and_retires_the_clone(self):
        import host
        from types import SimpleNamespace
        from unittest.mock import patch
        import tempfile
        _, run = self._case(RuntimeError("A click on the icon did not close the panel"), [self._broken])
        with tempfile.TemporaryDirectory() as work, patch.object(host, "WORK", Path(work)), \
                patch.object(host.connected_cases, "case_own_tun_22", lambda _guest, _output: run()):
            got = host.run_case(SimpleNamespace(), Path(work), "OWN-TUN-22")
        self.assertEqual(got["status"], "fail")
        self.assertIn("did not close the panel", got["notes"])
        self.assertTrue(got["stop_clone"])
        self.assertEqual(got["cleanup_failure"]["error"], "CalledProcessError")


if __name__ == "__main__":
    unittest.main()
