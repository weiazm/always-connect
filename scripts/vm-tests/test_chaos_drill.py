"""Unit tests for CHAOS-01 deterministic planner, invariants, skip minimization,
OWN-TUN-25 login-card parsing, observer rules, and local stub dry-runs of all
F-01..F-06 + CHAOS-01 Ruby case paths."""

import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

RUNNER = Path(__file__).resolve().parent
if str(RUNNER) not in sys.path:
    sys.path.insert(0, str(RUNNER))

import chaos_cases  # noqa: E402
import protection_cases  # noqa: E402


def _ruby_plan(seed, *, count=14, max_steps=None, skip_steps=(), overlap=False, overlap_rate=0.5):
    skip_ruby = "[" + ", ".join(str(n) for n in skip_steps) + "]"
    overlap_ruby = "true" if overlap else "false"
    code = (
        f"require 'json'; load {(RUNNER / 'cases_chaos.rb').as_posix()!r}; "
        f"puts JSON.generate(chaos_plan({seed}, count: {count}, max_steps: {max_steps or 'nil'}, "
        f"skip_steps: {skip_ruby}, overlap: {overlap_ruby}, overlap_rate: {overlap_rate}))"
    )
    out = subprocess.run(["/usr/bin/ruby", "-e", code], check=True, capture_output=True, text=True).stdout
    return json.loads(out)


class ChaosDrillTest(unittest.TestCase):
    def test_plan_is_deterministic_and_seed_sensitive(self):
        a = _ruby_plan(20261229)
        b = _ruby_plan(20261229)
        c = _ruby_plan(20261230)
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)
        self.assertEqual(len(a), 14)

    def test_prefix_replay_matches_full_sequence(self):
        full = _ruby_plan(42, count=14)
        for prefix in (1, 3, 7, 14):
            replayed = _ruby_plan(42, count=14, max_steps=prefix)
            self.assertEqual(replayed, full[:prefix])

    def test_skip_steps_removes_selected_and_guards_unsatisfied_preconditions(self):
        full = _ruby_plan(42, count=14)
        attach_step = next(item["step"] for item in full if item["action"] == "attach_second_net")
        filtered = _ruby_plan(42, count=14, skip_steps=(attach_step,))
        self.assertNotIn(attach_step, [item["step"] for item in filtered])
        # Any later detach/switch_preferred/first_router_dead before another attach must be marked skipped_precondition.
        second_net = False
        for item in filtered:
            if item.get("skipped_precondition"):
                self.assertIn(item["action"], {"detach_second_net", "switch_preferred", "first_router_dead"})
                self.assertFalse(second_net)
                continue
            if item["action"] == "attach_second_net":
                second_net = True
            elif item["action"] == "detach_second_net":
                self.assertTrue(second_net)
                second_net = False

    def test_plan_respects_resource_locks_and_covers_all_actions(self):
        seen_actions = set()
        for seed in range(1, 80):
            steps = _ruby_plan(seed, count=14)
            second_net = False
            second_mode = None
            first_dead = False
            router_switched = False
            dns_down = False
            connected = True
            drop_protection = True
            egress_on = False
            for step in steps:
                action = step["action"]
                seen_actions.add(action)
                if action == "attach_second_net":
                    self.assertFalse(second_net)
                    self.assertFalse(router_switched)
                    second_net = True
                    second_mode = step["params"]["mode"]
                elif action == "detach_second_net":
                    self.assertTrue(second_net)
                    second_net = False
                    first_dead = False
                elif action == "switch_preferred":
                    self.assertTrue(second_net)
                elif action == "first_router_dead":
                    self.assertTrue(connected)
                    self.assertTrue(second_net)
                    self.assertEqual(second_mode, "other-router")
                    self.assertFalse(first_dead)
                    self.assertFalse(dns_down)
                    first_dead = True
                elif action == "link_down":
                    self.assertFalse(second_net)
                    self.assertFalse(router_switched)
                    self.assertFalse(first_dead)
                    self.assertEqual(step["params"].get("down_seconds"), 8)
                elif action == "switch_router":
                    self.assertFalse(second_net)
                    self.assertFalse(router_switched)
                    self.assertFalse(first_dead)
                    router_switched = True
                elif action == "restore_router":
                    self.assertTrue(router_switched)
                    router_switched = False
                elif action == "dns_silent":
                    self.assertFalse(dns_down)
                    self.assertTrue(connected)
                    dns_down = True
                elif action == "dns_restore":
                    self.assertTrue(dns_down)
                    dns_down = False
                elif action == "toggle_drop_protection":
                    drop_protection = step["params"]["enabled"]
                    if not drop_protection:
                        egress_on = False
                    self.assertEqual(step["expected"]["egress_on"], egress_on)
                elif action == "toggle_egress":
                    if step["params"]["enabled"]:
                        self.assertTrue(drop_protection)
                    egress_on = step["params"]["enabled"]
                elif action == "disconnect":
                    self.assertTrue(connected)
                    connected = False
                    dns_down = False
                elif action == "connect":
                    self.assertFalse(connected)
                    connected = True
        expected = {
            "attach_second_net", "detach_second_net", "switch_preferred",
            "first_router_dead", "link_down",
            "switch_router", "restore_router",
            "dns_silent", "dns_restore",
            "restart_helper", "freeze_helper",
            "toggle_proxy", "toggle_drop_protection", "toggle_egress",
            "disconnect", "connect",
        }
        self.assertEqual(seen_actions, expected)

    def test_converges_invariant_rejects_stuck_reconnecting_with_or_without_hold(self):
        harness = f"""
require 'json'
CLI = 'alwaysconnect'
CONNECTED_UNLISTED = '203.0.113.77'
OWN_TUN_NAME = 'corp-tunnel.example'
OWN_TUN_ANSWER = '198.18.200.20'
load {(RUNNER / 'cases_chaos.rb').as_posix()!r}
Object.send(:remove_const, :CHAOS_CONVERGE_LIMIT_SECONDS)
CHAOS_CONVERGE_LIMIT_SECONDS = 0.05

def lifecycle_now; Process.clock_gettime(Process::CLOCK_MONOTONIC); end
def protection_anchor(_id, _name); {{ 'block_rules' => 2 }}; end
def protection_https(_addr, seconds: 3); 28; end
def protection_curl_is_blocked(code); code == 28; end
def own_tun_interface; nil; end
def own_tun_route(_ip); []; end
def online?; true; end

SessionStub = Struct.new(:address, :directory)
session = SessionStub.new('203.0.113.1', '/tmp')
seq = -> {{ 1 }}

# Case 1: expected connected, stuck in reconnecting + holding=true
define_method(:connected_timed_capture) do |*_args, **_kw|
  {{ ok: true, seconds: 0.02, timed_out: false, out: JSON.generate(
    connection: {{ state: 'reconnecting' }}, drop_protection: {{ holding: true }},
    last_error: 'gateway unreachable', waiting: 'phone'
  ) }}
end
r1 = chaos_check_invariants('/tmp', session, 'CHAOS-01', {{ connected: true, dns_down: false }}, 0, 0, seq)

# Case 2: expected connected, stuck in reconnecting + holding=false (drop protection off)
define_method(:connected_timed_capture) do |*_args, **_kw|
  {{ ok: true, seconds: 0.02, timed_out: false, out: JSON.generate(
    connection: {{ state: 'reconnecting' }}, drop_protection: {{ holding: false }},
    last_error: 'tunnel dropped', waiting: nil
  ) }}
end
r2 = chaos_check_invariants('/tmp', session, 'CHAOS-01', {{ connected: true, dns_down: false }}, 0, 0, seq)

# Case 3: expected disconnected, stuck in reconnecting + holding=false
r3 = chaos_check_invariants('/tmp', session, 'CHAOS-01', {{ connected: false, dns_down: false }}, 0, 0, seq)

puts JSON.generate([r1, r2, r3])
"""
        out = subprocess.run(["/usr/bin/ruby", "-e", harness], check=True, capture_output=True, text=True).stdout
        r1, r2, r3 = json.loads(out)
        for result, expected_state in ((r1, "reconnecting"), (r2, "reconnecting"), (r3, "reconnecting")):
            self.assertFalse(result["ok"])
            self.assertEqual(result["invariant"], "converges")
            self.assertEqual(result["detail"]["state"], expected_state)
        self.assertIn("gateway unreachable", r1["reason"])
        self.assertIn("phone", r1["reason"])
        self.assertIn("tunnel dropped", r2["reason"])

    def test_chaos_parameters_and_skip_parsing(self):
        self.assertEqual(chaos_cases.chaos_parameters({}), {
            "seed": chaos_cases.DEFAULT_SEED,
            "total_steps": chaos_cases.DEFAULT_TOTAL_STEPS,
            "max_steps": None,
            "skip_steps": [],
            "overlap": False,
            "overlap_rate": 0.0,
        })
        self.assertEqual(
            chaos_cases.chaos_parameters({
                "ALWAYSCONNECT_CHAOS_SEED": "77",
                "ALWAYSCONNECT_CHAOS_STEPS": "5",
                "ALWAYSCONNECT_CHAOS_SKIP": "5, 3, 3",
                "ALWAYSCONNECT_CHAOS_OVERLAP": "1",
            }),
            {
                "seed": 77,
                "total_steps": chaos_cases.DEFAULT_TOTAL_STEPS,
                "max_steps": 5,
                "skip_steps": [3, 5],
                "overlap": True,
                "overlap_rate": chaos_cases.DEFAULT_OVERLAP_RATE,
            },
        )
        self.assertEqual(
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_OVERLAP_RATE": "0.75"}),
            {
                "seed": chaos_cases.DEFAULT_SEED,
                "total_steps": chaos_cases.DEFAULT_TOTAL_STEPS,
                "max_steps": None,
                "skip_steps": [],
                "overlap": True,
                "overlap_rate": 0.75,
            },
        )
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_SEED": "not-an-int"})
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_STEPS": "0"})
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_SKIP": "0,2"})
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_SKIP": "3,abc"})
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_OVERLAP": "maybe"})
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_OVERLAP_RATE": "0"})
        with self.assertRaises(ValueError):
            chaos_cases.chaos_parameters({"ALWAYSCONNECT_CHAOS_OVERLAP_RATE": "1.5"})

    def test_login_card_regex_accepts_unbound_and_bound_rules(self):
        match = re.search(r"rules\.scan\(\s*/(.*?)/\s*\)", protection_cases._OBSERVER, re.S)
        self.assertIsNotNone(match)
        pattern = re.compile(match.group(1), re.M)

        unbound = (
            "pass out quick inet proto tcp from any to 192.168.127.254 port = 51838 no state\n"
            "  [ Evaluations: 12        Packets: 6         Bytes: 384 ]\n"
        )
        found = pattern.findall(unbound)
        self.assertEqual(found, [("", "192.168.127.254", "51838", "6")])

        bound = (
            "pass out quick on en0 inet proto tcp from any to 192.168.127.254 port = 51838 no state\n"
            "  [ Evaluations: 12        Packets: 0         Bytes: 0 ]\n"
        )
        found_bound = pattern.findall(bound)
        self.assertEqual(found_bound, [("en0", "192.168.127.254", "51838", "0")])

    def test_observer_ruby_syntax_and_no_foreign_gateway_anchor(self):
        result = subprocess.run(["/usr/bin/ruby", "-c"], input=protection_cases._OBSERVER,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        # Mock CSTP gateway runs on host loopback via gvproxy NAT, so no foreign
        # com.apple/100.VMTestGateway anchor should ever exist ahead of 300.AlwaysConnect.
        self.assertNotIn("VMTestGateway", protection_cases._OBSERVER)
        self.assertNotIn("gateway-channel-open", protection_cases._OBSERVER)
        self.assertNotIn("gateway-channel-closed", protection_cases._OBSERVER)

    def test_cstp_host_gateway_starts_records_probe_and_shuts_down(self):
        import socket
        import tempfile
        import host as vm_host

        with tempfile.TemporaryDirectory() as tmp:
            control = Path(tmp)
            vm_host.stage_cstp_identities(control, "192.168.127.254")
            with vm_host.cstp_host_gateway(control, require_client_cert=True) as port:
                self.assertGreater(port, 1024)
                self.assertTrue((control / "ready.json").is_file())
                with socket.create_connection(("127.0.0.1", port), timeout=3):
                    pass
                vm_host.await_condition(
                    5, "Host CSTP gateway did not record probe handshake failure",
                    lambda: (control / "events.jsonl").is_file()
                    and "tls-handshake-failed" in (control / "events.jsonl").read_text(encoding="utf-8"),
                )
            self.assertFalse((control / "ready.json").is_file())

    def test_own_tun_failure_evidence_survives_missing_relay_log(self):
        harness = f"""
require 'json'
require 'tmpdir'
OWN_TUN_ANSWER = '198.18.200.20'
load {(RUNNER / 'cases_own_tunnel.rb').as_posix()!r}

def cli_json(*args)
  case args.first
  when 'status'
    {{ 'connection' => {{ 'state' => 'connecting' }}, 'last_error' => '防火墙调用顺序未确认，已停止登录', 'waiting' => nil }}
  when 'logs'
    {{ 'result' => {{ 'lines' => ['relay-event-1'] }} }}
  else
    {{}}
  end
end
def own_tun_route(*); ['192.168.127.1', 'en0']; end
def own_helper_log; ['2026-12-29T11:55:00Z state=1 防火墙调用顺序未确认，已停止登录']; end
def command(*); "Routing tables\\n\\nInternet:\\nDestination Gateway Flags Netif\\ndefault 192.168.127.1 UGScg en0\\n"; end

Dir.mktmpdir do |tmp|
  ENV['HOME'] = tmp
  ev = own_tun_failure_evidence(tmp, 0)
  puts JSON.generate(ev)
end
"""
        out = subprocess.run(["/usr/bin/ruby", "-e", harness], check=True, capture_output=True, text=True).stdout
        ev = json.loads(out)
        self.assertEqual(ev["connection"], "connecting")
        self.assertEqual(ev["last_error"], "防火墙调用顺序未确认，已停止登录")
        self.assertEqual(ev["relay_log"], [])
        self.assertEqual(len(ev["service_log"]), 1)
        self.assertEqual(len(ev["route_table"]), 1)
        self.assertIn("approval-pending", ev["gateway_events"])

    def test_second_interface_moves_custom_dns_alias_and_refreshes_arp(self):
        faults_text = (RUNNER / "faults.rb").read_text(encoding="utf-8")
        self.assertIn("remove-dns-alias-from-original", faults_text)
        self.assertIn("add-dns-alias-to-bridge", faults_text)
        self.assertIn("undo:restore-dns-alias-on-original", faults_text)
        self.assertIn("undo:remove-dns-alias-from-bridge", faults_text)
        self.assertIn("capture('/usr/sbin/arp', '-d', target_router", faults_text)
        self.assertIn("https_probe('--interface', bridge, *probe_resolve)", faults_text)
        self.assertIn("unless tunnel_default", faults_text)
        self.assertIn("bridge_dns = en_dns.reject { |ip| ip == @address }", faults_text)
        self.assertIn("VMFaults.poll(8, 'The original interface lost its address or configured router')", faults_text)
        self.assertIn("_, en_after_if, en_after_scutil = ethernet_service", faults_text)

    def test_chaos_verify_proxy_site_waits_briefly_and_fails_when_broken(self):
        harness = f"""
require 'ipaddr'
require 'json'
PROXY_HOST = 'vm-proxy.example'
SYNTHETIC = IPAddr.new('198.19.128.0/17')
load {(RUNNER / 'cases_chaos.rb').as_posix()!r}
raise 'toggle limit must stay tight' unless CHAOS_PROXY_TOGGLE_LIMIT_SECONDS <= 2.5
raise 'restart limit must allow restart recovery' unless CHAOS_PROXY_RESTART_LIMIT_SECONDS >= 10.0
$clock = 0.0
def lifecycle_now; $clock; end
def sleep(sec); $clock += 0.05; end
def safe_error(msg); msg.to_s; end
$calls = 0
def system_ipv4(_host)
  $calls += 1
  $calls < 3 ? [] : [IPAddr.new('198.19.128.10')]
end
def vm_proxy_https(_scratch, _host, _ip); 0; end
ok_res, ok_wait = chaos_verify_proxy_site('/tmp', 'disconnected', 'disconnected', limit: 0.2)

# Now simulate persistently broken proxy: must still fail once bound expires.
$clock = 0.0
def system_ipv4(_host); []; end
fail_res, fail_wait = chaos_verify_proxy_site('/tmp', 'disconnected', 'disconnected', limit: 0.2)
puts JSON.generate({{ ok_res: ok_res, ok_wait: ok_wait, calls: $calls, fail_res: fail_res, fail_wait: fail_wait }})
"""
        proc = subprocess.run(["/usr/bin/ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertIsNone(out["ok_res"])
        self.assertAlmostEqual(out["ok_wait"], 0.1, places=2)
        self.assertEqual(out["calls"], 3)
        self.assertFalse(out["fail_res"]["ok"])
        self.assertEqual(out["fail_res"]["invariant"], "traffic_policy")
        self.assertGreaterEqual(out["fail_wait"], 0.2)

    def test_all_new_foresight_and_chaos_cases_dry_run_with_stubs(self):
        """Exercise every new Ruby case path (OWN-TUN-28/29/30, PRX-26/27/28, CHAOS-01)
        plus failure-evidence preservation locally with real method signatures."""
        harness = f"""
require 'fileutils'
require 'json'
require 'open3'
require 'openssl'
require 'socket'
require 'tmpdir'

CLI = 'alwaysconnect'
VM_DNS_LOCAL = 'vm-local.example'
VM_DNS_LOCAL_IP = '203.0.113.32'
VM_PROXY_DIRECT_IP = '203.0.113.31'
VM_DNS_HTTPS = {{ 'mode' => 'doh' }}
OWN_TUN_NAME = 'corp-tunnel.example'
OWN_TUN_ANSWER = '198.18.200.20'
CONNECTED_UNLISTED = '203.0.113.77'

module VMFaults
  class Error < StandardError
    attr_reader :status, :observed
    def initialize(status, message, observed = nil)
      super(message)
      @status = status
      @observed = observed
    end
  end

  Lease = Struct.new(:applied) do
    def wait; {{ 'same_default_route' => true, 'ipv4_present' => true }}; end
    def close; nil; end
  end

  def self.start_fault(name, seconds:, parameters: [])
    case name
    when 'second-interface'
      Lease.new({{ 'interface' => 'bridge1', 'router' => '192.168.127.253', 'router_interface' => 'bridge1' }})
    when 'first-router-dead'
      Lease.new({{ 'blocked_interface' => 'en0', 'blocked_destination' => parameters.first }})
    when 'system-proxy'
      Lease.new({{ 'service' => 'Ethernet', 'host' => '127.0.0.1', 'port' => parameters.first, 'http_enabled' => true, 'https_enabled' => true }})
    when 'link-down'
      Lease.new({{ 'interface_up' => false, 'physical_default_present' => false }})
    else
      Lease.new({{ 'router' => '192.168.127.253' }})
    end
  end

  def self.with_fault(name, seconds:, parameters: [])
    lease = start_fault(name, seconds: seconds, parameters: parameters)
    yield lease
  ensure
    lease&.close
  end
end

# Load REAL proxy_checks.rb (for fixture_stream arity!), cases_foresight.rb, cases_chaos.rb.
load {(RUNNER / 'proxy_checks.rb').as_posix()!r}
load {(RUNNER / 'cases_foresight.rb').as_posix()!r}
load {(RUNNER / 'cases_chaos.rb').as_posix()!r}

# Override only the low-level transport inside fixture_stream so its real
# 4-arg (scratch, host, address, port: 443) signature is tested verbatim.
FakeStream = Struct.new(:closed) {{ def close; self.closed = true; end }}
def guest_tcp(_host, _port, _timeout)
  raise Errno::ECONNREFUSED if $refuse_dead_port
  :fake_tcp
end
module OpenSSL
  module SSL
    class SSLContext
      def set_params(*); end
    end
    class SSLSocket
      def initialize(_tcp, _ctx); end
      attr_accessor :sync_close, :hostname
      def connect; true; end
      def close; true; end
    end
  end
end

def check(cond, msg); raise msg unless cond; end
def safe_error(msg); msg.to_s; end
def wait_until(_s, msg)
  res = yield
  raise msg unless res
  res
end
def sleep(secs = 0); $clock += secs.to_f if $fast_forward_sleep; nil; end

$clock = 0.0
$fast_forward_sleep = false
def lifecycle_now; $clock += 0.05; end
def vm_proxy_now; $clock += 0.2; end

$state = 'connected'
$holding = true
$proxy_running = false
$egress_on = false
$drop_on = true
$connected_count = 1
$dropped_count = 0
$gw_requests = []
$proxy_active_now = true
$case_dir = nil

def lifecycle_case_dir(_id); $case_dir; end
def lifecycle_mark(_id, _name); nil; end
def lifecycle_wait(_id, _name, _s); nil; end
def online?; true; end
def proxy_running?; $proxy_running; end
def connected_state; $state; end
def vm_proxy_on; $proxy_running = true; end
def vm_proxy_off; $proxy_running = false; end
def vm_proxy_route_tun(_addr); 'utun9'; end
def vm_proxy_https(*); 0; end
def vm_proxy_request(_stream, _host, expected: PROXY_ORIGIN); true; end
def vm_proxy_direct_stream(*); FakeStream.new(false); end
def vm_proxy_routing_requests(_scratch); 0; end
def vm_tun_data_requests(_scratch, _before, _kind, _port); 80; end
def address_after_rule_change(_host, synthetic: false); '198.18.0.10'; end
def vm_dns_helper_pid; 4242; end
def vm_dns_system_peer; ['system', '192.168.127.2']; end
def vm_dns_control(*); nil; end
def vm_dns_events(_dir, _name); $dns_ev = ($dns_ev || 0) + 1; Array.new($dns_ev); end
def vm_dns_dig(name, server: '127.0.0.1', port: 53, options: [])
  case name
  when 'vm-local.example', 'example.com' then {{ rcode: 'NOERROR', answers: [[name, 'A', '203.0.113.32']] }}
  when 'vm-slow.example' then {{ rcode: 'NOERROR', answers: [[name, 'A', '203.0.113.35']] }}
  when 'vm-hysteria.example' then {{ rcode: 'NOERROR', answers: [[name, 'A', '127.0.0.1']] }}
  when PROXY_HOST then {{ rcode: 'NOERROR', answers: [[name, 'A', '198.18.0.10']] }}
  else {{ rcode: 'NXDOMAIN', answers: [] }}
  end
end
def vm_dns_a(reply); reply[:rcode] == 'NOERROR' ? reply[:answers].map(&:last) : []; end
def vm_dns_synthetic(reply); vm_dns_a(reply).first; end
def system_ipv4(_name); [IPAddr.new('198.18.0.10')]; end

def vm_hysteria_running(_s, _a, _p); {{ https_exit: 0, client_pids: [1054] }}; end
def vm_hysteria_link_recovery(_s, _a, _p, _t, attempts)
  sample = {{ elapsed_ms: 850, curl_exit: 0, fixture_body: true }}
  attempts << sample
  sample
end
def vm_hysteria_client_pids; [1054]; end
def vm_hysteria_connection_times(_log); [1.0, 2.0]; end
def vm_with_hysteria_fixture(_scratch)
  $proxy_running = true
  yield({{ 'tls' => 44443 }}, '198.18.0.10', '/dev/null')
end
def vm_case_proxy_fixture(_scratch)
  yield({{ 'pid' => Process.pid, 'nofile_limit' => [4096, 10240] }})
end
def with_proxy_fixture(_scratch)
  yield({{ 'pid' => Process.pid, 'nofile_limit' => [4096, 10240] }})
end
def vm_egress_fixture_rule(name, sites, exceptions: [])
  {{ name: name, rules: sites, countries: ['US'], exceptions: exceptions, enabled: true, when_unverified: 'block' }}
end
def vm_egress_set_rules(*rules)
  $staged_egress = rules
end

def cli(*args)
  case args
  when ['drop-protection', 'on'] then $drop_on = true
  when ['drop-protection', 'off'] then $drop_on = false; $egress_on = false
  when ['egress', 'set', 'on'] then raise '请先打开断线保护' unless $drop_on; $egress_on = true
  when ['egress', 'set', 'off'] then $egress_on = false
  when ['disconnect'] then $state = 'disconnected'; $holding = false
  when ['connect'] then $state = 'connected'; $connected_count += 1
  end
  ''
end

def cli_json(*args)
  case args.first
  when 'status'
    {{ 'connection' => {{ 'state' => $state }}, 'waiting' => ($in_approval ? 'phone' : nil),
       'last_error' => nil, 'drop_protection' => {{ 'on' => $drop_on, 'holding' => $holding }} }}
  when 'checkup'
    warn_flag = $proxy_active_now
    {{ 'result' => {{ 'items' => [{{ 'id' => 'connection.neighbors', 'warning' => warn_flag }}] }} }}
  when 'egress'
    {{ 'result' => {{ 'on' => $egress_on }} }}
  when 'logs'
    {{ 'result' => {{ 'lines' => ['2026-12-29T12:00:00Z state=4 tunnel up'] }} }}
  else
    {{}}
  end
end

def command(*args)
  case args.first
  when '/bin/ps' then '0:00.10'
  when '/usr/sbin/scutil'
    if $proxy_active_now
      "HTTPEnable : 1\\nHTTPProxy : 127.0.0.1\\nHTTPPort : #{{$dead_port}}\\nHTTPSEnable : 1\\nHTTPSProxy : 127.0.0.1\\nHTTPSPort : #{{$dead_port}}\\n"
    else
      "HTTPEnable : 0\\nHTTPSEnable : 0\\nSOCKSEnable : 0\\n"
    end
  when '/usr/sbin/netstat'
    "Routing tables\\n\\nInternet:\\nDestination Gateway Flags Netif\\ndefault 192.168.127.1 UGScg en0\\n"
  else
    ''
  end
end

def connected_timed_capture(*args, limit:)
  case args.first
  when CLI
    case args[1]
    when '--json'
      if args[2] == 'status'
        {{ ok: true, exit: 0, seconds: 0.02, timed_out: false, out: JSON.generate(cli_json('status')) }}
      else
        {{ ok: true, exit: 0, seconds: 0.02, timed_out: false, out: JSON.generate(cli_json('logs')) }}
      end
    when 'disconnect'
      cli('disconnect')
      {{ ok: true, exit: 0, seconds: 0.1, timed_out: false, out: '' }}
    end
  when '/usr/bin/dscacheutil'
    {{ ok: true, exit: 0, seconds: 0.01, timed_out: false, out: "ip_address: #{{OWN_TUN_ANSWER}}\\n" }}
  when '/usr/bin/curl'
    {{ ok: true, exit: 0, seconds: 0.05, timed_out: false, out: 'alwaysconnect-cstp-origin' }}
  else
    {{ ok: true, exit: 0, seconds: 0.01, timed_out: false, out: '' }}
  end
end

def protection_block_rules(_id, _name); {{ 'block_rules' => 2 }}; end
def protection_anchor(_id, _name); {{ 'block_rules' => ($state == 'disconnected' ? 0 : 2) }}; end
def protection_https(_addr, seconds: 3); $state == 'disconnected' ? 0 : 28; end
def protection_curl_is_blocked(code); code == 28; end
def protection_request(_id, name, seconds: 10)
  $gw_requests << name
  case name
  when 'login-destinations-only' then {{ 'safe' => true, 'unexpected' => [] }}
  when /\\Agateway-channel-open/ then {{ 'open' => true }}
  when /\\Agateway-channel-closed/ then {{ 'closed' => true }}
  else {{ 'ok' => true }}
  end
end

def own_tun_events(_dir, name)
  case name
  when 'approval-pending' then [{{ 'event' => name }}]
  when 'tunnel-dropped' then $dropped_count += 1; Array.new($dropped_count)
  when 'connected' then $connected_count += 1 if $bump_connect; Array.new($connected_count)
  when 'login-complete' then [{{ 'event' => name }}]
  when 'web-request' then [{{ 'event' => name }}]
  else []
  end
end
def connected_counts(_dir); {{ 'login-complete' => 1, 'connected' => $connected_count }}; end
def own_tun_connected(_dir, connects: 1); $state = 'connected'; 'utun4'; end
def own_tun_dns(*); true; end
def own_tun_interface; $state == 'connected' ? 'utun4' : nil; end
def own_tun_route(target = 'default')
  return ['192.168.127.253', 'bridge1'] if target == '192.168.127.254'
  return [nil, 'utun4'] if target == CONNECTED_UNLISTED && $state == 'connected'
  ['192.168.127.1', 'en0']
end
def own_helper_log; ['2026-12-29T12:00:00Z 改用这台 Mac 的另一个网络', '2026-12-29T12:00:01Z network changed: now via bridge1']; end
def own_new_log(_base)
  $dual_phase ? ['2026-12-29T12:00:00Z 改用这台 Mac 的另一个网络', '2026-12-29T12:00:01Z network changed: now via bridge1'] : []
end
def own_lines_after(_base, lines); lines; end
def connected_wait_for_hold; $bump_connect = true; true; end
def connected_again(*); $bump_connect = false; 1.2; end
def connected_settled(*, **); 1.0; end
def connected_without_leaks(_s); $dual_phase = true; yield; ensure $dual_phase = false; end

Session = Struct.new(:id, :directory, :options, :router, :address, keyword_init: true)
def connected_case(_scratch, id, protect_first: false, before_connect: nil, during_login: nil)
  dir = File.join($case_dir, 'cstp')
  FileUtils.mkdir_p(dir)
  session = Session.new(id: id, directory: dir, options: {{ 'address' => '192.168.127.254' }},
                        router: '192.168.127.1', address: '203.0.113.1')
  before_connect&.call(session)
  if during_login
    $in_approval = true
    during_login.call(session)
    $in_approval = false
  end
  $state = 'connected'
  prev_proxy = $proxy_active_now
  $proxy_active_now = false if id == 'OWN-TUN-30'
  res = yield(session)
  $state = 'disconnected'
  $proxy_active_now = prev_proxy if id == 'OWN-TUN-30'
  {{ preflight: {{ certificate_trusted: true }} }}.merge(res)
end

Dir.mktmpdir do |scratch|
  $case_dir = scratch
  results = {{}}

  $refuse_dead_port = false
  results['OWN-TUN-28'] = case_own_tun_28(scratch)
  results['OWN-TUN-29'] = case_own_tun_29(scratch)

  $refuse_dead_port = true
  # Capture the ephemeral port chosen by case_own_tun_30 by matching scutil output dynamically.
  orig_scutil_proxy = method(:foresight_scutil_proxy)
  define_method(:foresight_scutil_proxy) do
    if $proxy_active_now
      {{ active: true, http_enabled: true, http_proxy: '127.0.0.1', http_port: $chosen_dead_port,
         https_enabled: true, https_proxy: '127.0.0.1', https_port: $chosen_dead_port, socks_enabled: false }}
    else
      {{ active: false, http_enabled: false, http_proxy: nil, http_port: nil,
         https_enabled: false, https_proxy: nil, https_port: nil, socks_enabled: false }}
    end
  end
  orig_tcp_open = TCPServer.method(:open)
  TCPServer.define_singleton_method(:open) do |host, port, &blk|
    orig_tcp_open.call(host, port) do |srv|
      $chosen_dead_port = srv.addr.fetch(1)
      blk.call(srv)
    end
  end
  $fast_forward_sleep = true
  results['OWN-TUN-30'] = case_own_tun_30(scratch)
  $fast_forward_sleep = false
  TCPServer.define_singleton_method(:open, orig_tcp_open)
  define_method(:foresight_scutil_proxy, orig_scutil_proxy)
  $refuse_dead_port = false

  results['PRX-26'] = case_prx_26(scratch)
  results['PRX-27'] = case_prx_27(scratch)
  results['PRX-28'] = case_prx_28(scratch)

  # Verify PRX-28 failure preserves open_connections, dns_lookups (with rcode),
  # fixture_fds, helper_fds and attaches foresight_failure_evidence.
  orig_dig = method(:vm_dns_dig)
  define_method(:vm_dns_dig) {{ |_name, **_kw| {{ rcode: 'NXDOMAIN', answers: [] }} }}
  prx28_err = nil
  begin
    case_prx_28(scratch)
  rescue VMFaults::Error => err
    prx28_err = err.observed
  end
  define_method(:vm_dns_dig, orig_dig)
  raise 'PRX-28 failure did not preserve FD/DNS evidence' unless prx28_err &&
    prx28_err[:open_connections] == 80 &&
    prx28_err[:dns_lookups]&.first&.fetch(:rcode) == 'NXDOMAIN' &&
    prx28_err.key?(:fixture_fds) && prx28_err.key?(:helper_fds) &&
    prx28_err.key?(:service_log) && prx28_err.key?(:route_table)

  File.write(File.join(scratch, 'chaos-config.json'), JSON.generate(seed: 20261229, total_steps: 4, max_steps: 4, skip_steps: []))
  $state = 'connected'; $drop_on = true; $egress_on = false; $holding = false
  results['CHAOS-01'] = case_chaos_01(scratch)
  raise 'CHAOS-01 must stage egress rule disabled' unless $staged_egress.first[:enabled] == false

  puts JSON.generate(results.keys.sort)
end
"""
        proc = subprocess.run(["/usr/bin/ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        ran = json.loads(proc.stdout)
        self.assertEqual(ran, ["CHAOS-01", "OWN-TUN-28", "OWN-TUN-29", "OWN-TUN-30", "PRX-26", "PRX-27", "PRX-28"])

    def test_slow_status_captures_true_timing_and_samples(self):
        harness = f"""
require 'json'
load {(RUNNER / 'cases_chaos.rb').as_posix()!r}
CLI = '/fake/alwaysconnect'
$sample_calls = []
def connected_timed_capture(*args, limit:)
  case args.first
  when CLI
    {{ ok: true, exit: 0, seconds: 2.34, timed_out: false, out: JSON.generate('connection' => {{ 'state' => 'connected' }}) }}
  when '/usr/bin/true'
    {{ ok: true, exit: 0, seconds: 0.008, timed_out: false, out: '' }}
  else
    {{ ok: true, exit: 0, seconds: 0.01, timed_out: false, out: '' }}
  end
end
def protection_request(_id, name, seconds: 10)
  $sample_calls << name
  {{
    'helper_pid' => 111, 'app_pid' => 222,
    'helper_sample' => 'Call graph: helper thread',
    'app_sample' => 'Call graph: app main thread',
    'child_processes' => ['111 ppid=1 S 00:10 AlwaysConnectHelper']
  }}
end
def safe_error(msg); msg.to_s; end
seq = 0
verdict = chaos_check_invariants(nil, nil, 'CHAOS-01', {{ connected: true }}, 0, 0, -> {{ seq += 1 }})
puts JSON.generate({{ verdict: verdict, sample_calls: $sample_calls }})
"""
        proc = subprocess.run(["/usr/bin/ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        out = json.loads(proc.stdout)
        verdict = out["verdict"]
        self.assertFalse(verdict["ok"])
        self.assertEqual(verdict["invariant"], "status_responsive")
        self.assertIn("/usr/bin/true took 0.008s", verdict["reason"])
        detail = verdict["detail"]
        self.assertEqual(detail["true_seconds"], 0.008)
        self.assertEqual(detail["helper_pid"], 111)
        self.assertEqual(detail["app_pid"], 222)
        self.assertIn("helper thread", detail["helper_sample"])
        self.assertIn("app main thread", detail["app_sample"])
        self.assertEqual(detail["child_processes"], ["111 ppid=1 S 00:10 AlwaysConnectHelper"])
        self.assertEqual(out["sample_calls"], ["sample-slow-status-1"])

    def test_transient_holding_lag_tolerated_when_cleared_on_recheck(self):
        harness = f"""
require 'json'
load {(RUNNER / 'cases_chaos.rb').as_posix()!r}
CLI = '/fake/alwaysconnect'
CONNECTED_UNLISTED = '203.0.113.77'
OWN_TUN_NAME = 'vm-tun.example'
OWN_TUN_ANSWER = '203.0.113.10'
$status_calls = 0
$sleeps = []
def sleep(sec); $sleeps << sec; end
def lifecycle_now; Process.clock_gettime(Process::CLOCK_MONOTONIC); end
def connected_timed_capture(*args, limit:)
  case args.first
  when CLI
    $status_calls += 1
    holding = ($status_calls == 1)
    {{ ok: true, exit: 0, seconds: 0.05, timed_out: false,
       out: JSON.generate('connection' => {{ 'state' => 'connected' }},
                          'drop_protection' => {{ 'on' => false, 'holding' => holding }}) }}
  when '/usr/bin/dscacheutil'
    {{ ok: true, exit: 0, seconds: 0.01, timed_out: false, out: "ip_address: #{{OWN_TUN_ANSWER}}\\n" }}
  when '/usr/bin/curl'
    {{ ok: true, exit: 0, seconds: 0.02, timed_out: false, out: 'alwaysconnect-cstp-origin' }}
  else
    {{ ok: true, exit: 0, seconds: 0.01, timed_out: false, out: '' }}
  end
end
def protection_anchor(_id, _name); {{ 'block_rules' => 0 }}; end
def protection_https(_addr, seconds: 3); 0; end
def protection_curl_is_blocked(code); code == 28; end
def own_tun_interface; 'utun4'; end
def own_tun_route(_t); [nil, 'utun4']; end
Session = Struct.new(:directory, :address, keyword_init: true)
seq = 0
verdict = chaos_check_invariants(nil, Session.new(directory: '/tmp', address: '203.0.113.1'),
                                 'CHAOS-01', {{ connected: true, dns_down: false, proxy_on: false, egress_on: false }},
                                 0, 0, -> {{ seq += 1 }})
puts JSON.generate({{ verdict: verdict, sleeps: $sleeps, status_calls: $status_calls }})
"""
        proc = subprocess.run(["/usr/bin/ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertTrue(out["verdict"]["ok"], out)
        self.assertIn(1.5, out["sleeps"])
        self.assertEqual(out["status_calls"], 2)

    def test_overlap_plan_is_deterministic_preserves_actions_and_bounds_streaks(self):
        base = _ruby_plan(20261229, overlap=False)
        over_a = _ruby_plan(20261229, overlap=True, overlap_rate=0.6)
        over_b = _ruby_plan(20261229, overlap=True, overlap_rate=0.6)
        over_other = _ruby_plan(20261230, overlap=True, overlap_rate=0.6)

        self.assertEqual(over_a, over_b)
        self.assertNotEqual(over_a, over_other)
        # Base mode stays free of overlap annotations; overlap mode keeps the
        # exact action sequence of the same seed while marking eligible steps.
        self.assertTrue(all("overlap_next" not in step for step in base))
        self.assertEqual([s["action"] for s in base], [s["action"] for s in over_a])
        self.assertFalse(over_a[-1]["overlap_next"])

        total_overlaps = 0
        for seed in (42, 101, 777, 2026, 20261229):
            steps = _ruby_plan(seed, overlap=True, overlap_rate=0.8)
            streak = 0
            for idx, step in enumerate(steps):
                if step["overlap_next"]:
                    total_overlaps += 1
                    streak += 1
                    self.assertLessEqual(streak, 2)
                    self.assertLess(idx, len(steps) - 1)
                    self.assertIn(step["overlap_delay_s"], [0.0, 0.15, 0.35, 0.65])
                    nxt = steps[idx + 1]
                    if step["action"] == "toggle_drop_protection" and step["params"].get("enabled") is True:
                        self.assertFalse(nxt["action"] == "toggle_egress" and nxt["params"].get("enabled") is True)
                else:
                    streak = 0
        self.assertGreater(total_overlaps, 0)

    def test_overlap_step_invariant_detects_pf_gap_and_formats_replay_cmd(self):
        harness = f"""
require 'json'
CLI = '/fake/alwaysconnect'
load {(RUNNER / 'cases_chaos.rb').as_posix()!r}
def safe_error(msg); msg.to_s; end
def connected_timed_capture(*args, limit:)
  {{ ok: true, exit: 0, seconds: 0.04, timed_out: false,
     out: JSON.generate('connection' => {{ 'state' => 'reconnecting' }},
                        'drop_protection' => {{ 'on' => true, 'holding' => false }}) }}
end
def protection_anchor(_id, _name); {{ 'block_rules' => 0 }}; end
def protection_https(_addr, seconds: 2); 0; end
def protection_curl_is_blocked(code); code == 28; end

Session = Struct.new(:address, :directory, keyword_init: true)
seq = 0
gap = chaos_check_overlap_step(Session.new(address: '203.0.113.1', directory: '/tmp'),
                               'CHAOS-01', {{ connected: true, drop_protection: true }},
                               -> {{ seq += 1 }}, action: 'switch_router')
cmd_default = chaos_replay_command(42, steps: 5, overlap: true)
cmd_custom = chaos_replay_command(42, steps: 5, skip_steps: [2], overlap: true, overlap_rate: 0.75)
puts JSON.generate({{ gap: gap, cmd_default: cmd_default, cmd_custom: cmd_custom }})
"""
        proc = subprocess.run(["/usr/bin/ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertFalse(out["gap"]["ok"])
        self.assertEqual(out["gap"]["invariant"], "traffic_policy")
        self.assertIn("Fail-closed gap during overlapped switch_router", out["gap"]["reason"])
        self.assertIn("--chaos-overlap", out["cmd_default"])
        self.assertNotIn("--chaos-overlap-rate", out["cmd_default"])
        self.assertIn("--chaos-overlap --chaos-overlap-rate 0.75", out["cmd_custom"])
        self.assertIn("--chaos-skip 2", out["cmd_custom"])

    def test_disconnected_other_router_primary_uses_ip_https_probe_instead_of_dns_online(self):
        harness = f"""
require 'json'
CLI = '/fake/alwaysconnect'
load {(RUNNER / 'cases_chaos.rb').as_posix()!r}
def safe_error(msg); msg.to_s; end
def connected_timed_capture(*args, limit:)
  {{ ok: true, exit: 0, seconds: 0.03, timed_out: false,
     out: JSON.generate('connection' => {{ 'state' => 'disconnected' }},
                        'drop_protection' => {{ 'on' => true, 'holding' => false }}) }}
end
def protection_anchor(_id, _name); {{ 'rules' => 0, 'block_rules' => 0 }}; end
$online_calls = 0
$ip_https_calls = 0
def online?; $online_calls += 1; false; end
def protection_https(_addr, seconds: 4); $ip_https_calls += 1; 0; end

Session = Struct.new(:address, :directory, keyword_init: true)
s = Session.new(address: '203.0.113.1', directory: '/tmp')
seq = 0
# Disconnected + second-interface(other-router, primary): SECOND_ROUTER forwards IP/HTTPS
# but does not serve DNS, so check must use protection_https instead of online?.
v_other_primary = chaos_check_invariants(
  nil, s, 'CHAOS-01',
  {{ connected: false, dns_down: false, second_net: true, second_mode: 'other-router', second_rank: 'primary',
     proxy_on: false, egress_on: false }},
  0, 0, -> {{ seq += 1 }}
)
# Disconnected + normal en0 (no other-router primary): must still require online? (DNS+HTTPS) and fail when false.
v_normal = chaos_check_invariants(
  nil, s, 'CHAOS-01',
  {{ connected: false, dns_down: false, second_net: false, second_mode: 'other-router', second_rank: 'primary',
     proxy_on: false, egress_on: false }},
  0, 0, -> {{ seq += 1 }}, direct_probe_limit: 0
)
# Disconnected + other-router secondary (en0 remains primary): must still require online? and fail when false.
v_other_secondary = chaos_check_invariants(
  nil, s, 'CHAOS-01',
  {{ connected: false, dns_down: false, second_net: true, second_mode: 'other-router', second_rank: 'secondary',
     proxy_on: false, egress_on: false }},
  0, 0, -> {{ seq += 1 }}, direct_probe_limit: 0
)
puts JSON.generate({{
  other_primary_ok: v_other_primary[:ok],
  normal_ok: v_normal[:ok],
  other_secondary_ok: v_other_secondary[:ok],
  online_calls: $online_calls,
  ip_https_calls: $ip_https_calls
}})
"""
        proc = subprocess.run(["/usr/bin/ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertTrue(out["other_primary_ok"], out)
        self.assertFalse(out["normal_ok"], out)
        self.assertFalse(out["other_secondary_ok"], out)
        self.assertEqual(out["ip_https_calls"], 1)
        self.assertEqual(out["online_calls"], 2)

    def test_guest_lag_tells_a_held_up_guest_from_a_slow_disconnect(self):
        """DESIGN §179: a limit missed in a guest that runs everything many times
        slower is the host's doing; one missed in a normal guest is the App's."""
        code = f"""
require 'json'
def lifecycle_now; Process.clock_gettime(Process::CLOCK_MONOTONIC); end
load {(RUNNER / 'cases_chaos.rb').as_posix()!r}
$rows = "40.0 /System/kernel_task\n 3.0 /Applications/AlwaysConnect.app/Contents/MacOS/AlwaysConnect\n"
def command(*) $rows end
pace = 0.002
lag = GuestLag.new(interval: 0.01, work: -> {{ sleep pace }})
sleep 0.1
quick = lifecycle_now
sleep 0.2
out = {{ normal: chaos_guest_slow(lag, quick) }}
pace = 0.15
sleep 0.2
held = lifecycle_now
sleep 0.7
out[:held] = chaos_guest_slow(lag, held)
$rows = "180.0 /Library/PrivilegedHelperTools/com.example.AlwaysConnect.Helper\n"
out[:app_busy] = chaos_guest_slow(lag, held)
pace = 0.002
sleep 0.3
after = lifecycle_now
sleep 0.2
out[:recovered] = chaos_guest_slow(lag, after)
pace = 5
sleep 0.05
stuck = lifecycle_now
sleep 0.3
out[:in_flight] = lag.since(stuck)
lag.stop
puts JSON.generate(out)
"""
        got = json.loads(subprocess.run(["/usr/bin/ruby", "-e", code], check=True, capture_output=True, text=True).stdout)
        self.assertIsNone(got["normal"])
        self.assertTrue(got["held"]["slow"])
        self.assertGreater(got["held"]["median_ms"], 100)
        self.assertEqual(got["held"]["app_cpu_percent"], 3.0)
        self.assertIsNone(got["app_busy"], "an App that keeps the processors busy is a product failure")
        self.assertIsNone(got["recovered"])
        self.assertGreater(got["in_flight"]["max_ms"], 250, "a command still running counts")

    def test_disconnect_names_the_part_that_was_slow(self):
        code = f"""
require 'json'
def lifecycle_now; Process.clock_gettime(Process::CLOCK_MONOTONIC); end
load {(RUNNER / 'cases_chaos.rb').as_posix()!r}
CLI = 'cli'
$t0 = lifecycle_now
def at(seconds) lifecycle_now - $t0 >= seconds end
def connected_timed_capture(*args, limit:)
  {{ ok: true, out: JSON.generate(connection: {{ state: 'disconnected' }}) }}
end
def own_tun_interface; at(0.4) ? nil : 'utun4'; end
def online?; at(1.0); end
def protection_anchor(*) {{ 'block_rules' => 0 }} end
puts JSON.generate(chaos_disconnect_within_limit(nil, 'CHAOS-01', -> {{ 1 }}))
"""
        got = json.loads(subprocess.run(["/usr/bin/ruby", "-e", code], check=True, capture_output=True, text=True).stdout)
        self.assertTrue(got["ok"])
        phases = got["phases"]
        self.assertEqual(list(phases), ["command", "disconnected", "tunnel_gone", "direct_works", "rules_cleared"])
        self.assertLess(phases["disconnected"], 0.3)
        self.assertGreaterEqual(phases["tunnel_gone"], 0.4)
        self.assertGreaterEqual(phases["direct_works"], 1.0)


if __name__ == "__main__":
    unittest.main()
