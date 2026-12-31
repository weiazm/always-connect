"""Offline unit tests for C-08 (ENV-*), C-09 (TIME-*) and C-10 (SOAK-*) test harnesses."""

import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest

RUNNER = Path(__file__).resolve().parent
if str(RUNNER) not in sys.path:
    sys.path.insert(0, str(RUNNER))

import env_time_soak_cases  # noqa: E402
import host as vm_host  # noqa: E402
import protection_cases  # noqa: E402


class EnvTimeSoakHarnessTest(unittest.TestCase):
    def test_short_lived_client_cert_signing_matches_requested_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            before = int(time.time())
            expires = vm_host.stage_cstp_identities(directory, "192.168.127.254", client_valid_seconds=35)
            after = int(time.time())
            self.assertIsNotNone(expires)
            self.assertGreaterEqual(expires, before + 30)
            self.assertLessEqual(expires, after + 40)
            self.assertTrue((directory / "client.p12").is_file())
            self.assertTrue((directory / "client.pem").is_file())
            dates = subprocess.run(
                ["/usr/bin/openssl", "x509", "-in", str(directory / "client.pem"), "-noout", "-dates"],
                check=True, capture_output=True, text=True,
            ).stdout
            self.assertIn("notBefore=", dates)
            self.assertIn("notAfter=", dates)

    def test_soak_cycles_parsing(self):
        self.assertEqual(env_time_soak_cases.soak_cycles(20, {}), 20)
        self.assertIn("ENV-10", env_time_soak_cases.CSTP_CASES)
        self.assertIn("ENV-11", env_time_soak_cases.CSTP_CASES)
        self.assertEqual(env_time_soak_cases.soak_cycles(200, {"ALWAYSCONNECT_SOAK_CYCLES": "50"}), 50)
        with self.assertRaises(ValueError):
            env_time_soak_cases.soak_cycles(20, {"ALWAYSCONNECT_SOAK_CYCLES": "0"})

    def test_env_11_activates_split_dns_samples_around_fault_and_catches_route_log(self):
        """Review2-a #2: ENV-11 must activate split DNS (so router enters local_dns),
        sample across both IP change AND rollback, and catch `[route] delete direct-network` logs."""
        src = (RUNNER / "cases_env.rb").read_text(encoding="utf-8")
        body = src.split("def case_env_11(", 1)[1].split("\npublic :", 1)[0]
        self.assertIn("split.direct.rules", body, "ENV-11 must configure direct split rule so manages_split_dns() is true")
        self.assertIn("'split', 'direct', 'on'", body, "ENV-11 must enable direct split so router enters critical_paths local_dns")
        # Sampler thread must start BEFORE with_fault('dhcp-renew-ip') so both .2->.12 and .12->.2 rollback are sampled.
        sampler_pos = body.index("sampler = Thread.new")
        dhcp_pos = body.index("VMFaults.with_fault('dhcp-renew-ip'")
        self.assertLess(sampler_pos, dhcp_pos, "ENV-11 must start LAN route sampler before dhcp-renew-ip fault")
        # Log check must catch network_log::route_result's real success format (`[route] delete direct-network`).
        self.assertIn("delete direct-network", body, "ENV-11 log check must match network_log success line format")
        with self.assertRaises(ValueError):
            env_time_soak_cases.soak_cycles(20, {"ALWAYSCONNECT_SOAK_CYCLES": "abc"})

    def test_env_11_sampler_ignores_kernel_no_addr_gap_and_catches_deletion_with_addr(self):
        harness = f"""
require 'json'
require 'open3'
load {(RUNNER / 'cases_env.rb').as_posix()!r}

$scenarios = []
class << Open3
  alias_method :orig_capture3, :capture3
  def capture3(*cmd)
    reply = $scenarios.shift
    st = Struct.new(:success?).new(true)
    [reply, '', st]
  end
end

if_with_addr = "en0: flags=8863\\n\\tinet 192.168.127.12 netmask 0xffffff00 broadcast 192.168.127.255\\n"
if_no_addr = "en0: flags=8863\\n\\tinet6 fe80::1%en0 prefixlen 64\\n"
rt_with_lan = "Destination Gateway Flags Netif\\ndefault 192.168.127.1 UGScg en0\\n192.168.127 link#6 UCS en0\\n"
rt_no_lan = "Destination Gateway Flags Netif\\ndefault 192.168.127.1 UGScg en0\\n127 127.0.0.1 UCS lo0\\n"

# 1. Normal: en0 has address + LAN subnet route exists -> :ok
$scenarios = [if_with_addr, rt_with_lan, if_with_addr]
s_ok = env_11_sample_lan_route('en0', '192.168.127')

# 2. Kernel IP teardown gap: en0 temporarily has no subnet IPv4 -> :no_addr (not a failure)
$scenarios = [if_no_addr, rt_no_lan, if_no_addr]
s_no_addr = env_11_sample_lan_route('en0', '192.168.127')

# 3. Mid-sample transition (addr dropped during netstat) -> :no_addr (not a false positive)
$scenarios = [if_with_addr, rt_no_lan, if_no_addr]
s_transition = env_11_sample_lan_route('en0', '192.168.127')

# 4. Bug: en0 holds 192.168.127.12 BOTH before & after netstat, yet LAN route vanished -> :missing_with_addr
$scenarios = [if_with_addr, rt_no_lan, if_with_addr]
s_deleted = env_11_sample_lan_route('en0', '192.168.127')

puts JSON.generate({{ ok: s_ok[:status], no_addr: s_no_addr[:status], transition: s_transition[:status], deleted: s_deleted[:status] }})
"""
        proc = subprocess.run(["/usr/bin/ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertEqual(out["ok"], "ok")
        self.assertEqual(out["no_addr"], "no_addr")
        self.assertEqual(out["transition"], "no_addr")
        self.assertEqual(out["deleted"], "missing_with_addr")

    def test_observer_supports_env_time_soak_and_overlap_sample(self):
        proc = subprocess.run(["/usr/bin/ruby", "-c"], input=protection_cases._OBSERVER,
                              text=True, capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ENV-(?:0[1-8]|1[01])", protection_cases._OBSERVER)
        self.assertIn("TIME-0[1-5]", protection_cases._OBSERVER)
        self.assertIn("SOAK-0[12]", protection_cases._OBSERVER)
        self.assertIn("overlap-sample", protection_cases._OBSERVER)
        self.assertIn("soak-metrics-", protection_cases._OBSERVER)

    def test_soak_compare_metrics_enforces_all_v8_ceilings(self):
        harness = f"""
require 'json'
load {(RUNNER / 'cases_soak.rb').as_posix()!r}
baseline = {{
  'helper' => {{ 'pid' => 100, 'fds' => 40, 'threads' => 12, 'mem_mib' => 24.0, 'idlew_per_s' => 1.0 }},
  'app' => {{ 'pid' => 200, 'fds' => 60, 'threads' => 15, 'mem_mib' => 48.0, 'idlew_per_s' => 2.0 }},
  'log_total_mib' => 0.5,
  'pf_rules_total' => 0,
  'leftover_routes' => [],
  'leftover_utuns' => ['utun0', 'utun1']
}}
ok_after = {{
  'helper' => {{ 'pid' => 100, 'fds' => 44, 'threads' => 13, 'mem_mib' => 30.0, 'idlew_per_s' => 2.0 }},
  'app' => {{ 'pid' => 200, 'fds' => 65, 'threads' => 17, 'mem_mib' => 58.0, 'idlew_per_s' => 4.0 }},
  'log_total_mib' => 2.1,
  'pf_rules_total' => 0,
  'leftover_routes' => [],
  'leftover_utuns' => ['utun0', 'utun1']
}}
bad_after = {{
  'helper' => {{ 'pid' => 100, 'fds' => 70, 'threads' => 20, 'mem_mib' => 55.0, 'idlew_per_s' => 12.0 }},
  'app' => {{ 'pid' => 200, 'fds' => 90, 'threads' => 25, 'mem_mib' => 90.0, 'idlew_per_s' => 15.0 }},
  'log_total_mib' => 31.0,
  'pf_rules_total' => 3,
  'leftover_routes' => ['198.19.128.1 link#9 UHS utun7'],
  'leftover_utuns' => ['utun0', 'utun1', 'utun7']
}}
puts JSON.generate({{
  ok: soak_compare_metrics(baseline, ok_after, SOAK_SHORT_LIMITS),
  bad: soak_compare_metrics(baseline, bad_after, SOAK_SHORT_LIMITS)
}})
"""
        proc = subprocess.run(["/usr/bin/ruby", "-e", harness], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertTrue(out["ok"]["ok"], out["ok"])
        self.assertFalse(out["bad"]["ok"])
        violations = "\n".join(out["bad"]["violations"])
        for needle in (
            "helper_fds", "app_fds", "helper_threads", "app_threads",
            "helper_mem_mib", "app_mem_mib", "helper_idlew", "app_idlew",
            "log_total_mib", "leftover_pf_rules", "leftover_routes", "leaked utun",
        ):
            self.assertIn(needle, violations)

    def test_faults_rb_declares_all_new_env_and_time_faults(self):
        text = (RUNNER / "faults.rb").read_text(encoding="utf-8")
        for fault in ("ipv6-only", "mtu-cap", "dhcp-renew-ip", "other-vpn",
                      "system-pac", "internet-sharing", "block-udp", "timezone"):
            self.assertIn(f"'{fault}' =>", text)
        self.assertIn("offset.between?(-7200, 7200) && offset != 0", text)
        self.assertIn("mode == 'hotspot'", text)
        self.assertIn("'-setmanual'", text)

    def test_all_env_time_soak_ruby_cases_stub_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            harness = f"""
require 'fileutils'
require 'ipaddr'
require 'json'
require 'socket'
require 'tmpdir'

module Open3
  StatusStub = Struct.new(:ok) {{ def success?; ok; end }}
  def self.capture3(*args)
    if args[0] == '/usr/bin/defaults' && args[1] == 'read'
      $defaults_user ? ["#{{$defaults_user}}\n", '', StatusStub.new(true)] : ['', '', StatusStub.new(false)]
    elsif args[0] == '/usr/bin/defaults' && args[1] == 'write'
      $defaults_user = args[-1]
      ['', '', StatusStub.new(true)]
    elsif args[0] == '/usr/bin/defaults' && args[1] == 'delete'
      $defaults_user = nil
      ['', '', StatusStub.new(true)]
    else
      ['', '', StatusStub.new(true)]
    end
  end
end

CLI = '/fake/alwaysconnect'
PROXY_HOST = 'proxy.example'
PROXY_RULE = 'full:proxy.example'
OWN_TUN_NAME = 'corp-tunnel.example'
OWN_TUN_ANSWER = '198.18.200.20'
PROTECTION_TARGET = '192.0.2.29'
SYNTHETIC = IPAddr.new('198.19.128.0/17')
VM_DNS_HTTPS = {{ primary: 'https://vm-dns-primary.example/dns-query' }}
CHAOS_DISCONNECT_LIMIT_SECONDS = 5.0

module VMFaults
  class Error < StandardError
    attr_reader :status, :observed
    def initialize(status, message, observed = {{}})
      @status = status
      @observed = observed
      super(message)
    end
  end

  LeaseStub = Struct.new(:applied)

  def self.with_fault(name, seconds:, parameters: [])
    $active_faults << name
    $events << "fault:#{{name}}:#{{parameters.join(',')}}"
    applied = case name
              when 'second-interface'
                {{ 'interface' => 'bridge1', 'mode' => parameters[0], 'netmask' => '255.255.255.240' }}
              when 'mtu-cap'
                {{ 'interface' => 'en0', 'mtu' => parameters[0].to_i }}
              when 'dhcp-renew-ip'
                {{ 'interface' => 'en0', 'new_address' => '192.168.127.10' }}
              when 'system-pac'
                {{ 'service' => 'Ethernet', 'port' => parameters[0].to_i, 'enabled' => true }}
              when 'timezone'
                {{ 'timezone' => parameters[0] }}
              else
                {{ 'name' => name }}
              end
    yield LeaseStub.new(applied)
  ensure
    $active_faults.delete(name)
  end
end

load {(RUNNER / 'cases_env.rb').as_posix()!r}
load {(RUNNER / 'cases_time.rb').as_posix()!r}
load {(RUNNER / 'cases_soak.rb').as_posix()!r}

SessionStub = Struct.new(:id, :directory, :options, :address, keyword_init: true)

def check(cond, msg); raise msg unless cond; end
def wait_until(_s, msg)
  res = yield
  raise msg unless res
  res
end
def sleep(_s); end
def lifecycle_now; $mono += 0.1; end
def lifecycle_require_host(id); $events << "require_host:#{{id}}"; end
def lifecycle_case_dir(id)
  d = File.join({tmp!r}, 'case-' + id)
  FileUtils.mkdir_p(d)
  d
end
def vm_request_host_pause(_dir, seconds:, cycles: 1, awake_between: 1.0, timeout: 180)
  $events << "host-pause:#{{cycles}}x#{{seconds}}"
  {{ 'cycles' => cycles, 'seconds' => seconds, 'awake_between' => awake_between }}
end
def protection_message(id, name, seconds: 8)
  $events << "observer:#{{id}}:#{{name}}"
  {{ 'ready' => true }}
end
def protection_request(id, name, seconds: 8)
  return {{ 'helper' => {{ 'pid' => 101, 'fds' => 30, 'threads' => 10, 'mem_mib' => 20.0, 'idlew_per_s' => 1.0 }},
            'app' => {{ 'pid' => 202, 'fds' => 40, 'threads' => 12, 'mem_mib' => 40.0, 'idlew_per_s' => 2.0 }},
            'log_total_mib' => 1.0, 'pf_rules_total' => 0, 'leftover_routes' => [], 'leftover_utuns' => ['utun0'] }} if name.start_with?('soak-metrics-')
  {{ 'rules' => 10, 'block_rules' => 2 }}
end
def protection_anchor(id, sample)
  sample.start_with?('released-') ? {{ 'rules' => 0, 'block_rules' => 0 }} : {{ 'rules' => 10, 'block_rules' => 2 }}
end
def protection_https(_addr, seconds: 3); 28; end
def protection_curl_is_blocked(code); code == 28; end
def online?; true; end
def foresight_wrap_failure(_obs, err, attach_evidence: false); err; end
def vm_fault_run(_scratch, seconds: 125, offline: 30)
  yield -> {{ {{ exit: 0 }} }}
  {{ exit: 0 }}
end
def with_proxy_fixture(_scratch); yield; end
def vm_egress_fixture_rule(name, rules); {{ name: name, rules: rules, countries: ['US'], enabled: true }}; end
def vm_egress_set_rules(*_rules); end
def vm_proxy_on; $proxy_on = true; end
def vm_proxy_off; $proxy_on = false; end
def vm_proxy_route_tun(_ip); 'utun9'; end
def vm_proxy_https(_scratch, _host, _ip); 0; end
def system_ipv4(host); host == OWN_TUN_NAME ? [IPAddr.new(OWN_TUN_ANSWER)] : [IPAddr.new('198.19.128.1')]; end
def vm_dns_events(_dir, _name); []; end
def command(*args)
  if args[0] == '/sbin/ifconfig' && args[1] == 'bridge1'
    'bridge1: flags=8863 inet 192.168.127.242 netmask 0xfffffff0'
  elsif args[0] == '/sbin/ifconfig' && args[1] == 'utun4'
    'utun4: flags=8051 mtu 1200'
  else
    ''
  end
end
def own_tun_interface; $state == 'connected' ? 'utun4' : nil; end
def own_tun_dns(_dir, _opts); end
def own_tun_connected(_dir, connects: 1); $connected_count = connects; 'utun4'; end
def own_tun_events(dir, name)
  if name == 'tunnel-dropped' && File.file?(File.join(dir, 'drop-tunnel'))
    [{{ 'event' => name }}]
  elsif name == 'approval-pending' && File.file?(File.join(dir, 'hold-approval'))
    [{{ 'event' => name }}]
  elsif name == 'session-timeout' && File.file?(File.join(dir, 'session-timeout'))
    $login_count += 1
    $connected_count += 1
    [{{ 'event' => name }}]
  elsif name == 'login-complete'
    Array.new($login_count) {{ {{ 'event' => name }} }}
  elsif name == 'connected'
    Array.new($connected_count) {{ {{ 'event' => name }} }}
  elsif name == 'dns'
    Array.new($dns_count || 0) {{ {{ 'event' => 'dns', 'name' => OWN_TUN_NAME }} }}
  else
    []
  end
end
def connected_counts(dir)
  {{ 'login-complete' => $login_count, 'connected' => $connected_count }}
end
def connected_state; $state; end
def connected_wait_for_hold; end
def connected_again(_session, _before); $connected_count += 1; 1.25; end
def connected_settled(_session, seconds: 45); $dns_count = ($dns_count || 0) + 1; 0.4; end
def chaos_tunnel_web_ok?(_session); true; end
def chaos_disconnect_within_limit(_session, _id, _seq, dns_down: false)
  $state = 'disconnected'
  $holding = false
  {{ ok: true, command_ok: true, restored: true, seconds: 0.42 }}
end
def Open3.capture3(*cmd)
  if cmd.first == '/usr/sbin/netstat'
    return ["Destination Gateway Flags Netif\n192.168.127 link#6 UCS en0\n", '', Struct.new(:success?).new(true)]
  end
  ['', '', Struct.new(:success?).new(true)]
end
def connected_timed_capture(*args, limit:)
  if args.include?('https://www.gstatic.com/large')
    {{ ok: true, exit: 0, seconds: 0.05, out: 'A' * 8218 }}
  else
    {{ ok: true, exit: 0, seconds: 0.02, out: JSON.generate(cli_json('status')) }}
  end
end
def connected_case(_scratch, id, before_connect: nil, during_login: nil)
  raise 'ENV-04 must enter connected_case before second-interface fault' if id == 'ENV-04' && $active_faults.include?('second-interface')
  dir = File.join({tmp!r}, 'cstp-' + id)
  FileUtils.mkdir_p(dir)
  $state = 'connected'
  $holding = false
  $login_count = 1
  $connected_count = 1
  opts = {{ 'client_cert_expires_epoch' => (Time.now.to_f - 1.0), 'physical_dns' => dir }}
  session = SessionStub.new(id: id, directory: dir, options: opts, address: '203.0.113.1')
  before_connect&.call(session)
  $events << 'approval-pending' if File.exist?(File.join(dir, 'hold-approval'))
  during_login&.call(session)
  res = yield(session)
  raise "connected_case block for #{{id}} must return Hash, got #{{res.class}}" unless res.is_a?(Hash)
  res
end
def connected_without_leaks(_session)
  observed = yield
  raise "connected_without_leaks block must return Hash, got #{{observed.class}}" unless observed.is_a?(Hash)
  observed.merge(capture: {{ 'gateway_ping_packets' => 2 }})
end
def cli(*args)
  case args
  when ['connect']
    $state = $active_faults.any? {{ |f| %w[ipv6-only other-vpn].include?(f) }} ? 'reconnecting' : 'connected'
    $holding = $drop_on && $state != 'connected'
  when ['disconnect']
    $state = 'disconnected'
    $holding = false
  when ['drop-protection', 'on'] then $drop_on = true
  when ['drop-protection', 'off'] then $drop_on = false
  when ['egress', 'set', 'on'] then $egress_on = true
  when ['egress', 'set', 'off'] then $egress_on = false
  end
end
def cli_json(*args)
  case args.first
  when 'status'
    paused = $active_faults.any? {{ |f| %w[ipv6-only other-vpn].include?(f) }} && !$egress_on
    err = $current_case == 'TIME-04' ? '网关拒绝了客户端证书，请检查证书是否已过期或联系管理员更新' : nil
    hold = $holding || ($current_case == 'TIME-04')
    {{
      'connection' => {{ 'state' => $state }},
      'drop_protection' => {{ 'on' => $drop_on, 'holding' => hold }},
      'split' => {{ 'proxy_running' => ($proxy_on && !paused) }},
      'last_error' => err
    }}
  when 'logs'
    kw = $active_faults.include?('ipv6-only') ? 'IPv4 DNS' : '别的 VPN'
    lines = ["proxy only: paused (#{{kw}})"]
    if $egress_on && $active_faults.any? {{ |f| %w[ipv6-only other-vpn].include?(f) }}
      lines << "proxy only: engaged for exit protection (当前网络存在 #{{kw}} 限制，出口保护开着，网站暂时打不开)"
    end
    {{ 'result' => {{ 'lines' => lines }} }}
  when 'checkup'
    # Match ControlStatus.swift: CLI checkup returns id/passed/informational/warning only (no detail).
    items = []
    if $active_faults.include?('ipv6-only') && $egress_on
      items << {{ 'id' => 'proxy.dns', 'passed' => false, 'informational' => false, 'warning' => false }}
    elsif $active_faults.include?('other-vpn')
      items << {{ 'id' => 'connection.neighbors', 'passed' => false, 'informational' => false, 'warning' => true }}
      items << {{ 'id' => 'proxy.dns', 'passed' => false, 'informational' => false, 'warning' => false }} if $egress_on
    elsif $active_faults.include?('system-pac')
      $pac_checks += 1
      dead = $pac_checks > 1
      items << {{ 'id' => 'connection.neighbors', 'passed' => false, 'informational' => !dead, 'warning' => dead }}
    end
    {{ 'result' => {{ 'items' => items }} }}
  else
    {{}}
  end
end

File.write(File.join(lifecycle_case_dir('SOAK-01'), 'soak-config.json'), JSON.generate(cycles: 4))
File.write(File.join(lifecycle_case_dir('SOAK-02'), 'soak-config.json'), JSON.generate(cycles: 4))

cases = %w[ENV-01 ENV-02 ENV-03 ENV-04 ENV-05 ENV-06 ENV-07 ENV-08 ENV-10 ENV-11 TIME-01 TIME-02 TIME-03 TIME-04 TIME-05 SOAK-01 SOAK-02]
results = {{}}
cases.each do |cid|
  $current_case = cid
  $mono = 0.0
  $active_faults = []
  $events = []
  $proxy_on = false
  $drop_on = true
  $egress_on = false
  $state = 'disconnected'
  $holding = false
  $pac_checks = 0
  scratch = File.join({tmp!r}, 'scratch-' + cid)
  FileUtils.mkdir_p(scratch)
  res = send("case_#{{cid.downcase.tr('-', '_')}}".to_sym, scratch)
  raise "#{{cid}} left proxy_on=true" if $proxy_on
  raise "#{{cid}} left egress_on=true" if $egress_on
  raise "#{{cid}} left state=#{{$state}} instead of disconnected" unless $state == 'disconnected'
  raise "#{{cid}} did not return Hash" unless res.is_a?(Hash)
  results[cid] = {{ keys: res.keys.map(&:to_s).sort, proxy_clean: !$proxy_on, egress_clean: !$egress_on, disconnected: $state == 'disconnected' }}
end
puts JSON.generate(results)
"""
            proc = subprocess.run(["/usr/bin/ruby", "-e", harness], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            out = json.loads(proc.stdout)
            self.assertEqual(len(out), 17)
            for cid, info in out.items():
                self.assertTrue(info["proxy_clean"], f"{cid} left proxy on")


if __name__ == "__main__":
    unittest.main()
