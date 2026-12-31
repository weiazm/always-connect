"""Host orchestration for guarded protection checks in a disposable guest."""

from contextlib import ExitStack, contextmanager, suppress
import json
from pathlib import Path
import re
import subprocess
import sys
import time
import tomllib
import uuid

from lifecycle_cases import (
    APP_EXEC, FALLBACK_RESETTING, FALLBACK_VERIFIED, GuestCaseFailure, SUPPORT, _await_file,
    _fallback_clean, _fallback_events, _file_absent, _guest_result, _guest_time, _host,
    _launch, _open_panel, _require, _seed_hold_account, _wait_fallback_clean,
)


# This program is passed directly to the guest's system Ruby through its existing
# administrator connection. It never executes code from the guest output share.
# Only the vmtest child opens output paths. The root process reads fixed markers.
OWN_VAULT_CASES = frozenset(("DROP-11", "OWN-03", "OFF-01"))


def _registered_connected_own_tun_pattern():
    """Read registered OWN-TUN-* VM cases (other than 01/02) from cases.toml so new cases never slip out."""
    catalog = Path(__file__).resolve().parents[2] / "spec" / "vm-tests" / "cases.toml"
    cases = tomllib.loads(catalog.read_text(encoding="utf-8")).get("case", [])
    ids = sorted(
        case["id"] for case in cases
        if case.get("method") == "vm"
        and case.get("id", "").startswith("OWN-TUN-")
        and case["id"] not in {"OWN-TUN-01", "OWN-TUN-02"}
    )
    if not ids:
        raise RuntimeError(f"No connected OWN-TUN-* VM cases found in {catalog}")
    return "|".join(re.escape(case_id) for case_id in ids)


_OBSERVER = r'''
require 'etc'
require 'ipaddr'
require 'json'
require 'open3'
require 'socket'
require 'tempfile'
require 'time'
require 'timeout'

PF = '/sbin/pfctl'
ANCHOR = 'com.apple/300.AlwaysConnect'
JOB = 'system/com.alwaysconnect.app.helper'
DEADLINE = '/Library/Application Support/AlwaysConnect/network-fallback/pending/deadline.json'
TCPDUMP = '/usr/sbin/tcpdump'
IPCONFIG = '/usr/sbin/ipconfig'
TARGET = '192.0.2.29'
NEW_DNS = '192.0.2.53'
IPV6_PROBES = '2001:db8:ffff::/48'
OPENCONNECT = '/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect'
SUPPORT = '/Library/Application Support/AlwaysConnect'
HELPER_LOG = '/Library/Logs/AlwaysConnect/helper.log'
SYSTEM_TEARDOWN_ACK_MAX_GAP_MS = 20.0
APP = '/Applications/AlwaysConnect.app'
APP_ASIDE = '/private/var/root/alwaysconnect-vm-app-aside'
# Cases that start from a live tunnel (cases_connected.rb, cases_dns_tunnel.rb, cases_ui_flow.rb,
# cases_chaos.rb, cases_env.rb, cases_time.rb, cases_soak.rb).
CONNECTED = /\A(?:__CONNECTED_OWN_TUN__|DNS-0[7-9]|UI-0[2457]|CHAOS-01|ENV-(?:0[1-8]|1[01])|TIME-0[1-5]|SOAK-0[12]|EGR-(?:19|32)|PRX-41|SPD-03|LAN-03|SLP-03|ADD-02|MIG-0[5-7])\z/

def now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def read_command(*args)
  out, _, status = Open3.capture3({'LC_ALL' => 'C'}, *args, binmode: true)
  raise "#{File.basename(args.first)} failed" unless status.success?
  out
end

def wait_for(seconds, reason)
  deadline = now + seconds
  loop do
    result = yield
    return result if result
    raise reason if now >= deadline
    sleep 0.08
  end
end

def guard!(account, minimum)
  # The installer refuses an update while `alwaysconnect run` is at work, so
  # this case has no run around it. Its clone goes away whatever happens.
  return Time.now.to_i + 3600 if %w[OWN-TUN-18 MIG-06].include?(ARGV.fetch(0))

  boot = read_command('/usr/sbin/sysctl', '-n', 'kern.bootsessionuuid').strip
  File.open(DEADLINE, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |record|
    info = record.stat
    raise 'Invalid private fallback registration' unless info.file? && info.uid.zero? && info.nlink == 1 &&
                                                          (info.mode & 0o777) == 0o600 && info.size.between?(1, 512)
    lease = JSON.parse(record.read(513))
    raise 'No live fallback for this guest action' unless lease.fetch('uid') == account.uid &&
      lease.fetch('boot') == boot && lease.fetch('deadline') > Time.now.to_i + minimum
    lease.fetch('deadline')
  end
end

def answer(directory, name, account, evidence)
  writer = fork do
    Process.groups = [account.gid]
    Process::GID.change_privilege(account.gid)
    Process::UID.change_privilege(account.uid)
    path = File.join(directory, "#{name}.reply")
    flags = File::WRONLY | File::CREAT | File::EXCL | File::NOFOLLOW
    File.open("#{path}.partial", flags, 0o600) { |file| file.write(JSON.generate(evidence)) }
    File.rename("#{path}.partial", path)
    exit! 0
  end
  raise 'Could not publish observer evidence as vmtest' unless Process.wait2(writer).last.success?
end

def anchor
  rules = read_command(PF, '-a', ANCHOR, '-sr').lines.map(&:strip).reject(&:empty?)
  { rules: rules.size, block_rules: rules.count { |line| line.start_with?('block ') },
    fixture_network_allowed: rules.any? { |line| line.start_with?('pass ') &&
      line.match?(/\b203\.0\.113(?:\.0)?\/24\b/) } }
end

def anchor_snapshot
  rules = read_command(PF, '-a', ANCHOR, '-sr')
  tables = read_command(PF, '-a', ANCHOR, '-s', 'Tables').split
  entries = tables.sort.map do |table|
    raise 'Unexpected PF table name' unless table.match?(/\A[\w.-]+\z/)
    [table, read_command(PF, '-a', ANCHOR, '-t', table, '-T', 'show').lines.map(&:strip).sort]
  end
  require 'digest'
  { block_rules: rules.lines.count { |line| line.start_with?('block ') },
    digest: Digest::SHA256.hexdigest(JSON.generate([rules, entries])) }
end

def own_children
  read_command('/bin/ps', '-axo', 'pid=,ppid=,comm=').lines.map do |line|
    pid, parent, executable = line.strip.split(/\s+/, 3)
    [Integer(pid, 10), Integer(parent, 10)] if executable == OPENCONNECT
  end.compact
end

def kill_openconnect(account)
  guard!(account, 10)
  processes = own_children
  pid, parent = processes.first
  raise 'Expected exactly one live child of the guest background service' unless processes.size == 1 && parent == helper_pid
  read_command('/bin/kill', '-9', pid.to_s)
  killed_at = now
  wait_for(2, 'The killed OpenConnect was not reaped') do
    { signal: 9, pid: pid, killed_at: killed_at } unless own_children.any? { |child, _| child == pid }
  end
end

# A public-looking IPv6 network on en0. The neighbour entry stands in for a
# router, so packets really leave the card; nothing behind it forwards them.
def ipv6_network(interface, present)
  route = %w[/sbin/route -n]
  router = "fe80::1%#{interface}"
  if present
    read_command('/sbin/ifconfig', interface, 'inet6', '2001:db8:5::2', 'prefixlen', '64', 'alias')
    read_command('/usr/sbin/ndp', '-s', router, '02:00:5e:00:53:01')
    read_command(*route, 'add', '-inet6', 'default', router)
  else
    system(*route, 'delete', '-inet6', 'default', router, out: File::NULL, err: File::NULL)
    system(*route, 'delete', '-inet6', 'default', '-ifscope', interface, out: File::NULL, err: File::NULL)
    system(*route, 'delete', '-inet6', 'default', out: File::NULL, err: File::NULL)
    system(*route, 'delete', '-inet6', '2001:db8:5::/64', out: File::NULL, err: File::NULL)
    system(*route, 'delete', '-inet6', '2001:db8:5::2', out: File::NULL, err: File::NULL)
    system(*route, 'delete', '-inet6', router, out: File::NULL, err: File::NULL)
    system('/usr/sbin/ndp', '-d', router, out: File::NULL, err: File::NULL)
    system('/sbin/ifconfig', interface, 'inet6', '2001:db8:5::2', '-alias', out: File::NULL, err: File::NULL)
  end
end

# Proves the capture and the route: the same probe is visible while direct.
def ipv6_control(route)
  _, status = Timeout.timeout(12) do
    Open3.capture2e({'LC_ALL' => 'C'}, TCPDUMP, '--immediate-mode', '-n', '-c', '1', '-i', route.fetch(:interface),
                    "ip6 and dst net #{IPV6_PROBES}")
  end
  { ipv6_probe_seen: status.success? }
end

def helper_pid
  text = read_command('/bin/launchctl', 'print', JOB)
  Integer(text[/^\s+pid = ([1-9]\d*)$/, 1] || '0', 10)
end

def app_pid
  out = read_command('/bin/ps', '-axo', 'pid=,comm=')
  line = out.lines.find { |row| row.strip.end_with?('/AlwaysConnect.app/Contents/MacOS/AlwaysConnect') }
  line ? Integer(line.strip.split(/\s+/, 2).first, 10) : 0
rescue StandardError
  0
end

def sample_process(pid)
  return 'not running' unless pid && pid > 1

  out, status = Timeout.timeout(10) do
    Open3.capture2e({'LC_ALL' => 'C'}, '/usr/bin/sample', pid.to_s, '1', '-mayDie')
  end
  lines = out.scrub.lines.map(&:rstrip)
  idx = lines.index { |line| line.start_with?('Call graph:') }
  kept = idx ? lines[idx, 120] : lines.first(80)
  text = kept.join("\n")
  text = text[0, 14_000] if text.bytesize > 14_000
  status.success? ? text : "sample exit=#{status.exitstatus}\n#{text}"
rescue StandardError => err
  "sample error: #{err.class}: #{err.message}"
end

def running_child_processes(hpid, apid)
  rows = read_command('/bin/ps', '-axo', 'pid=,ppid=,stat=,etime=,comm=,args=').lines.map do |line|
    parts = line.strip.split(/\s+/, 6)
    next if parts.size < 5

    { pid: parts[0].to_i, ppid: parts[1].to_i, stat: parts[2], etime: parts[3],
      comm: parts[4], args: parts[5] || parts[4] }
  end.compact
  roots = [hpid, apid].select { |pid| pid && pid > 1 }
  watched = roots.dup
  changed = true
  while changed
    changed = false
    rows.each do |row|
      if watched.include?(row[:ppid]) && !watched.include?(row[:pid])
        watched << row[:pid]
        changed = true
      end
    end
  end
  interesting = /\b(?:pfctl|route|scutil|netstat|openconnect|sing-box|dscacheutil|networksetup|alwaysconnect|AlwaysConnect)\b/i
  rows.select { |row| watched.include?(row[:pid]) || interesting.match?(row[:comm]) || interesting.match?(row[:args]) }
      .first(60)
      .map { |row| "#{row[:pid]} ppid=#{row[:ppid]} #{row[:stat]} #{row[:etime]} #{row[:args][0, 180]}" }
rescue StandardError => err
  ["ps error: #{err.class}: #{err.message}"]
end

def restart_helper(account, require_block: true)
  guard!(account, 40)
  raise 'The guard no longer had block rules before SIGKILL' if require_block && !anchor.fetch(:block_rules).positive?
  previous = helper_pid
  if previous <= 1
    raise 'No live background service to kill' if require_block
    return { idle: true, pid_changed: false }
  end
  read_command('/bin/kill', '-9', previous.to_s)
  wait_for(30, 'launchd did not replace the killed background service') do
    current = helper_pid
    if require_block
      { pid_changed: true, signal: 9 } if current > 1 && current != previous
    elsif current != previous
      { pid_changed: current > 1, exited: current <= 1, signal: 9 }
    end
  end
end

# DROP-08: in root's private directory nobody can open the App, neither the
# background service nor anyone in the user's session. The fallback of the
# guarded run has to be due after the case's 150-second limit.
def take_app_away(account)
  due = guard!(account, 160)
  raise 'The guest App is not where it was installed' unless File.directory?(APP) && !File.symlink?(APP)
  File.rename(APP, APP_ASIDE)
  { fallback_seconds_left: due - Time.now.to_i }
end

# Also runs when the observer exits, so a case that stopped half way still
# leaves the guest with its App.
def put_app_back
  File.rename(APP_ASIDE, APP) if File.directory?(APP_ASIDE)
  { app_installed: File.directory?(APP) }
end

def network
  route = read_command('/sbin/route', '-n', 'get', 'default')
  interface = route[/^\s*interface:\s*(en[0-9]+)\s*$/, 1]
  gateway = route[/^\s*gateway:\s*(\d+\.\d+\.\d+\.\d+)\s*$/, 1]
  raise 'Expected the guest NAT interface and gateway' unless interface && gateway
  flags = read_command('/sbin/ifconfig', interface)
  mac = flags[/^\s*ether\s+([0-9a-f:]{17})\s*$/i, 1]
  address, mask = flags.match(/^\s*inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-f]+)\b/i)&.captures
  raise 'Expected a guest Ethernet address and IPv4 subnet' unless mac && address && mask
  lan = IPAddr.new(address).mask(IPAddr.new(Integer(mask, 16), Socket::AF_INET).to_s)
  raise 'The NAT gateway is outside the guest private subnet' unless lan.private? && lan.include?(gateway)
  { interface: interface, gateway: gateway, mac: mac, lan: "#{lan}/#{lan.prefix}", address: address }
end

def restore_dhcp_service(account, route, expect_custom_dns: true)
  guard!(account, 40)
  raise 'The protection anchor is still active' unless anchor.fetch(:rules).zero?
  interface = route.fetch(:interface)
  tool = '/usr/sbin/networksetup'
  services = read_command(tool, '-listnetworkserviceorder').scan(
    /^\(\d+\) (.+)\n\(Hardware Port: .+, Device: #{Regexp.escape(interface)}\)$/).flatten
  raise 'Expected one configured guest NAT service' unless services.one?
  service = services.first
  dns = read_command(tool, '-getdnsservers', service).split
  if expect_custom_dns
    raise 'Expected the guest DNS fixture on the original address' unless dns == [route.fetch(:address)]
  end
  raise 'Expected the guest NAT service to be enabled' unless read_command(tool, '-getnetworkserviceenabled', service).strip == 'Enabled'

  begin
    read_command(tool, '-setnetworkserviceenabled', service, 'off')
  ensure
    read_command(tool, '-setnetworkserviceenabled', service, 'on')
  end
  wait_for(22, 'The configured DHCP service did not restore its address, route, and resolver') do
    current = begin
      network
    rescue RuntimeError
      nil
    end
    nameservers = read_command('/usr/sbin/scutil', '--dns').scan(/^\s*nameserver\[\d+\]\s*:\s*(\S+)\s*$/).flatten
    dns_ready = expect_custom_dns ? (dns - nameservers).empty? : !nameservers.empty?
    current && current.values_at(:interface, :gateway, :address) == route.values_at(:interface, :gateway, :address) && dns_ready
  end
  { original_dhcp_route: true, configured_resolver_active: true }
end

def dhcp_renew(account, route)
  guard!(account, 18)
  interface = route.fetch(:interface)
  read_command(IPCONFIG, 'set', interface, 'DHCP')
  wait_for(12, 'DHCP did not acknowledge a valid guest address') do
    address, _, ip_status = Open3.capture3(IPCONFIG, 'getifaddr', interface)
    packet, _, packet_status = Open3.capture3(IPCONFIG, 'getpacket', interface)
    if ip_status.success? && packet_status.success? && IPAddr.new(route.fetch(:lan)).include?(address.strip) &&
       packet.match?(/dhcp_message_type\s+\(uint8\):\s+ACK\b/)
      { dhcp_ack: true, address_in_lan: true }
    end
  end
end

def packet_count(pcap, expression = nil)
  args = [TCPDUMP, '-n', '-q', '-r', pcap]
  args << expression if expression
  read_command(*args).lines.size
end

def parse_pf_state_endpoint(token)
  if (m = token.match(/\A(\d+\.\d+\.\d+\.\d+)[:.](\d+)\z/))
    [m[1], m[2].to_i]
  elsif (m = token.match(/\A([0-9a-f:]+)\[(\d+)\]\z/i))
    [m[1].downcase, m[2].to_i]
  elsif (m = token.match(/\A([0-9a-f:]+)\.(\d+)\z/i))
    [m[1].downcase, m[2].to_i]
  else
    [token.downcase, nil]
  end
end

def parse_pf_states_text(text)
  rows = []
  text.to_s.each_line do |line|
    s = line.strip
    next if s.empty? || s.start_with?('[', 'age ', 'id:')
    fields = s.split
    next unless fields.size >= 6
    iface = fields[0]
    proto = fields[1].downcase
    level = fields[-1]
    endpoints = fields[2..-2].reject { |f| f == '->' || f == '<-' }.map { |ep| parse_pf_state_endpoint(ep) }
    rows << { iface: iface, proto: proto, endpoints: endpoints, level: level }
  end
  rows
end

def snapshot_pf_states
  out, _, status = Open3.capture3({'LC_ALL' => 'C'}, PF, '-s', 'states')
  rows = status.success? ? parse_pf_states_text(out) : []
  { ts: Time.now.to_f, ok: status.success?, rows: rows }
rescue StandardError
  { ts: Time.now.to_f, ok: false, rows: [] }
end

def snapshot_filter_state
  out, _, status = Open3.capture3({'LC_ALL' => 'C'}, '/usr/sbin/sysctl', '-n', 'net.filter_state')
  status.success? ? out.strip : nil
rescue StandardError
  nil
end

APPLE_SKYWALK_DAEMONS = %w[
  akd appleaccountd appstored apsd cloudd cloudtelemetryd FeatureAccessAg homed identityservice
  identityservicesd itunescloudd mobileassetd networkservicepr networkserviceproxy nsurlsessiond
  parsecd replicatord rtcreportingd searchpartyusera searchpartyuseragent softwareupdated syspolicyd
  trustd WeatherWidget
].freeze

def apple_system_process?(name)
  name.is_a?(String) && !name.empty? && !name.start_with?('kernel_task') &&
    (name.start_with?('com.apple.') || APPLE_SKYWALK_DAEMONS.include?(name))
end

def system_skywalk_teardown_packet?(row, pf_verified)
  return false unless pf_verified && row.is_a?(Hash) && !row[:unparsed]
  flags = row[:tcp_flags].to_s
  row[:proto] == 'tcp' && row[:payload_bytes] == 0 &&
    flags.match?(/\A[FR.]+\z/) && flags.match?(/[FR]/) &&
    !row[:pf_state_any_sample] && row[:skywalk_flow_match] && row[:skywalk_userspace] &&
    !row[:skywalk_processes].empty? && row[:skywalk_processes].all? { |p| apple_system_process?(p) }
end

def parse_helper_skywalk_residuals_text(text, min_epoch: nil, max_epoch: nil)
  latest = nil
  text.to_s.each_line do |line|
    m = line.match(
      /\A(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+\[skywalk\] pre-protection residuals\s+status=(\w+)\s+filter_before=(\w+)\s+user_apps=\[(.*?)\]\s+user_flows=(\d+)\s+sys_procs=(\d+)\s+sys_flows=(\d+)\s+unparsed=(\d+)\b/
    )
    next unless m
    ts = Time.iso8601(m[1]).to_f rescue nil
    next unless ts
    next if min_epoch && ts < min_epoch
    next if max_epoch && ts > max_epoch
    latest = {
      timestamp: m[1], status: m[2], filter_before: m[3],
      user_flows: m[5].to_i, sys_procs: m[6].to_i, sys_flows: m[7].to_i, unparsed: m[8].to_i
    }
  end
  latest
end

def snapshot_helper_skywalk_residuals(min_epoch: nil, max_epoch: nil)
  return nil unless File.file?(HELPER_LOG)
  size = File.size(HELPER_LOG)
  offset = size > 131_072 ? size - 131_072 : 0
  text = File.open(HELPER_LOG, 'rb') do |f|
    f.seek(offset) if offset.positive?
    f.read
  end
  parse_helper_skywalk_residuals_text(text.to_s.scrub, min_epoch: min_epoch, max_epoch: max_epoch)
rescue StandardError
  nil
end

def helper_system_skywalk_residuals?(record)
  record.is_a?(Hash) &&
    record[:status] == 'Detected' &&
    record[:sys_procs].to_i.positive? &&
    record[:sys_flows].to_i.positive? &&
    record[:unparsed].to_i.zero?
end

def partition_system_skywalk_teardowns(rows, pf_verified, helper_residuals: nil)
  direct_flags = rows.map { |r| system_skywalk_teardown_packet?(r, pf_verified) }
  fr_by_flow = Hash.new { |h, k| h[k] = [] }
  rows.each_with_index do |row, idx|
    next unless direct_flags[idx] && row[:_flow_key] && row[:_pkt_ts]
    fr_by_flow[row[:_flow_key]] << { ts: row[:_pkt_ts], flags: row[:tcp_flags] }
  end
  helper_ok = helper_system_skywalk_residuals?(helper_residuals)
  teardowns = []
  real_forbidden = []
  rows.each_with_index do |row, idx|
    clean = row.reject { |k, _| k == :_flow_key || k == :_pkt_ts }
    if direct_flags[idx]
      teardowns << clean.merge(teardown_kind: 'fin_rst')
      next
    end
    if pf_verified && helper_ok && !row[:unparsed] &&
       row[:proto] == 'tcp' && row[:payload_bytes] == 0 && row[:tcp_flags] == '.' &&
       !row[:pf_state_any_sample] && row[:skywalk_preexisting] &&
       row[:skywalk_flow_match] && row[:skywalk_userspace] &&
       !row[:skywalk_processes].empty? && row[:skywalk_processes].all? { |p| apple_system_process?(p) } &&
       row[:_flow_key] && row[:_pkt_ts]
      candidates = fr_by_flow[row[:_flow_key]].map do |fr|
        delta_ms = (fr[:ts] - row[:_pkt_ts]) * 1000.0
        (delta_ms >= 0.0 && delta_ms <= SYSTEM_TEARDOWN_ACK_MAX_GAP_MS) ? { delta_ms: delta_ms, flags: fr[:flags] } : nil
      end.compact
      nearest = candidates.min_by { |c| c[:delta_ms] }
      if nearest
        teardowns << clean.merge(
          teardown_kind: 'paired_ack',
          paired_teardown_flags: nearest[:flags],
          paired_teardown_delta_ms: nearest[:delta_ms].round(2)
        )
        next
      end
    end
    real_forbidden << clean
  end
  [teardowns, real_forbidden]
end

def parse_skywalk_flows_text(text)
  rows = []
  text.to_s.each_line do |line|
    fields = line.strip.split
    next unless fields.size >= 4 && fields[0].match?(/\A(?:tcp|udp|quic)[46]?\z/i)
    proto = fields[0].downcase.start_with?('tcp') ? 'tcp' : (fields[0].downcase.start_with?('quic') ? 'quic' : 'udp')
    local_ep = parse_pf_state_endpoint(fields[1])
    remote_ep = parse_pf_state_endpoint(fields[2])
    iface_idx = fields.index { |f| f.match?(/\A(?:en|utun|bridge|lo)\d+\z/) }
    iface = iface_idx ? fields[iface_idx] : 'unknown'
    fsw_port = (iface_idx && fields[iface_idx + 1]&.match?(/\A\d+\z/)) ? fields[iface_idx + 1].to_i : -1
    raw_proc = fields[-1].to_s
    proc_token = raw_proc.sub(/\.\d+(?:\([^)]*\))?\z/, '')
    userspace = fsw_port > 1 && !raw_proc.start_with?('kernel_task.')
    rows << { proto: proto, local: local_ep, remote: remote_ep, iface: iface, fsw_port: fsw_port, userspace: userspace, proc: proc_token }
  end
  rows
end

def snapshot_skywalk_flows
  out, _, status = Open3.capture3({'LC_ALL' => 'C'}, '/usr/sbin/skywalkctl', 'flow', '-n')
  rows = status.success? ? parse_skywalk_flows_text(out) : []
  { ts: Time.now.to_f, ok: status.success?, rows: rows }
rescue StandardError
  { ts: Time.now.to_f, ok: false, rows: [] }
end

def parse_netstat_tcp_text(text)
  rows = []
  text.to_s.each_line do |line|
    fields = line.strip.split
    next unless fields.size >= 6 && fields[0].start_with?('tcp')
    ipv6 = fields[0].include?('6')
    local_ep = split_tcpdump_endpoint(fields[3], ipv6)
    remote_ep = split_tcpdump_endpoint(fields[4], ipv6)
    proc_field = fields.find { |f| f.include?(':') && f.match?(/\A[A-Za-z0-9._-]+:\d+\z/) }
    proc_name = proc_field ? proc_field.split(':', 2).first : 'unknown'
    rows << { proto: 'tcp', local: local_ep, remote: remote_ep, state: fields[5], proc: proc_name }
  end
  rows
end

def snapshot_netstat_tcp
  out, _, status = Open3.capture3({'LC_ALL' => 'C'}, '/usr/sbin/netstat', '-anvp', 'tcp')
  rows = status.success? ? parse_netstat_tcp_text(out) : []
  { ts: Time.now.to_f, ok: status.success?, rows: rows }
rescue StandardError
  { ts: Time.now.to_f, ok: false, rows: [] }
end

def snapshot_tunnel_ips
  ips = ['198.18.200.2']
  out, _, status = Open3.capture3({'LC_ALL' => 'C'}, '/sbin/ifconfig')
  return ips unless status.success?
  current = nil
  out.each_line do |line|
    if (m = line.match(/\A([a-z0-9]+):/i))
      current = m[1]
    elsif current && current.start_with?('utun') && (m = line.match(/\A\s+inet (\d+\.\d+\.\d+\.\d+)\b/))
      ips << m[1]
    end
  end
  ips.uniq
rescue StandardError
  ips
end

def load_public_probe(directory)
  path = File.join(directory, 'cstp', 'options.json')
  return nil unless File.file?(path)
  val = JSON.parse(File.read(path))['public_probe']
  val.is_a?(String) && !val.empty? ? val : nil
rescue StandardError
  nil
end

def split_tcpdump_endpoint(token, ipv6)
  if ipv6
    if (m = token.match(/\A([0-9a-f:]+)\.(\d+)\z/i))
      [m[1].downcase, m[2].to_i]
    else
      [token.downcase, nil]
    end
  elsif (m = token.match(/\A(\d+\.\d+\.\d+\.\d+)\.(\d+)\z/))
    [m[1], m[2].to_i]
  else
    [token, nil]
  end
end

def classify_src_ip(ip, route, tunnel_ips)
  return 'physical' if ip == route[:address]
  return 'tunnel' if tunnel_ips.include?(ip)
  parsed = IPAddr.new(ip) rescue nil
  return 'other' unless parsed && parsed.ipv4?
  return 'proxy_synthetic' if IPAddr.new('198.19.128.0/17').include?(parsed)
  return 'bridge_private' if parsed.private?
  'other'
end

def classify_dst_ip(ip, public_probe)
  return 'public_probe' if public_probe && ip == public_probe
  return 'tunnel_origin' if ip == '198.18.200.20'
  parsed = IPAddr.new(ip) rescue nil
  return 'other' unless parsed
  return 'private_other' if parsed.private?
  'public_other'
end

def pf_row_matches_packet?(row, proto, src_ip, src_port, dst_ip, dst_port)
  return false unless row[:proto] == proto
  eps = row[:endpoints]
  return false unless eps.size >= 2
  src_match = eps.any? { |ip, port| ip == src_ip && (src_port.nil? || port == src_port) }
  dst_match = eps.any? { |ip, port| ip == dst_ip && (dst_port.nil? || port == dst_port) }
  src_match && dst_match
end

def classify_forbidden_lines(lines, route, context, limit: 20, include_flow_key: false)
  start_epoch = context[:start_epoch]
  public_probe = context[:public_probe]
  tunnel_ips = Array(context[:tunnel_ips])
  pf_samples = Array(context[:pf_samples])
  skywalk_samples = Array(context[:skywalk_samples])
  first_sw_rows = skywalk_samples.first ? Array(skywalk_samples.first[:rows]) : []
  netstat_samples = Array(context[:netstat_samples])
  first_ts = nil
  (limit ? lines.first(limit) : lines).map do |line|
    m = line.match(/\A(\d+(?:\.\d+)?)\s+(IP6?)\s+(\S+)\s+>\s+(\S+?):\s+(.*)\z/)
    next({ unparsed: true }) unless m
    pkt_ts = m[1].to_f
    first_ts ||= pkt_ts
    base_ts = start_epoch || first_ts
    ipv6 = m[2] == 'IP6'
    src_ip, src_port = split_tcpdump_endpoint(m[3], ipv6)
    dst_ip, dst_port = split_tcpdump_endpoint(m[4], ipv6)
    rest = m[5]
    flags = rest[/Flags \[([^\]]+)\]/, 1]
    proto = flags ? 'tcp' : (rest.include?('UDP') ? 'udp' : (rest.include?('ICMP') ? 'icmp' : (rest.start_with?('quic,') ? 'quic' : 'other')))
    payload = (m_len = rest.match(/\blength (\d+)\b/)) ? m_len[1].to_i : nil
    matched_samples = pf_samples.each_with_index.map do |sample, idx|
      hits = sample[:rows].select { |r| pf_row_matches_packet?(r, proto, src_ip, src_port, dst_ip, dst_port) }
      next if hits.empty?
      { idx: idx, delta_ms: ((sample[:ts] - pkt_ts) * 1000.0).round,
        ifaces: hits.map { |h| h[:iface] }.uniq.sort, levels: hits.map { |h| h[:level] }.uniq.sort }
    end.compact
    sw_hits = skywalk_samples.flat_map { |s| s[:rows] }.select do |r|
      (r[:proto] == proto || (proto == 'quic' && r[:proto] == 'quic')) &&
        r[:local] == [src_ip, src_port] && r[:remote] == [dst_ip, dst_port]
    end
    pre_sw_hits = first_sw_rows.select do |r|
      (r[:proto] == proto || (proto == 'quic' && r[:proto] == 'quic')) &&
        r[:local] == [src_ip, src_port] && r[:remote] == [dst_ip, dst_port]
    end
    ns_hits = netstat_samples.flat_map { |s| s[:rows] }.select do |r|
      r[:proto] == proto && r[:local] == [src_ip, src_port] && r[:remote] == [dst_ip, dst_port]
    end
    nearest = matched_samples.min_by { |s| s[:delta_ms].abs }
    row = {
      offset_ms: ((pkt_ts - base_ts) * 1000.0).round, ip_version: ipv6 ? 6 : 4, proto: proto,
      src_class: classify_src_ip(src_ip, route, tunnel_ips),
      dst_is_public_probe: public_probe ? (dst_ip == public_probe) : nil,
      dst_class: classify_dst_ip(dst_ip, public_probe), dst_port: dst_port,
      tcp_flags: flags, payload_bytes: payload,
      pf_state_before_start: matched_samples.any? { |s| s[:idx] == 0 },
      pf_state_after_stop: !pf_samples.empty? && matched_samples.any? { |s| s[:idx] == pf_samples.size - 1 },
      pf_state_any_sample: !matched_samples.empty?,
      pf_state_matched_interfaces: matched_samples.flat_map { |s| s[:ifaces] }.uniq.sort,
      pf_state_matched_levels: matched_samples.flat_map { |s| s[:levels] }.uniq.sort,
      pf_state_nearest_delta_ms: nearest ? nearest[:delta_ms] : nil,
      skywalk_flow_match: !sw_hits.empty?, skywalk_preexisting: pre_sw_hits.any? { |h| h[:userspace] },
      skywalk_userspace: sw_hits.any? { |h| h[:userspace] },
      skywalk_fsw_ports: sw_hits.map { |h| h[:fsw_port] }.uniq.sort,
      skywalk_processes: sw_hits.map { |h| h[:proc] }.uniq.sort,
      skywalk_interfaces: sw_hits.map { |h| h[:iface] }.uniq.sort,
      netstat_socket_match: !ns_hits.empty?, netstat_processes: ns_hits.map { |h| h[:proc] }.uniq.sort
    }
    if include_flow_key
      row[:_flow_key] = [proto, src_ip, src_port, dst_ip, dst_port]
      row[:_pkt_ts] = pkt_ts
    end
    row
  end
end

def summarize_pf_samples(pf_samples)
  return nil if pf_samples.empty?
  count_by_iface = ->(rows) { rows.group_by { |r| r[:iface] }.transform_values(&:size) }
  rows_443 = pf_samples.flat_map { |s| s[:rows] }.select { |r| r[:endpoints].any? { |_, p| p == 443 } }
  {
    samples: pf_samples.size,
    start_total: pf_samples.first[:rows].size,
    start_by_iface: count_by_iface.call(pf_samples.first[:rows]),
    stop_total: pf_samples.last[:rows].size,
    stop_by_iface: count_by_iface.call(pf_samples.last[:rows]),
    any_sample_has_443: !rows_443.empty?,
    any_sample_443_ifaces: rows_443.map { |r| r[:iface] }.uniq.sort
  }
end

def capture_evidence(pcap, route, capture_count, drops, duration, context = {})
  total = packet_count(pcap)
  raise 'The capture did not record the positive traffic control' unless total.positive? && total == capture_count

  dhcp = 'ip and udp src port 68 and udp dst port 67'
  lan = "ip and dst net #{route.fetch(:lan)} and not ((tcp or udp) and dst port 53)"
  gateway = "ip and dst host #{TARGET} and (tcp or udp) and dst port 443"
  # PF permits ICMPv6 on link-local multicast. Follow the next-header chain
  # so e.g. MLD's hop-by-hop header does not turn that traffic into a leak.
  multicast_icmp = 'ip6 protochain 58 and dst net ff02::/16'
  link = 'ip6 and dst net fe80::/10 and not ((tcp or udp) and dst port 53)'
  mdns = 'udp dst port 5353 and (dst host 224.0.0.251 or dst host ff02::fb)'
  dhcp6 = 'ip6 and udp src port 546 and udp dst port 547 and dst host ff02::1:2'
  allowed = ['arp', dhcp, lan, gateway, link, multicast_icmp, mdns, dhcp6].map { |rule| "(#{rule})" }.join(' or ')
  ping = "icmp and dst host #{route.fetch(:gateway)} and icmp[0] = 8"
  forbidden = "not (#{allowed})"
  count = packet_count(pcap, forbidden)
  evidence = { duration_seconds: duration.round(2), outbound_packets: total, forbidden_packets: count,
               system_teardown_packets: 0, system_teardown_ack_packets: 0,
               new_dns_packets: packet_count(pcap, "dst host #{NEW_DNS} and (udp or tcp) and dst port 53"),
               ipv6_probe_packets: packet_count(pcap, "ip6 and dst net #{IPV6_PROBES}"),
               multicast_icmpv6_with_extension: packet_count(pcap, "(#{multicast_icmp}) and not icmp6"),
               kernel_drops: drops.sum, dhcp_client_packets: packet_count(pcap, dhcp), gateway_ping_packets: packet_count(pcap, ping) }
  if count.positive?
    detail_lines = read_command(TCPDUMP, '-n', '-tt', '-r', pcap, forbidden).lines.map(&:strip)
    classified = classify_forbidden_lines(detail_lines, route, context, limit: nil, include_flow_key: true)
    pf_verified = Array(context[:pf_samples]).any? { |s| s[:ok] }
    teardowns, real_forbidden = partition_system_skywalk_teardowns(
      classified, pf_verified, helper_residuals: context[:helper_skywalk_residuals]
    )
    paired_acks = teardowns.select { |row| row[:teardown_kind] == 'paired_ack' }
    evidence[:system_teardown_packets] = teardowns.size
    evidence[:system_teardown_ack_packets] = paired_acks.size
    evidence[:system_teardown_details] = teardowns.first(20) unless teardowns.empty?
    evidence[:system_teardown_ack_details] = paired_acks.first(20) unless paired_acks.empty?
    evidence[:helper_skywalk_residuals] = context[:helper_skywalk_residuals] if context[:helper_skywalk_residuals]
    evidence[:forbidden_packets] = count - teardowns.size
    if evidence[:forbidden_packets].positive?
      filters = { ipv4: 'ip', ipv6: 'ip6', dns: '(tcp or udp) and dst port 53',
                  https_tcp: 'tcp and dst port 443', other_udp: 'udp and not dst port 53', icmp: 'icmp or icmp6' }
      https_ipv4 = 'ip and tcp and dst port 443'
      filters.merge!(
        https_ipv4_syn: "#{https_ipv4} and tcp[tcpflags] & tcp-syn != 0",
        https_ipv4_rst: "#{https_ipv4} and tcp[tcpflags] & tcp-rst != 0",
        https_ipv4_payload: "#{https_ipv4} and ip[2:2] > ((ip[0] & 15) << 2) + ((tcp[12] & 240) >> 2)"
      )
      evidence[:forbidden_counts] = filters.transform_values { |expr| packet_count(pcap, "#{forbidden} and (#{expr})") }
      evidence[:forbidden_details] = real_forbidden.first(20)
    end
    pf_summary = summarize_pf_samples(Array(context[:pf_samples]))
    evidence[:pf_states_summary] = pf_summary if pf_summary
    sw_samples = Array(context[:skywalk_samples])
    unless sw_samples.empty?
      all_sw = sw_samples.flat_map { |s| s[:rows] }
      evidence[:skywalk_summary] = {
        filter_state_start: context[:filter_state_start], filter_state_stop: context[:filter_state_stop],
        start_flows: sw_samples.first[:rows].size, stop_flows: sw_samples.last[:rows].size,
        en0_443_processes: all_sw.select { |r| r[:iface] == route[:interface] && r[:remote][1] == 443 }.map { |r| r[:proc] }.uniq.sort
      }
    end
  end
  evidence
end

def capture_packets(directory, account, route, case_id, stop_requested)
  fixed_window = %w[DROP-02 DROP-05].include?(case_id)
  limit = if CONNECTED.match?(case_id)
            150
          else
            case_id == 'DROP-06' ? 65 : 40
          end
  guard!(account, limit + 8)
  outgoing = "ether src #{route.fetch(:mac)} and (ip or ip6 or arp)"
  # -U only flushes the output file. Deliver packets as they arrive for
  # the short capture that stops immediately after the final control ping.
  mode = fixed_window ? [] : ['--immediate-mode']
  public_probe = load_public_probe(directory)
  tunnel_ips = snapshot_tunnel_ips
  pf_samples = []
  skywalk_samples = []
  netstat_samples = []
  filter_state_start = nil
  filter_state_stop = nil
  Open3.popen3({'LC_ALL' => 'C'}, TCPDUMP, *mode, '-n', '-U', '-s', '128', '-i', route.fetch(:interface),
               '-w', '-', outgoing) do |input, output, errors, reader|
    input.close
    output.binmode
    packets = Thread.new { output.read(1_048_577) }
    begin
      wait_for(5, 'tcpdump did not report listening on the NAT interface') do
        IO.select([errors], nil, nil, 0) && errors.gets.to_s.start_with?("tcpdump: listening on #{route.fetch(:interface)},")
      end
      begin_at = now
      start_epoch = Time.now.to_f
      filter_state_start = snapshot_filter_state
      pf_samples << snapshot_pf_states
      skywalk_samples << snapshot_skywalk_flows
      netstat_samples << snapshot_netstat_tcp
      last_pf_sample = begin_at
      answer(directory, 'capture-start', account, { capture_started: true, gateway: route.fetch(:gateway) })
      until fixed_window ? now - begin_at >= 30 : File.file?(File.join(directory, 'capture-stop.request'))
        raise 'The capture exceeded its time or packet bound' if now - begin_at >= limit || !reader.alive? || !packets.alive?
        raise 'The test stopped before capture finished' if stop_requested.call
        if now - last_pf_sample >= 1.0 && pf_samples.size < 40
          pf_samples << snapshot_pf_states
          skywalk_samples << snapshot_skywalk_flows
          netstat_samples << snapshot_netstat_tcp
          tunnel_ips = (tunnel_ips | snapshot_tunnel_ips)
          last_pf_sample = now
        end
        sleep 0.05
      end
      filter_state_stop = snapshot_filter_state
      pf_samples << snapshot_pf_states
      skywalk_samples << snapshot_skywalk_flows
      netstat_samples << snapshot_netstat_tcp
      tunnel_ips = (tunnel_ips | snapshot_tunnel_ips)
      duration = now - begin_at
    ensure
      Process.kill('INT', reader.pid) if reader.alive?
      unless reader.join(4)
        Process.kill('KILL', reader.pid) if reader.alive?
        reader.join
        raise 'tcpdump did not exit after capture'
      end
    end
    pcap = packets.value
    stats = errors.read
    captured = stats[/^([0-9]+) packets? captured$/, 1]
    drops = stats.scan(/^([0-9]+) packets? dropped by /).flatten.map(&:to_i)
    raise 'tcpdump lost packets, failed, or exceeded its data bound' unless reader.value.success? &&
      captured && !drops.empty? && drops.all?(&:zero?) && pcap && pcap.bytesize <= 1_048_576
    # Apple's tcpdump requires a seekable capture source for offline filters.
    # Use an exclusive, private temporary file and share only verdict counts.
    Tempfile.create(['alwaysconnect-protection-', '.pcap'], '/private/var/root') do |capture|
      capture.binmode
      capture.write(pcap)
      capture.flush
      helper_skywalk_residuals = snapshot_helper_skywalk_residuals(
        min_epoch: start_epoch - 300, max_epoch: Time.now.to_f + 5
      )
      context = { start_epoch: start_epoch, public_probe: public_probe,
                  tunnel_ips: tunnel_ips, pf_samples: pf_samples,
                  skywalk_samples: skywalk_samples, netstat_samples: netstat_samples,
                  filter_state_start: filter_state_start, filter_state_stop: filter_state_stop,
                  helper_skywalk_residuals: helper_skywalk_residuals }
      evidence = capture_evidence(capture.path, route, captured.to_i, drops, duration, context)
      answer(directory, 'capture-result', account, evidence)
    end
  end
end

def capture_dns_probe(directory, account, route, index, stop_requested)
  guard!(account, 15)
  dns_filter = "ip and dst host #{NEW_DNS} and (udp or tcp) and dst port 53"
  ping_filter = "icmp and dst host #{route.fetch(:gateway)} and icmp[0] = 8"
  outgoing = "ether src #{route.fetch(:mac)} and ((#{dns_filter}) or (#{ping_filter}))"
  Open3.popen3({'LC_ALL' => 'C'}, TCPDUMP, '--immediate-mode', '-n', '-U', '-s', '128',
               '-i', route.fetch(:interface), '-w', '-', outgoing) do |input, output, errors, reader|
    input.close
    output.binmode
    packets = Thread.new { output.read(1_048_577) }
    begin
      wait_for(5, 'tcpdump did not report listening on the NAT interface') do
        IO.select([errors], nil, nil, 0) && errors.gets.to_s.start_with?("tcpdump: listening on #{route.fetch(:interface)},")
      end
      begin_at = now
      answer(directory, "dns-capture-start-#{index}", account,
             { capture_started: true, gateway: route.fetch(:gateway),
               interface: route.fetch(:interface), dns_target: NEW_DNS })
      stop_req = File.join(directory, "dns-capture-stop-#{index}.request")
      until File.file?(stop_req)
        raise 'The DNS capture exceeded its time or packet bound' if now - begin_at >= 20 || !reader.alive? || !packets.alive?
        raise 'The test stopped before DNS capture finished' if stop_requested.call
        sleep 0.05
      end
      duration = now - begin_at
    ensure
      Process.kill('INT', reader.pid) if reader.alive?
      unless reader.join(4)
        Process.kill('KILL', reader.pid) if reader.alive?
        reader.join
        raise 'tcpdump did not exit after DNS capture'
      end
    end
    pcap = packets.value
    stats = errors.read
    captured = stats[/^([0-9]+) packets? captured$/, 1]
    drops = stats.scan(/^([0-9]+) packets? dropped by /).flatten.map(&:to_i)
    raise 'tcpdump lost packets, failed, or exceeded its data bound' unless reader.value.success? &&
      captured && !drops.empty? && drops.all?(&:zero?) && pcap && pcap.bytesize <= 1_048_576
    Tempfile.create(['alwaysconnect-dns-probe-', '.pcap'], '/private/var/root') do |capture|
      capture.binmode
      capture.write(pcap)
      capture.flush
      total = packet_count(capture.path)
      raise 'The DNS capture packet count disagreed with tcpdump' unless total == captured.to_i
      answer(directory, "dns-capture-result-#{index}", account, {
        duration_seconds: duration.round(2),
        outbound_packets: total,
        dns_packets: packet_count(capture.path, dns_filter),
        gateway_ping_packets: packet_count(capture.path, ping_filter),
        kernel_drops: drops.sum
      })
    end
  end
end

def fallback_link_down(account, directory)
  ready = File.join(directory, 'fallback-abandoned')
  wait_for(14, 'The guarded 60-second run did not leave a registration') { File.file?(ready) }
  deadline = guard!(account, 35)
  raise 'Expected the 60-second fallback registration' unless (deadline - Time.now.to_f).between?(40, 61)
  route = network
  interface = route.fetch(:interface)
  up = -> { read_command('/sbin/ifconfig', '-l', '-u').split.grep(/\Aen[0-9]+\z/) }
  interfaces = up.call
  raise 'The verified NAT interface is not up' unless interfaces.include?(interface)
  wait_for(61, 'The fallback deadline did not approach') { Time.now.to_f >= deadline - 10 }
  raise 'The guest fallback registration changed' unless guard!(account, 8) == deadline
  seconds_to_expiry = deadline - Time.now.to_f
  raise 'The link fault missed the fallback deadline window' unless seconds_to_expiry.between?(9, 10)
  changed = []
  begin
    interfaces.sort_by { |device| device == interface ? 1 : 0 }.each do |device|
      changed << device
      read_command('/sbin/ifconfig', device, 'down')
    end
    raise 'A guest Ethernet interface stayed up' unless up.call.empty?
    link_down_at = now
    wait_for(41, 'The 40-second link fault did not elapse') { now >= link_down_at + 40 }
    link_down_seconds = now - link_down_at
    raise 'The guest link returned before the fault was released' unless up.call.empty?
  ensure
    # Roll back all mutation attempts even if restoring one adapter fails.
    failed = changed.reverse.reject { |device| system('/sbin/ifconfig', device, 'up', out: File::NULL, err: File::NULL) }
    read_command(IPCONFIG, 'set', interface, 'DHCP')
    raise 'Could not restore every guest interface' unless failed.empty?
  end
  wait_for(24, 'The guest interface did not regain its route and address') do
    address, _, ip_status = Open3.capture3(IPCONFIG, 'getifaddr', interface)
    current, _, route_status = Open3.capture3('/sbin/route', '-n', 'get', 'default')
    ip_status.success? && IPAddr.new(route.fetch(:lan)).include?(address.strip) && (interfaces - up.call).empty? &&
      route_status.success? && current.match?(/^\s*interface:\s*#{interface}\s*$/) &&
      current.match?(/^\s*gateway:\s*#{Regexp.escape(route.fetch(:gateway))}\s*$/)
  end
  { fallback_deadline: deadline, seconds_to_expiry: seconds_to_expiry.round(3), link_down_seconds: link_down_seconds.round(3),
    address_restored: true }
end

case_id = ARGV.fetch(0)
guest_stop = ARGV[1]
raise 'Invalid guest stop path' if guest_stop && !guest_stop.match?(/\A\/private\/var\/root\/alwaysconnect-observer-[0-9a-f]{12}\.stop\z/)
raise 'Expected a registered protection case' unless %w[
  DROP-01 DROP-02 DROP-03 DROP-04 DROP-05 DROP-06 DROP-07 DROP-08 DROP-09 DROP-10 DROP-11 DROP-16
  DIAG-06 OWN-03 OFF-01 FB-06
].include?(case_id) || CONNECTED.match?(case_id)
account = Etc.getpwnam('vmtest')
raise 'Expected the dedicated guest sudo identity' unless Process.euid.zero? && account.uid.positive? &&
  ENV['SUDO_USER'] == account.name && ENV['SUDO_UID'] == account.uid.to_s &&
  read_command('/usr/sbin/sysctl', '-n', 'kern.hv_vmm_present').strip == '1'
marker = File.join(account.dir, '.alwaysconnect-test-guest')
File.open(marker, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
  stat = file.stat
  raise 'Missing the private guest marker' unless stat.file? && stat.uid == account.uid && stat.nlink == 1 &&
    (stat.mode & 0o777) == 0o600 && file.read(40) == "alwaysconnect-test-guest\n"
end
directory = File.join('/Volumes/My Shared Files/output', case_id)
seen = {}
worker = nil
# Once a tunnel is up it owns the default route, so find en0 before that.
route = CONNECTED.match?(case_id) ? network : nil
Signal.trap('HUP', 'IGNORE')
answer(directory, 'observer', account, { ready: true })
if case_id == 'FB-06'
  begin
    answer(directory, 'fallback-link', account, fallback_link_down(account, directory))
  rescue StandardError => error
    answer(directory, 'fallback-link', account, { error: error.message })
  end
end
def soak_process_metrics(pid)
  return { pid: nil, fds: nil, threads: nil, mem_mib: nil, idlew_per_s: nil } unless pid && pid > 1

  fds = begin
    out, _, st = Open3.capture3({'LC_ALL' => 'C'}, '/usr/sbin/lsof', '-n', '-P', '-p', pid.to_s)
    st.success? ? [out.lines.size - 1, 0].max : nil
  rescue StandardError
    nil
  end
  threads = begin
    out, _, st = Open3.capture3({'LC_ALL' => 'C'}, '/bin/ps', '-M', '-p', pid.to_s)
    st.success? ? [out.lines.size - 1, 0].max : nil
  rescue StandardError
    nil
  end
  mem_mib = begin
    out, _, st = Open3.capture3({'LC_ALL' => 'C'}, '/usr/bin/footprint', '--pid', pid.to_s)
    if st.success? && (m = out.match(/phys_footprint:\s*([\d.]+)\s*([KMGT]?B)/i))
      val = m[1].to_f
      case m[2].upcase
      when 'GB' then (val * 1024.0).round(2)
      when 'MB' then val.round(2)
      when 'KB' then (val / 1024.0).round(2)
      else (val / (1024.0 * 1024.0)).round(2)
      end
    else
      rss_out, _, rss_st = Open3.capture3({'LC_ALL' => 'C'}, '/bin/ps', '-o', 'rss=', '-p', pid.to_s)
      rss_st.success? && !rss_out.strip.empty? ? (rss_out.strip.to_f / 1024.0).round(2) : nil
    end
  rescue StandardError
    nil
  end
  idlew_per_s = begin
    out, _, st = Open3.capture3({'LC_ALL' => 'C'}, '/usr/bin/top', '-l', '2', '-s', '1', '-d',
                                '-pid', pid.to_s, '-stats', 'pid,idlew')
    if st.success?
      matches = out.scan(/^\s*#{pid}\s+(\d+)([+-])?\s*$/).map { |num, _| num.to_f }
      matches.last
    end
  rescue StandardError
    nil
  end
  { pid: pid, fds: fds, threads: threads, mem_mib: mem_mib, idlew_per_s: idlew_per_s }
end

def soak_helper_thread_sample(pid)
  return {} unless pid && pid > 1

  out, _, st = Open3.capture3({'LC_ALL' => 'C'}, '/usr/bin/sample', pid.to_s, '1', '-mayDie')
  return {} unless st.success?

  counts = Hash.new(0)
  out.each_line do |line|
    next unless (m = line.match(/^\s+\d+\s+Thread_\d+(?:[:\s]+(.*))?$/))

    raw = (m[1] || '').sub(/\s+\((?:serial|concurrent)\)\s*$/, '').strip
    name = raw.empty? ? 'unnamed' : raw
    counts[name] += 1
  end
  counts.sort_by { |k, v| [-v, k] }.to_h
rescue StandardError
  {}
end

def soak_metrics(account)
  hpid = begin
    helper_pid
  rescue StandardError
    0
  end
  apid = app_pid
  log_dirs = ['/Library/Logs/AlwaysConnect', File.join(account.dir, 'Library/Logs/AlwaysConnect')]
  log_bytes = log_dirs.sum do |dir|
    Dir.exist?(dir) ? Dir.children(dir).sum { |f| p = File.join(dir, f); File.file?(p) ? File.size(p) : 0 } : 0
  end
  pf_main = begin
    read_command(PF, '-a', ANCHOR, '-sr').lines.map(&:strip).reject(&:empty?).size
  rescue StandardError
    0
  end
  pf_proxy = begin
    read_command(PF, '-a', 'com.apple/301.AlwaysConnectProxy', '-sr').lines.map(&:strip).reject(&:empty?).size
  rescue StandardError
    0
  end
  leftover_routes = begin
    read_command('/usr/sbin/netstat', '-rn', '-f', 'inet').lines.map(&:strip).select do |line|
      cols = line.split
      next false if cols.size < 4
      dst, _gw, _flags, netif = cols[0], cols[1], cols[2], cols[3]
      dst.start_with?('198.18.', '198.19.') || netif.start_with?('utun')
    end
  rescue StandardError
    []
  end
  leftover_utuns = begin
    read_command('/sbin/ifconfig', '-l').split.grep(/\Autun\d+\z/)
  rescue StandardError
    []
  end
  {
    helper: soak_process_metrics(hpid),
    helper_thread_names: soak_helper_thread_sample(hpid),
    app: soak_process_metrics(apid),
    log_total_mib: (log_bytes.to_f / (1024.0 * 1024.0)).round(3),
    pf_rules_total: pf_main + pf_proxy,
    leftover_routes: leftover_routes,
    leftover_utuns: leftover_utuns
  }
end

at_exit do
  begin
    File.unlink(guest_stop) if guest_stop && File.file?(guest_stop)
  rescue StandardError
    nil
  end
  put_app_back
end
stop_requested = -> { (guest_stop && File.file?(guest_stop)) || File.file?(File.join(directory, 'observer-stop')) }
observer_limit = case case_id
                 when 'SOAK-02' then 3600
                 when 'SOAK-01' then 600
                 when 'ENV-10' then 490
                 when 'CHAOS-01' then 490
                 else 300
                 end
wait_for(observer_limit, 'The guest observer exceeded its deadline') do
  break if stop_requested.call

  Dir.children(directory).grep(/\.request\z/).sort.each do |file|
    name = file.delete_suffix('.request')
    next if seen[name]
    seen[name] = true
    begin
      case name
      when /\A(?:held|after|sample|released|overlap-sample)-[0-9]{1,3}\z/
        guard!(account, 2)
        status = if name.start_with?('released-')
          wait_for(5, 'The protection anchor did not clear') do
            sample = anchor
            sample if sample.fetch(:rules).zero?
          end
        else
          anchor
        end
        answer(directory, name, account, status)
      when /\Asoak-metrics-[a-z0-9_]+\z/
        raise 'Unexpected soak-metrics request' unless %w[SOAK-01 SOAK-02].include?(case_id)
        answer(directory, name, account, soak_metrics(account))
      when /\Arestart-helper(?:-[0-9]{1,2})?\z/
        raise 'Unexpected restart request' unless case_id == 'DROP-09' || CONNECTED.match?(case_id)
        answer(directory, name, account, restart_helper(account))
      when /\Arestart-helper-any(?:-[0-9]{1,2})?\z/
        raise 'Unexpected restart request' unless case_id == 'CHAOS-01'
        answer(directory, name, account, restart_helper(account, require_block: false))
      when /\Alogin-card-[0-9]{1,2}\z/
        raise 'Unexpected login rule request' unless case_id == 'OWN-TUN-25'
        guard!(account, 5)
        rules = read_command(PF, '-a', 'com.apple/300.AlwaysConnect', '-vsr')
        # Login gateway rule is no longer bound to one card (§135.1). Verify
        # gateway packets are passed (not blocked) and actually leave on the
        # second physical interface (bridge*).
        rule_card, gw_ip, gw_port, pass_pkts = rules.scan(
          /^pass out quick (?:on (\S+) )?inet proto tcp from any to (\S+) port = (\d+) no state\n\s*\[ Evaluations: \d+\s+Packets: (\d+)/
        ).first
        block_pkts = rules[/^block drop out quick all\n\s*\[ Evaluations: \d+\s+Packets: (\d+)/, 1].to_i
        second_if = read_command('/sbin/ifconfig', '-l').split.find { |iface| iface.match?(/\Abridge\d+\z/) }
        second_if_pkts = 0
        if second_if && gw_ip && gw_port
          Open3.popen3({'LC_ALL' => 'C'}, TCPDUMP, '-n', '-l', '-i', second_if, '-c', '3',
                       'tcp', 'and', 'dst', 'host', gw_ip, 'and', 'dst', 'port', gw_port) do |stdin, out, _err, wait|
            stdin.close
            deadline = now + 2.5
            while now < deadline
              ready = IO.select([out], nil, nil, [deadline - now, 0.2].min)
              if ready
                line = out.gets
                break unless line
                second_if_pkts += 1 if line.include?(gw_ip)
                break if second_if_pkts >= 3
              elsif !wait.alive?
                break
              end
            end
            Process.kill('TERM', wait.pid) if wait.alive? rescue nil
            wait.join(1)
            Process.kill('KILL', wait.pid) if wait.alive? rescue nil
          end
        end
        answer(directory, name, account, {
          interface: second_if,
          rule_interface: rule_card,
          packets: pass_pkts.to_i,
          second_interface_packets: second_if_pkts,
          block_packets: block_pkts,
          attempt: name[/\d+\z/].to_i
        })
      when 'login-destinations-only'
        raise 'Unexpected login destination check' unless case_id == 'OWN-TUN-28'
        guard!(account, 5)
        lines = read_command(PF, '-a', 'com.apple/300.AlwaysConnect', '-sr').lines.map(&:strip).reject(&:empty?)
        has_block_all = lines.include?('block drop out quick all')
        passes = lines.select { |line| line.start_with?('pass out ') }
        allowed = lambda do |line|
          line.include?(' on lo0 ') ||
            line.match?(/\bon utun\d+\b/) ||
            line.match?(/\bproto tcp from any to (?:192\.168|10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.0\.2\.)\S+ port = \d+\b/) ||
            line.match?(/\bfrom any to (?:192\.168|10\.|172\.(?:1[6-9]|2\d|3[01])\.)\S+\b/) ||
            line.include?('port = 68 to any port = 67') ||
            line.include?('port = 546 to ff02::1:2 port = 547') ||
            line.include?('to ff02::/16') ||
            line.include?('to fe80::/10') ||
            line.include?('224.0.0.251 port = 5353') ||
            line.include?('ff02::fb port = 5353')
        end
        unexpected = passes.reject(&allowed)
        answer(directory, name, account, { safe: has_block_all && unexpected.empty?, has_block_all: has_block_all,
                                           pass_rules: passes.size, unexpected: unexpected })
      when /\Asample-slow-status(?:-[0-9]{1,3})?\z/
        raise 'Unexpected slow status sample request' unless case_id == 'CHAOS-01'
        guard!(account, 15)
        hpid = begin
          helper_pid
        rescue StandardError
          0
        end
        apid = app_pid
        children = running_child_processes(hpid, apid)
        helper_thread = Thread.new { sample_process(hpid) }
        app_thread = Thread.new { sample_process(apid) }
        answer(directory, name, account, {
          helper_pid: hpid,
          app_pid: apid,
          helper_sample: helper_thread.value,
          app_sample: app_thread.value,
          child_processes: children
        })
      when /\Afreeze-helper-brief-[0-9]{1,2}\z/
        raise 'Unexpected brief freeze request' unless %w[CHAOS-01 OWN-TUN-33].include?(case_id)
        guard!(account, 20)
        frozen = helper_pid
        raise 'No live background service to freeze' unless frozen > 1
        read_command('/bin/kill', '-STOP', frozen.to_s)
        begin
          sleep 3
        ensure
          system('/bin/kill', '-CONT', frozen.to_s, err: File::NULL)
        end
        answer(directory, name, account, { frozen_seconds: 3, resumed: true, pid: frozen })
      when 'freeze-helper'
        raise 'Unexpected freeze request' unless %w[OWN-TUN-27 OWN-TUN-36].include?(case_id)
        guard!(account, 60)
        frozen = helper_pid
        raise 'No live background service to freeze' unless frozen > 1
        # Stopped, not killed: the connection stays up and nothing answers.
        read_command('/bin/kill', '-STOP', frozen.to_s)
        at_exit { system('/bin/kill', '-CONT', frozen.to_s, err: File::NULL) }
        answer(directory, name, account, { frozen: true })
      when 'take-app-away', 'put-app-back'
        raise 'Unexpected App bundle request' unless case_id == 'DROP-08'
        answer(directory, name, account, name == 'take-app-away' ? take_app_away(account) : put_app_back)
      when /\Aanchor-[0-9]\z/
        raise 'Unexpected anchor snapshot request' unless case_id == 'DIAG-06'
        guard!(account, 5)
        answer(directory, name, account, anchor_snapshot)
      when 'own-clean'
        raise 'Unexpected own connection inspection' unless %w[DROP-11 OWN-03].include?(case_id) || CONNECTED.match?(case_id)
        guard!(account, 5)
        journals = %w[route-ledger route-state direct-routes].select do |journal|
          File.symlink?(File.join(SUPPORT, journal)) || File.exist?(File.join(SUPPORT, journal))
        end
        answer(directory, name, account, { openconnect_processes: own_children.size, route_journals: journals })
      when /\Akill-openconnect-[1-3]\z/
        raise 'Unexpected OpenConnect kill request' unless case_id == 'OWN-03' || CONNECTED.match?(case_id)
        answer(directory, name, account, kill_openconnect(account))
      when 'restart-helper'
        raise 'Unexpected helper restart request' unless %w[OWN-TUN-35 OWN-TUN-37].include?(case_id)
        guard!(account, 15)
        before_pid = helper_pid
        read_command('/bin/launchctl', 'kickstart', '-k', JOB)
        after_pid = wait_for(10, 'The background service did not restart') do
          pid = helper_pid
          pid if pid && pid > 1 && pid != before_pid
        end
        answer(directory, name, account, { before_pid: before_pid, after_pid: after_pid })
      when 'capture-start'
        raise 'Unexpected capture request' unless worker.nil? &&
          (%w[DROP-02 DROP-05 DROP-06 DROP-07 DROP-16].include?(case_id) || CONNECTED.match?(case_id))
        route ||= network
        worker = Thread.new do
          capture_packets(directory, account, route, case_id, stop_requested)
        rescue StandardError => error
          answer(directory, File.file?(File.join(directory, 'capture-start.reply')) ? 'capture-result' : 'capture-start',
                 account, { error: error.message })
        end
      when /\Adns-capture-start-([0-2])\z/
        raise 'Unexpected DNS capture request' unless case_id == 'DROP-01'
        if worker
          raise 'Previous guest capture worker did not finish' unless worker.join(7)
          worker = nil
        end
        index = Regexp.last_match(1)
        route ||= network
        worker = Thread.new do
          capture_dns_probe(directory, account, route, index, stop_requested)
        rescue StandardError => error
          reply_name = File.file?(File.join(directory, "dns-capture-start-#{index}.reply")) ? "dns-capture-result-#{index}" : "dns-capture-start-#{index}"
          answer(directory, reply_name, account, { error: error.message })
        end
      when 'ipv6-up'
        raise 'Unexpected IPv6 request' unless CONNECTED.match?(case_id)
        guard!(account, 40)
        ipv6_network(route.fetch(:interface), true)
        answer(directory, name, account, { ipv6_network: true })
      when 'ipv6-control'
        raise 'Unexpected IPv6 request' unless CONNECTED.match?(case_id)
        answer(directory, name, account, ipv6_control(route))
      when 'renew-dhcp'
        raise 'Unexpected DHCP renewal request' unless case_id == 'DROP-02' && worker&.alive? && route
        answer(directory, name, account, dhcp_renew(account, route))
      when /\Arestore-dhcp-service(?:-[0-9]{1,2})?\z/
        allowed = (%w[DROP-05 DROP-06].include?(case_id) && File.file?(File.join(directory, 'capture-result.reply'))) ||
                  %w[OFF-01 CHAOS-01 OWN-TUN-35 OWN-TUN-37].include?(case_id) ||
                  (case_id == 'DROP-02' && File.file?(File.join(directory, 'renew-dhcp.reply')))
        target_route = route || (%w[OFF-01 CHAOS-01 OWN-TUN-35 OWN-TUN-37].include?(case_id) ? network : nil)
        raise 'Unexpected DHCP cleanup request' unless allowed && target_route && !worker&.alive?
        answer(directory, name, account, restore_dhcp_service(account, target_route, expect_custom_dns: case_id != 'DROP-02'))
      end
    rescue StandardError => error
      answer(directory, name, account, { error: error.message })
    end
  end
  false
end
ipv6_network(route.fetch(:interface), false) if seen['ipv6-up']
if worker && !worker.join(7)
  raise 'The guest capture worker did not stop'
end
answer(directory, 'observer-finished', account, { closed: true })
'''.replace("__CONNECTED_OWN_TUN__", _registered_connected_own_tun_pattern())


def _panel_caption(rows, holding):
    held = ("网络已拦截", "网络仍处暂停", "网络仍被暂停", "断线保护在拦截", "网络已暂停")
    direct = ("正在用本地网络上网", "未连接（直连网络）")
    text = "".join("".join(row["text"].split()) for row in rows)
    if holding:
        return next((caption for caption in held if caption in text), None)
    if any(caption in text for caption in held):
        return None
    return next((caption for caption in direct if caption in text), None)


@contextmanager
def root_observer(guest, output, case_id):
    """Run the case's guest-root half: firewall reads, the en0 capture and the kills."""
    host = _host()
    guest_stop = f"/private/var/root/alwaysconnect-observer-{uuid.uuid4().hex[:12]}.stop"
    proc = subprocess.Popen(
        guest.root_args("/usr/bin/ruby", "-e", _OBSERVER, case_id, guest_stop, dedicated=True),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    with suppress(BrokenPipeError, OSError):
        proc.stdin.write(host.password() + "\n")
        proc.stdin.close()
    try:
        def ready():
            if proc.poll() is not None:
                _, stderr = proc.communicate(timeout=2)
                detail = (stderr or "").strip().splitlines()[-1:]
                suffix = f": {detail[0][:160]}" if detail else f" (exit {proc.returncode})"
                raise RuntimeError(f"The guest root observer exited before the protection test started{suffix}")
            return (output / "observer.reply").is_file()

        host.await_condition(18, "The guest root observer did not start", ready)
        yield
    finally:
        (output / "observer-stop").touch()
        # Signal stop on guest-local APFS as well: host-created files on
        # VirtioFS can stay hidden behind the guest's negative dentry cache.
        with suppress(OSError, subprocess.SubprocessError):
            guest.root("/usr/bin/touch", guest_stop, timeout=6)
        primary = sys.exc_info()[0]
        stderr = ""
        timed_out = False
        try:
            _, stderr = proc.communicate(timeout=14)
        except subprocess.TimeoutExpired:
            timed_out = True
            with suppress(ProcessLookupError):
                proc.terminate()
            try:
                _, stderr = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                with suppress(ProcessLookupError):
                    proc.kill()
                with suppress(subprocess.TimeoutExpired):
                    _, stderr = proc.communicate(timeout=3)
        finished = (output / "observer-finished.reply").is_file()
        disconnected = not timed_out and proc.returncode == 255
        if primary is None and (timed_out or (proc.returncode != 0 and not (finished and disconnected))):
            lines = [line.strip() for line in (stderr or "").splitlines() if line.strip()]
            reason = "timeout" if timed_out else f"exit {proc.returncode}"
            if lines:
                reason = f"{reason}: {lines[-1][:160]}"
            raise RuntimeError(f"The guest root observer did not exit cleanly ({reason})")


def _run(guest, output, case_id):
    host = _host()
    _require(output.name == case_id, f"Expected the shared output directory for {case_id}")
    output.mkdir(parents=True, exist_ok=True)
    with ExitStack() as fixtures:
        phase = "DNS fixture setup"
        try:
            fixtures.enter_context(host.test_dns(guest, product_probe=True))
            phase = "fallback readiness"
            _require(_fallback_clean(guest), "The guest already has an active fallback")
            phase = "gateway cache check"
            _require(_file_absent(guest, f"{SUPPORT}/login-gateway-cache.json"),
                     "The synthetic guest has a trusted gateway cache")
            phase = "fixture account setup"
            if case_id in OWN_VAULT_CASES:
                account_key = "vm-fixture@account"
                # The App checks the vault's non-secret name index before
                # it attempts to read the credential payload.
                guest.graphical_call("/usr/bin/security", "add-generic-password", "-s", "com.alwaysconnect.app",
                                     "-a", "vault", "-w", json.dumps({account_key: "synthetic-vm-password"}),
                                     "-G", json.dumps([account_key]), "-T", APP_EXEC)
                fixtures.callback(
                    guest.graphical_call, "/bin/sh", "-c",
                    '/usr/bin/security delete-generic-password -s com.alwaysconnect.app -a vault >/dev/null 2>&1 || true',
                )
            elif case_id != "FB-06":
                _seed_hold_account(guest)
                fixtures.callback(
                    guest.graphical_call, "/bin/sh", "-c",
                    '/usr/bin/security delete-generic-password -s com.alwaysconnect.app -a vm-fixture@account >/dev/null 2>&1 || true',
                )
            if case_id in ("DROP-06", "DROP-07", "OFF-01") and _file_absent(
                    guest, "/private/var/root/alwaysconnect-vm-tests/faults.rb"):
                phase = "private fault worker setup"
                host.provision_fault_worker(guest)
            if case_id == "FB-06":
                phase = "fallback HTTPS baseline"
                host.probe_guest_https(guest, host.FALLBACK_PROBE_HOST, use_system_dns=True)
                since = _guest_time(guest, "+%Y-%m-%d %H:%M:%S")
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
            observed = {"setup_stage": phase, "error_type": type(error).__name__}
            if isinstance(error, subprocess.CalledProcessError):
                observed["exit"] = error.returncode
            elif isinstance(error, subprocess.TimeoutExpired):
                observed["timeout_seconds"] = error.timeout
            raise GuestCaseFailure(case_id, {"status": "blocked", "observed": observed,
                                             "notes": f"Protection preflight failed at {phase}"}) from error
        with root_observer(guest, output, case_id):
            _launch(guest, output, case_id)
            if case_id in OWN_VAULT_CASES:
                host.wait_for_guest_case(guest, case_id, output / "exit-code")
            panel = {}
            if case_id == "DROP-09":
                _await_file(output, "panel-ready", 115)
                read_panel = _open_panel(guest)
                from quality_ui_cases import GuestUI
                ui = GuestUI(guest)
                caption = host.await_condition(10, "The panel did not show the hold the new service took over",
                                               lambda: _panel_caption(ui.panel_rows() or read_panel(), holding=True))
                panel = {"panel_caption": caption}
                (output / "panel-verified").touch()
            try:
                observed = _guest_result(output, 270 if case_id == "DROP-08" else 180)
            finally:
                if case_id in ("DROP-05", "DROP-06", "OFF-01", "FB-06"):
                    guest.connect(same_boot=True)
                if case_id in ("DROP-05", "DROP-06", "OFF-01"):
                    host.ensure_test_dns_active(guest)
            if case_id == "FB-06":
                observed.update(_fb_06_verdict(guest, output, since, observed))
            host.await_condition(5, "The guarded guest run left a fallback registration", lambda: _fallback_clean(guest))
            return {**observed, **panel}


def case_drop_01(guest, output):
    return _run(guest, output, "DROP-01")


def case_drop_02(guest, output):
    return _run(guest, output, "DROP-02")


def case_drop_03(guest, output):
    return _run(guest, output, "DROP-03")


def case_drop_05(guest, output):
    if _file_absent(guest, "/private/var/root/alwaysconnect-vm-tests/faults.rb"):
        _host().provision_fault_worker(guest)
    return _run(guest, output, "DROP-05")


def case_drop_06(guest, output):
    return _run(guest, output, "DROP-06")


def case_drop_07(guest, output):
    return _run(guest, output, "DROP-07")


def case_drop_08(guest, output):
    return _run(guest, output, "DROP-08")


def case_drop_09(guest, output):
    return _run(guest, output, "DROP-09")


def case_drop_10(guest, output):
    return _run(guest, output, "DROP-10")


def case_drop_11(guest, output):
    return _run(guest, output, "DROP-11")


def case_drop_16(guest, output):
    return _run(guest, output, "DROP-16")


def case_diag_06(guest, output):
    return _run(guest, output, "DIAG-06")


def case_own_03(guest, output):
    return _run(guest, output, "OWN-03")


def case_off_01(guest, output):
    return _run(guest, output, "OFF-01")


def case_egr_14(guest, output):
    host = _host()
    with host.test_dns(guest):
        host.trust_fixture_certificate(guest)
        if _file_absent(guest, "/private/var/root/alwaysconnect-vm-tests/faults.rb"):
            host.provision_fault_worker(guest)
        _launch(guest, output, "EGR-14")
        try:
            observed = _guest_result(output, 180)
        finally:
            guest.connect()
        host.await_condition(5, "The guarded guest run left a fallback registration", lambda: _fallback_clean(guest))
        return observed


def _fb_06_verdict(guest, output, since, observed):
    clean = _wait_fallback_clean(guest, output, "after link restoration", 24, **observed)
    # Check the full interval again after the queue has settled.
    observed_until = time.monotonic() + 10
    failure = "network reset did not verify connectivity"
    while True:
        events = _fallback_events(guest, since)
        _require(events in ([FALLBACK_RESETTING, FALLBACK_VERIFIED], [FALLBACK_RESETTING, failure]),
                 f"Expected exactly one offline reset and its outcome, got {events}")
        if time.monotonic() >= observed_until:
            break
        time.sleep(1)
    host = _host()
    host.batch.write_report(output / "fallback-observation.json", {**observed, **clean, "fallback_events": events})
    host.probe_guest_https(guest, host.FALLBACK_PROBE_HOST, use_system_dns=True)
    return {**clean, "https_reachable": True, "fallback_events": events, "recovery_runs": 1}


def case_fb_06(guest, output):
    return _run(guest, output, "FB-06")
