"""Host orchestration for guarded protection checks in a disposable guest."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import subprocess
import sys

from lifecycle_cases import (
    GuestCaseFailure, SUPPORT, _await_file, _fallback_clean, _file_absent, _guest_result, _host,
    _launch, _open_panel, _require, _seed_hold_account,
)


# This program is passed directly to the guest's system Ruby through its existing
# administrator connection. It never executes code from the guest output share.
# Only the vmtest child opens output paths. The root process reads fixed markers.
_OBSERVER = r'''
require 'etc'
require 'ipaddr'
require 'json'
require 'open3'
require 'socket'
require 'tempfile'

PF = '/sbin/pfctl'
ANCHOR = 'com.apple/300.AlwaysConnect'
JOB = 'system/com.alwaysconnect.app.helper'
DEADLINE = '/Library/Application Support/AlwaysConnect/network-fallback/pending/deadline.json'
TCPDUMP = '/usr/sbin/tcpdump'
IPCONFIG = '/usr/sbin/ipconfig'
TARGET = '192.0.2.29'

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
  boot = read_command('/usr/sbin/sysctl', '-n', 'kern.bootsessionuuid').strip
  File.open(DEADLINE, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |record|
    info = record.stat
    raise 'Invalid private fallback registration' unless info.file? && info.uid.zero? && info.nlink == 1 &&
                                                          (info.mode & 0o777) == 0o600 && info.size.between?(1, 512)
    lease = JSON.parse(record.read(513))
    raise 'No live fallback for this guest action' unless lease.fetch('uid') == account.uid &&
      lease.fetch('boot') == boot && lease.fetch('deadline') > Time.now.to_i + minimum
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
  { rules: rules.size, block_rules: rules.count { |line| line.start_with?('block ') } }
end

def helper_pid
  text = read_command('/bin/launchctl', 'print', JOB)
  Integer(text[/^\s+pid = ([1-9]\d*)$/, 1] || '0', 10)
end

def restart_helper(account)
  guard!(account, 40)
  raise 'The guard no longer had block rules before SIGKILL' unless anchor.fetch(:block_rules).positive?
  previous = helper_pid
  raise 'No live background service to kill' unless previous > 1
  read_command('/bin/kill', '-9', previous.to_s)
  wait_for(30, 'launchd did not replace the killed background service') do
    current = helper_pid
    { pid_changed: true, signal: 9 } if current > 1 && current != previous
  end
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
  { interface: interface, gateway: gateway, mac: mac, lan: "#{lan}/#{lan.prefix}" }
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

def capture_evidence(pcap, route, capture_count, drops, duration)
  total = packet_count(pcap)
  raise 'The capture did not record the positive traffic control' unless total.positive? && total == capture_count

  dhcp = 'ip and udp src port 68 and udp dst port 67'
  lan = "ip and dst net #{route.fetch(:lan)} and not ((tcp or udp) and dst port 53)"
  gateway = "ip and dst host #{TARGET} and (tcp or udp) and dst port 443"
  link = 'ip6 and ((dst net fe80::/10 and not ((tcp or udp) and dst port 53)) or (icmp6 and dst net ff02::/16))'
  mdns = 'udp dst port 5353 and (dst host 224.0.0.251 or dst host ff02::fb)'
  dhcp6 = 'ip6 and udp src port 546 and udp dst port 547 and dst host ff02::1:2'
  allowed = ['arp', dhcp, lan, gateway, link, mdns, dhcp6].map { |rule| "(#{rule})" }.join(' or ')
  ping = "icmp and dst host #{route.fetch(:gateway)} and icmp[0] = 8"
  { duration_seconds: duration.round(2), outbound_packets: total, forbidden_packets: packet_count(pcap, "not (#{allowed})"),
    kernel_drops: drops.sum, dhcp_client_packets: packet_count(pcap, dhcp), gateway_ping_packets: packet_count(pcap, ping) }
end

def capture_packets(directory, account, route, fixed_window)
  guard!(account, 48)
  outgoing = "ether src #{route.fetch(:mac)} and (ip or ip6 or arp)"
  # -U only flushes the output file. Deliver packets as they arrive for
  # the short capture that stops immediately after the final control ping.
  mode = fixed_window ? [] : ['--immediate-mode']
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
      answer(directory, 'capture-start', account, { capture_started: true, gateway: route.fetch(:gateway) })
      until fixed_window ? now - begin_at >= 30 : File.file?(File.join(directory, 'capture-stop.request'))
        raise 'The capture exceeded its time or packet bound' if now - begin_at >= 40 || !reader.alive? || !packets.alive?
        raise 'The test stopped before capture finished' if File.file?(File.join(directory, 'observer-stop'))
        sleep 0.05
      end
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
      evidence = capture_evidence(capture.path, route, captured.to_i, drops, duration)
      answer(directory, 'capture-result', account, evidence)
    end
  end
end

case_id = ARGV.fetch(0)
raise 'Expected a registered protection case' unless %w[DROP-01 DROP-02 DROP-03 DROP-05 DROP-08 DROP-09 DROP-16 LAN-01].include?(case_id)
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
route = nil
Signal.trap('HUP', 'IGNORE')
answer(directory, 'observer', account, { ready: true })
wait_for(280, 'The guest observer exceeded its deadline') do
  break if File.file?(File.join(directory, 'observer-stop'))

  Dir.children(directory).grep(/\.request\z/).sort.each do |file|
    name = file.delete_suffix('.request')
    next if seen[name]
    seen[name] = true
    begin
      case name
      when /\A(?:held|after|sample|released)-[0-9]{1,2}\z/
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
      when 'restart-helper'
        raise 'Unexpected restart request' unless case_id == 'DROP-09'
        answer(directory, name, account, restart_helper(account))
      when 'capture-start'
        raise 'Unexpected capture request' unless %w[DROP-02 DROP-05 DROP-16].include?(case_id) && worker.nil?
        route = network
        worker = Thread.new do
          capture_packets(directory, account, route, case_id != 'DROP-16')
        rescue StandardError => error
          answer(directory, File.file?(File.join(directory, 'capture-start.reply')) ? 'capture-result' : 'capture-start',
                 account, { error: error.message })
        end
      when 'renew-dhcp'
        raise 'Unexpected DHCP renewal request' unless case_id == 'DROP-02' && worker&.alive? && route
        answer(directory, name, account, dhcp_renew(account, route))
      end
    rescue StandardError => error
      answer(directory, name, account, { error: error.message })
    end
  end
  false
end
if worker && !worker.join(7)
  raise 'The guest capture worker did not stop'
end
answer(directory, 'observer-finished', account, { closed: true })
'''


def _panel_caption(rows, holding):
    held = ("网络已拦截", "网络仍处暂停", "网络仍被暂停", "断线保护在拦截", "网络已暂停")
    direct = ("正在用本地网络上网", "未连接（直连网络）")
    text = "".join("".join(row["text"].split()) for row in rows)
    if holding:
        return next((caption for caption in held if caption in text), None)
    if any(caption in text for caption in held):
        return None
    return next((caption for caption in direct if caption in text), None)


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
            _seed_hold_account(guest)
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
            observed = {"setup_stage": phase, "error_type": type(error).__name__}
            if isinstance(error, subprocess.CalledProcessError):
                observed["exit"] = error.returncode
            elif isinstance(error, subprocess.TimeoutExpired):
                observed["timeout_seconds"] = error.timeout
            raise GuestCaseFailure(case_id, {"status": "blocked", "observed": observed,
                                             "notes": f"Protection preflight failed at {phase}"}) from error
        with ThreadPoolExecutor(max_workers=1) as worker:
            observer = worker.submit(guest.root, "/usr/bin/ruby", "-e", _OBSERVER, case_id, timeout=292)
            try:
                def ready():
                    if observer.done():
                        raise RuntimeError("The guest root observer exited before the protection test started")
                    return (output / "observer.reply").is_file()

                host.await_condition(18, "The guest root observer did not start", ready)
                _launch(guest, output, case_id)
                panel = {}
                if case_id == "DROP-09":
                    snapshot = json.loads(_await_file(output, "panel-ready", 115).read_text())
                    read_panel = _open_panel(guest)
                    caption = host.await_condition(10, "The protection panel and verified guest state differed",
                                                   lambda: _panel_caption(read_panel(), snapshot["holding"]))
                    panel = {"panel_caption": caption}
                    (output / "panel-verified").touch()
                observed = _guest_result(output, 270 if case_id == "DROP-08" else 160)
                if case_id == "DROP-05":
                    guest.connect()
                host.await_condition(5, "The guarded guest run left a fallback registration", lambda: _fallback_clean(guest))
                return {**observed, **panel}
            finally:
                (output / "observer-stop").touch()
                primary = sys.exc_info()[0]
                try:
                    observer.result(timeout=14)
                except (subprocess.SubprocessError, TimeoutError) as error:
                    finished = (output / "observer-finished.reply").is_file()
                    disconnected = isinstance(error, subprocess.CalledProcessError) and error.returncode == 255
                    if primary is None and not (finished and disconnected):
                        raise RuntimeError("The guest root observer did not exit cleanly") from error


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


def case_drop_08(guest, output):
    return _run(guest, output, "DROP-08")


def case_drop_09(guest, output):
    return _run(guest, output, "DROP-09")


def case_drop_16(guest, output):
    return _run(guest, output, "DROP-16")


def case_lan_01(guest, output):
    return _run(guest, output, "LAN-01")
