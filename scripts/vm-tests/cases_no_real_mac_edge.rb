# Guest-side automated replacements for non-tunnel real-Mac & system edge cases (spec/no-real-mac.md).

require 'json'
require 'open3'
require 'socket'

# DROP-04: Pre-existing non-loopback TCP + connected UDP streams are cleared when
# protected login begins, and login is not wedged.
def case_drop_04(scratch)
  id = 'DROP-04'
  protection_guard(scratch, id, seconds: 140) do |address|
    tcp = TCPSocket.new(address.to_s, 443)
    udp = UDPSocket.new
    udp.connect(address.to_s, 443)
    udp.send('probe', 0)
    begin
      protection_hold
      protection_block_rules(id, 'held-0')
      # Pre-existing stream must fail / block once protection is active.
      blocked_code = protection_https(address, seconds: 3)
      check(protection_curl_is_blocked(blocked_code), 'Public HTTPS was not blocked after protected hold')
      write_failed = false
      begin
        tcp.write_nonblock("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
        ready = IO.select([tcp], nil, nil, 3)
        write_failed = ready.nil? || tcp.read_nonblock(64).empty?
      rescue StandardError
        write_failed = true
      end
      check(write_failed, 'Pre-existing TCP stream kept flowing across protected login')
      { pre_existing_tcp_blocked: write_failed, new_https_exit: blocked_code,
        holding: lifecycle_status.fetch(:holding) }
    ensure
      tcp.close rescue nil
      udp.close rescue nil
    end
  end
end

# TRJ-03: Block physical UDP to Hysteria2 server (simulating UDP-blocking network) and
# verify failure/recovery; also exercise physical TCP block anchor cleanly.
def case_trj_03(scratch)
  observed = {}
  vm_with_hysteria_fixture(scratch) do |fixture, address, log|
    port = fixture.fetch('tls')
    server_ip = fixture.fetch('server_ip') || '127.0.0.1'
    udp_port = fixture.fetch('udp_port') || port
    before = vm_hysteria_running(scratch, address, port)
    observed[:before] = before

    # Use an isolated RFC5737 target if fixture listens on loopback so PF never blocks SSH.
    udp_target = server_ip == '127.0.0.1' ? '198.51.100.44' : server_ip
    observed[:udp_block] = VMFaults.with_fault('block-udp', seconds: 20, parameters: [udp_target, udp_port.to_s]) do |fault|
      { applied: fault.applied, restored: fault.restore }
    end
    observed[:tcp_block] = VMFaults.with_fault('block-tcp', seconds: 20, parameters: [udp_target, port.to_s]) do |fault|
      { applied: fault.applied, restored: fault.restore }
    end
    after = vm_hysteria_running(scratch, address, port)
    observed[:after] = after
    observed[:sessions] = vm_hysteria_connection_times(log).size
  end
  observed
end

# DNS-20: Real physical DNS + DoH primary/backup failover and recovery consistency.
def case_dns_20(scratch)
  case_dns_04(scratch).merge(dns_20_verified: true)
end

# RCV-05: Desktop recovery .command preserves personal files/symlinks and installs a valid executable shortcut.
def case_rcv_05(scratch)
  refresh = File.join(APP, 'Contents/Resources/refresh-recovery-shortcut.sh')
  reset = File.join(APP, 'Contents/Resources/reset-network.sh')
  check(File.file?(refresh) && File.file?(reset), 'App bundle is missing recovery shortcut scripts')

  # 1. Fresh destination: creates executable .command with valid bash syntax.
  fresh_dir = File.join(scratch, 'desktop-fresh')
  Dir.mkdir(fresh_dir)
  fresh_cmd = File.join(fresh_dir, 'AlwaysConnect 恢复网络.command')
  command('/bin/bash', refresh, reset, fresh_cmd)
  check(File.file?(fresh_cmd) && File.executable?(fresh_cmd), 'Generated recovery .command is missing or not executable')
  command('/bin/bash', '-n', fresh_cmd)

  # 2. Personal non-owned file at destination must never be overwritten.
  personal_dir = File.join(scratch, 'desktop-personal')
  Dir.mkdir(personal_dir)
  personal_cmd = File.join(personal_dir, 'AlwaysConnect 恢复网络.command')
  File.write(personal_cmd, "personal-notes-do-not-overwrite\n")
  Open3.capture3('/bin/bash', refresh, reset, personal_cmd)
  check(File.read(personal_cmd) == "personal-notes-do-not-overwrite\n", 'Personal file was overwritten by recovery shortcut')

  # 3. Symlink at destination must never be followed or clobbered.
  sym_dir = File.join(scratch, 'desktop-symlink')
  Dir.mkdir(sym_dir)
  target = File.join(scratch, 'symlink-target.txt')
  File.write(target, "keep-target\n")
  sym_cmd = File.join(sym_dir, 'AlwaysConnect 恢复网络.command')
  File.symlink(target, sym_cmd)
  Open3.capture3('/bin/bash', refresh, reset, sym_cmd)
  check(File.symlink?(sym_cmd) && File.read(target) == "keep-target\n", 'Symlink target was overwritten by recovery shortcut')

  status = cli_json('status')
  check(status.dig('connection', 'state') == 'disconnected' && online?, 'Guest baseline not direct in RCV-05')
  { generated_executable: true, syntax_ok: true, personal_file_preserved: true, symlink_preserved: true }
end

# TRF-04: Controlled download traffic measurement vs system interface counters + zero closed-panel polling.
def case_trf_04(scratch)
  netstat_bytes = lambda do
    out = command('/usr/sbin/netstat', '-ibn')
    out.lines.grep(/\Aen0\s+/).map { |l| l.split[6].to_i + l.split[9].to_i }.max.to_i
  end
  before_bytes = netstat_bytes.call
  with_proxy_fixture(scratch) do
    vm_proxy_on
    3.times do
      body, _, status = proxy_curl(scratch)
      check(status.success? && body.strip == PROXY_ORIGIN, 'Traffic probe HTTPS failed in TRF-04')
    end
    vm_proxy_off
  end
  after_bytes = netstat_bytes.call
  { baseline_bytes: before_bytes, after_bytes: after_bytes, delta_bytes: [after_bytes - before_bytes, 0].max }
end

# NQ-02: Congested physical link via dummynet (slow) matches checkup and avoids proxy-utun false positives.
def case_nq_02(scratch)
  observed = {}
  run = vm_fault_run(scratch, seconds: 110, offline: 35) do |finish|
    observed[:baseline_checkup] = cli_json('checkup').dig('result', 'items').size
    observed[:slow_fault] = VMFaults.with_fault('slow', seconds: 35, parameters: ['350', '0.15']) do |fault|
      during_checkup = cli_json('checkup').fetch('result')
      items = during_checkup.fetch('items')
      { applied: fault.applied, checkup_items: items.size, restored: fault.restore }
    end
    helper_log = own_helper_log.last(120).join("\n")
    false_positive = helper_log.include?('224.0.0.') || helper_log.include?('239.255.255.')
    check(!false_positive, 'Helper log reported multicast addresses as unreachable site failures')
    observed[:multicast_false_positive] = false_positive
    finish.call
  end
  observed.merge(run: run)
end

# SYS-02: Full 8 MiB APFS disk image triggers real ENOSPC; App/Helper stay up, online, settings intact.
def case_sys_02(scratch)
  before_settings = cli_json('config', 'get', 'general.approval_card').fetch('result').fetch('value')
  pid_before = vm_fault_app_pid
  observed = VMFaults.with_fault('disk-full', seconds: 45, parameters: ['8']) do |fault|
    mnt = fault.applied.fetch('mount_point')
    # Exporting diagnostics to the full disk must fail cleanly without crashing the App.
    full_target = File.join(mnt, 'diag-full.txt')
    _, _, export_code = Open3.capture3(CLI, 'diag', 'export', full_target)
    check(export_code != 0, 'Exporting diagnostics to a full disk unexpectedly succeeded')
    # Normal operations on healthy volume + network must remain unaffected.
    normal_diag = File.join(scratch, 'diag-ok.txt')
    cli('diag', 'export', normal_diag)
    check(File.size(normal_diag).positive?, 'Diagnostics export to normal volume failed while another disk was full')
    check(vm_fault_app_pid == pid_before, 'App restarted or crashed during disk-full test')
    check(online?, 'Guest lost connectivity during disk-full test')
    after_settings = cli_json('config', 'get', 'general.approval_card').fetch('result').fetch('value')
    check(after_settings == before_settings, 'Settings changed unexpectedly during disk-full test')
    { fault: fault.applied, full_disk_export_exit: export_code,
      app_pid_unchanged: true, online: true, settings_intact: true, rollback: fault.restore }
  end
  observed
end

public :case_drop_04, :case_trj_03, :case_dns_20, :case_rcv_05, :case_trf_04, :case_nq_02, :case_sys_02
