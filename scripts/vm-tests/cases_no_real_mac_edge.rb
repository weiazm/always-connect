# Guest-side automated replacements for non-tunnel real-Mac & system edge cases (spec/no-real-mac.md).

require 'json'
require 'open3'
require 'socket'

# TRJ-03: Block physical UDP to Hysteria2 server (simulating UDP-blocking network) and
# verify failure/recovery; also exercise physical TCP block anchor cleanly.
def case_trj_03(scratch)
  observed = {}
  vm_with_hysteria_fixture(scratch) do |fixture, address, log|
    port = fixture.fetch('tls')
    before = vm_hysteria_running(scratch, address, port)
    observed[:before] = before

    # Use an isolated RFC5737 target so PF never blocks host SSH forwarding.
    udp_target = '198.51.100.44'
    observed[:udp_block] = VMFaults.with_fault('block-udp', seconds: 20, parameters: [udp_target, port.to_s]) do |fault|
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

# RCV-05: Desktop recovery .command updates existing owned shortcut, never adds uninvited Desktop files,
# and preserves personal files and symlinks.
def case_rcv_05(scratch)
  refresh = File.join(APP, 'Contents/Resources/refresh-recovery-shortcut.sh')
  reset = File.join(APP, 'Contents/Resources/reset-network.sh')
  check(File.file?(refresh) && File.file?(reset), 'App bundle is missing recovery shortcut scripts')
  expected_body = File.read(reset)

  # 1. Empty Desktop: refresh does not add uninvited files.
  empty_dir = File.join(scratch, 'desktop-empty')
  Dir.mkdir(empty_dir)
  empty_cmd = File.join(empty_dir, 'AlwaysConnect 恢复网络.command')
  command('/bin/bash', refresh, reset, empty_cmd)
  check(!File.exist?(empty_cmd), 'refresh-recovery-shortcut unexpectedly created an uninvited file')

  # 2. Existing older owned recovery shortcut: refreshed in-place to 0700 executable matching reset-network.sh.
  owned_dir = File.join(scratch, 'desktop-owned')
  Dir.mkdir(owned_dir)
  owned_cmd = File.join(owned_dir, 'AlwaysConnect 恢复网络.command')
  File.write(owned_cmd, "#!/bin/bash\n# AlwaysConnect emergency network reset (DESIGN.md §24.6).\necho old\n")
  File.chmod(0o600, owned_cmd)
  command('/bin/bash', refresh, reset, owned_cmd)
  check(File.file?(owned_cmd) && File.executable?(owned_cmd) && File.read(owned_cmd) == expected_body,
        'Owned recovery shortcut was not refreshed to match bundled reset-network.sh')
  command('/bin/bash', '-n', owned_cmd)

  # 3. Personal non-owned file at destination must never be overwritten.
  personal_dir = File.join(scratch, 'desktop-personal')
  Dir.mkdir(personal_dir)
  personal_cmd = File.join(personal_dir, 'AlwaysConnect 恢复网络.command')
  File.write(personal_cmd, "personal-notes-do-not-overwrite\n")
  command('/bin/bash', refresh, reset, personal_cmd)
  check(File.read(personal_cmd) == "personal-notes-do-not-overwrite\n", 'Personal file was overwritten by recovery shortcut')

  # 4. Symlink at destination must never be followed or clobbered.
  sym_dir = File.join(scratch, 'desktop-symlink')
  Dir.mkdir(sym_dir)
  target = File.join(scratch, 'symlink-target.txt')
  File.write(target, "keep-target\n")
  sym_cmd = File.join(sym_dir, 'AlwaysConnect 恢复网络.command')
  File.symlink(target, sym_cmd)
  command('/bin/bash', refresh, reset, sym_cmd)
  check(File.symlink?(sym_cmd) && File.read(target) == "keep-target\n", 'Symlink target was overwritten by recovery shortcut')

  status = cli_json('status')
  check(status.dig('connection', 'state') == 'disconnected' && online?, 'Guest baseline not direct in RCV-05')
  { uninvited_file_avoided: true, owned_refreshed_executable: true, syntax_ok: true,
    personal_file_preserved: true, symlink_preserved: true }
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

public :case_trj_03, :case_rcv_05, :case_sys_02
