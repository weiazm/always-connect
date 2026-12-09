# These cases run in isolated guests and rendezvous with their host observers.

def release_proxy_observation(scratch)
  state = lifecycle_status
  check(state.values_at(:connection, :holding, :proxy_on, :proxy_running, :egress_on, :egress_active) ==
        ['disconnected', false, true, true, true, true], 'Expected proxy and exit protection with the VPN off')
  requests = vm_proxy_routing_requests(scratch)
  lifecycle_fixture_https(scratch, PROXY_HOST, lifecycle_protected_address(PROXY_HOST))
  check(vm_tun_data_requests(scratch, requests, 'socks5', 443).positive?,
        'No fixture SOCKS5 CONNECT was observed for the proxied site')
  state.merge(proxied_https: true, protected_https: lifecycle_assert_denied(scratch, 'example.com'))
end

def case_prx_20(scratch)
  id = 'PRX-20'
  lifecycle_require_host(id)
  directory = lifecycle_case_dir(id)
  previous = File.join(directory, 'before-reboot')
  if File.file?(previous)
    port = JSON.parse(File.read(previous)).fetch('socks_port')
    with_proxy_fixture_peers(scratch, socks_port: port) do
      lifecycle_mark(id, 'fixture-online-after-reboot')
      lifecycle_wait(id, 'validate-traffic', 120)
      release_proxy_observation(scratch)
    end
  else
    with_proxy_fixture(scratch, sites: [PROXY_RULE, 'full:example.com']) do |ports|
      vm_proxy_on
      vm_egress_enable(name: 'VM reboot rule', rules: ['full:example.com'], countries: ['AQ'],
                       enabled: true, when_unverified: 'block')
      cli('config', 'set', 'general.auto_connect_on_launch', 'off')
      cli('config', 'set', 'local.login_item', 'on')
      check(setting('local.login_item') == true, 'The App did not register to start at login')
      lifecycle_mark(id, 'before-reboot', release_proxy_observation(scratch).merge(socks_port: ports.fetch('proxy')))
      lifecycle_wait(id, 'unexpected-reboot-return', 75)
      raise 'The guest was not rebooted with the proxy active'
    end
  end
end

def release_prepare_hold
  own_set_gateway('192.0.2.29')
  cli('config', 'set', 'general.auto_connect_on_launch', 'off')
  cli('mode', 'set', 'own')
  command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', 'vm-fixture')
  protection_hold
end

def case_rcv_02(scratch)
  id = 'RCV-02'
  lifecycle_require_host(id)
  fallback_abandon(File.join(scratch, 'armed'), '125')
  with_proxy_fixture(scratch) do
    vm_proxy_on
    lifecycle_fixture_https(scratch, PROXY_HOST, lifecycle_protected_address(PROXY_HOST))
    release_prepare_hold
    lifecycle_mark(id, 'ready', lifecycle_status)
    lifecycle_wait(id, 'standalone-reset-complete', 60)
    check(!Open3.capture3(CLI, 'version').last.success?, 'The App was running during offline recovery')
    check(online?, 'Public HTTPS did not recover without the App')
    { app_unavailable: true, public_https_restored: true }
  end
end

def case_route_01(scratch)
  id = 'ROUTE-01'
  lifecycle_require_host(id)
  directory = own_tun_dir(id)
  fallback_abandon(File.join(scratch, 'armed'), '480')
  own_tun_gateway(directory) do |endpoint, options, _|
    %w[quit recover disconnect].each do |action|
      phase = File.join(scratch, action)
      Dir.mkdir(phase, 0o700)
      own_tun_configure(phase, endpoint)
      own_tun_preflight(directory, options, {})
      with_proxy_fixture_peers(phase) do |ports|
        vm_proxy_settings(phase) do |settings|
          settings['proxyRoutes'] = [{ id: SecureRandom.uuid, name: PROXY_NAME, kind: 'socks5', host: '127.0.0.1',
                                        port: ports.fetch('proxy'), sites: [PROXY_RULE], enabled: true }]
        end
        cli('config', 'set', 'split.direct.rules', '["203.0.113.0/24"]')
        cli('split', 'direct', 'on')
        cli('connect')
        tunnel = own_tun_connected(directory)
        vm_proxy_on unless action == 'disconnect'
        cli('drop-protection', 'on')
        address = lifecycle_protected_address(PROXY_HOST) unless action == 'disconnect'
        lifecycle_mark(id, "#{action}-installed", { tunnel: tunnel, proxy_address: address.to_s })
        lifecycle_wait(id, "#{action}-observed", 25)
        if action == 'disconnect'
          lifecycle_mark(id, 'disconnect-request-hold')
          lifecycle_wait(id, 'disconnect-gateway-cut', 25)
          cli('wait', '--until', 'holding', '--timeout', '30')
          lifecycle_mark(id, 'disconnect-holding')
          lifecycle_wait(id, 'disconnect-hold-verified', 20)
        end
        lifecycle_mark(id, "#{action}-started")
        cli(action == 'quit' ? 'app' : action, *(action == 'quit' ? ['quit'] : []))
        lifecycle_mark(id, "#{action}-finished")
        lifecycle_wait(id, "#{action}-clean", 55)
      end
    end
  end
  { app_quit: true, panel_recover_action: true, disconnect_under_firewall_hold: true }
end

def run09_trial(scratch, phase)
  id = 'RUN-09'
  directory = lifecycle_case_dir(id)
  ready = File.join(scratch, "armed-#{phase}")
  release = File.join(scratch, "finish-#{phase}")
  original = setting('general.approval_card')
  child = <<~'CHILD'
    File.write(ARGV.fetch(0), '')
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 54
    until File.file?(ARGV.fetch(1))
      exit 1 if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
      sleep 0.05
    end
    exit 23
  CHILD
  errors = File.join(scratch, "run-errors-#{phase}")
  pid = Process.spawn(CLI, 'run', '--timeout', '60', '--max-offline', '120', '--',
                      RUBY, '-e', child, ready, release, out: File::NULL, err: errors)
  observed = {}
  begin
    wait_until(10, 'The guarded child did not start') { File.file?(ready) }
    lifecycle_mark(id, "armed-#{phase}")
    lifecycle_wait(id, "lease-#{phase}", 10)
    cli('config', 'set', 'general.approval_card', original ? 'off' : 'on')
    check(setting('general.approval_card') != original, 'The rollback control preference did not change')
    exercise = lambda do
      VMFaults.with_fault('link-down', seconds: 40) do |fault|
        check(fault.applied.values_at('interface_up', 'physical_uplink_up', 'physical_default_present') ==
              [false, false, false], 'A physical path remained up when the guarded child exited')
        lifecycle_mark(id, "offline-#{phase}", { at: Time.now.to_f })
        File.write(release, '')
        restored = fault.wait
        check(restored.values_at('trigger', 'same_default_route', 'ipv4_present') == ['deadline', true, true],
              'The link did not recover from the autonomous 40-second fault')
        lifecycle_mark(id, "link-restored-#{phase}", { same_default_route: true, ipv4_present: true })
      end
      if phase == 'approved'
        status = cli_case_wait_pid(pid, 88)
        pid = nil
        diagnostics = File.read(errors)
        named_probe = https_probe('--ipv4').last
        peers = JSON.parse(File.read(File.join(directory, 'https-controls.json')))
        fixed_probes = peers.to_h do |host, address|
          result = Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--ipv4', '--silent', '--fail',
                                  '--max-time', '6', '--resolve', "#{host}:443:#{address}", "https://#{host}/").last
          [host, result.exitstatus]
        end
        lifecycle_mark(id, 'run-returned-approved', { exit: status.exitstatus, public_https_reachable: named_probe.success?,
                       named_probe_exit: named_probe.exitstatus, fixed_address_probe_exits: fixed_probes,
                       failed_recovery: diagnostics.include?('恢复网络失败'),
                       rollback_warning: diagnostics.include?('设置回滚失败'),
                       no_https_confirmation: diagnostics.include?('未能确认外网恢复') })
        vm_fault_run_report(status.exitstatus, diagnostics, 23, false)
        check(online? && setting('general.approval_card') == original, 'run returned before settings and HTTPS recovered')
        observed = { run_exit: status.exitstatus, settings_restored: true, public_https_restored: true }
      else
        # Retain the injected project rule until an independent observer
        # verifies the fallback at its registered deadline.
        lifecycle_wait(id, 'fallback-verified', 210)
        status = cli_case_wait_pid(pid, 20)
        pid = nil
        check(status.exitstatus == 23 && online?, 'The unapproved control did not recover by its deadline')
        observed = { run_exit: status.exitstatus, public_https_restored: true }
      end
    end
    if phase == 'approved'
      exercise.call
    else
      # Keep recovery necessary after the independent link worker restores
      # the NIC. Only the no-approval control needs this remaining fault.
      VMFaults.with_fault('recovery-residue', seconds: 250) { exercise.call }
    end
    observed
  ensure
    if pid
      cli_case_kill(pid)
      Process.waitpid(pid)
    end
  end
end

def case_run_09(scratch)
  id = 'RUN-09'
  lifecycle_require_host(id)
  cli_case_direct
  check(online?, 'Guest HTTPS preflight failed')
  approved = run09_trial(scratch, 'approved')
  lifecycle_mark(id, 'approved-complete', approved)
  lifecycle_wait(id, 'start-control', 30)
  control = run09_trial(scratch, 'control')
  { approved: approved, no_authorization: control }
end
