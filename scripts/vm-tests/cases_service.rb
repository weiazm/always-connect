# Guest-only. The signed uninstaller removes the active test lease along
# with the App. The detached runner outlives the uninstalled CLI.

public def case_uni_02(scratch)
  id = 'UNI-02'
  lifecycle_require_host(id)
  vm_fault_run(scratch, seconds: 300, offline: 35) do
    port = UDPSocket.open do |socket|
      socket.bind('127.0.0.1', 0)
      socket.addr[1]
    end
    # Uninstall removes these settings. On any error before uninstall the
    # enclosing run can still restore its saved snapshot.
    with_proxy_fixture(scratch, sites: ["full:#{HYSTERIA_TARGET}"], hysteria_port: port) do |fixture|
      vm_hysteria_server(scratch, port, fixture) do |log|
        vm_proxy_on
        vm_egress_enable(vm_egress_rule)
        address = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
        running = vm_hysteria_running(scratch, address, fixture.fetch('tls'))
        wait_until(10, 'The managed proxy engine did not authenticate before uninstall') do
          !vm_hysteria_connection_times(log).empty?
        end
        state = lifecycle_status
        check(state.values_at(:connection, :holding, :proxy_on, :proxy_running, :egress_on, :egress_active) ==
              ['disconnected', false, true, true, true, true], 'Proxy and exit protection were not both active')
        lifecycle_mark(id, 'ready')
        lifecycle_wait(id, 'uninstall-complete', 205)
        check(!File.exist?(APP), 'The signed uninstaller did not remove the guest App')
        # The signed uninstaller removes the App and the guard artifacts.
        # The host verifies both removals before accepting the case.
        { only_proxy_running: true, egress_on: true, egress_running: true,
          authenticated_hysteria_clients: running.fetch(:client_pids).size,
          fixture_https_exit: running.fetch(:https_exit) }
      end
    end
  end
end

def case_svc_07(scratch)
  id = 'SVC-07'
  lifecycle_require_host(id)
  vm_with_hysteria_fixture(scratch) do |fixture, address, log|
    rule = { name: 'VM service upgrade', rules: ['full:example.org'], countries: ['AQ'],
             enabled: true, when_unverified: 'block' }
    vm_egress_enable(rule)
    before = vm_hysteria_running(scratch, address, fixture.fetch('tls'))
    authenticated = vm_hysteria_connection_times(log).size
    check(lifecycle_status.values_at(:connection, :holding, :proxy_running, :egress_on, :egress_active) ==
          ['disconnected', false, true, true, true], 'Proxy and exit protection were not active before the upgrade')
    before[:protected_https] = lifecycle_assert_denied(scratch, PROBE_HOST)
    lifecycle_mark(id, 'ready', before)
    lifecycle_wait(id, 'updated', 160)
    wait_until(30, 'Proxy and exit protection did not resume together') do
      lifecycle_status.values_at(:connection, :holding, :proxy_running, :egress_on, :egress_active) ==
        ['disconnected', false, true, true, true]
    end
    fresh = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
    after = vm_hysteria_running(scratch, fresh, fixture.fetch('tls'))
    wait_until(10, 'The new managed proxy engine did not authenticate') do
      vm_hysteria_connection_times(log).size > authenticated
    end
    check((before.fetch(:client_pids) & after.fetch(:client_pids)).empty?,
          'The old Hysteria2 client survived the service upgrade')
    after[:protected_https] = lifecycle_assert_denied(scratch, PROBE_HOST)
    { before: before, after: after, egress_active: true, old_hysteria_client_gone: true }
  ensure
    # The fixture owns both settings. Leaving exit protection enabled
    # keeps the standalone network engine alive after the proxy is disabled.
    cli('egress', 'set', 'off') if Open3.capture3(CLI, 'version').last.success?
  end
end

# R2-10A/B/C (DESIGN §155): start connected on v0.7.33 with drop protection and
# egress protection on, swap to the candidate App while keeping the v0.7.33
# Helper active, exercise drop / disconnect / recover-network, then update the
# Helper and confirm automatic reconnection.
def case_mig_05(scratch)
  id = 'MIG-05'
  lifecycle_require_host(id)
  directory = own_tun_dir(id)
  baseline = own_tun_network
  observed = {}
  own_tun_gateway(directory) do |endpoint, options, probe_handshakes|
    begin
      own_tun_configure(scratch, endpoint, placeholder: true)
      cli('config', 'set', 'general.auto_connect_on_launch', 'on')
      own_tun_protect_and_wait_for_lookup(directory)
      cli('connect')
      tunnel_old = own_tun_connected(directory, connects: 1)
      own_tun_dns(directory, options)
      rule = vm_egress_fixture_rule('MIG-05 Egress', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS)
      vm_egress_set_rules(rule)
      cli('egress', 'set', 'on') unless vm_egress_status['on'] == true
      wait_until(20, 'Exit protection did not activate on v0.7.33') { vm_egress_status['active'] == true }
      observed[:v0733_tunnel] = tunnel_old
      lifecycle_mark(id, 'connected-old', { tunnel: tunnel_old })

      # Wait for host to swap the App bundle while keeping the v0.7.33 Helper running.
      lifecycle_wait(id, 'swapped-app', 120)
      mixed = cli_json('status')
      check(mixed.dig('helper', 'matches_bundle') == false,
            "Expected outdated v0.7.33 Helper during mixed checks (got: #{mixed.fetch('helper')})")
      check(mixed.dig('connection', 'state') == 'connected',
            "Connected tunnel was disturbed by candidate App takeover (R2-10B, state=#{mixed.dig('connection', 'state')}, holding=#{mixed.dig('drop_protection', 'holding')}, err=#{mixed['last_error']})")
      check(!mixed['last_error'].to_s.include?('恢复直连'), "Unexpected takeover error during mixed mode: #{mixed['last_error']}")
      own_tun_dns(directory, options)
      observed[:mixed_tunnel_dns_preserved] = true

      # 1) Drop while paired with v0.7.33 Helper: must report holding=true (R2-10A) and block probe.
      before_drop_connects = own_tun_events(directory, 'connected').size
      File.write(File.join(directory, 'reject-connect'), '')
      File.write(File.join(directory, 'drop-tunnel'), '')
      wait_until(12, 'Gateway did not drop the mixed-version tunnel') { !own_tun_events(directory, 'tunnel-dropped').empty? }
      File.unlink(File.join(directory, 'drop-tunnel'))
      cli('wait', '--until', 'holding', '--timeout', '50')
      drop_status = cli_json('status')
      check(drop_status.dig('drop_protection', 'holding') == true, 'R2-10A: holding must be true during drop on outdated Helper')
      probe_exit = protection_https(options.fetch('public_probe'), seconds: 3)
      check(protection_curl_is_blocked(probe_exit), 'Public HTTPS was not blocked during mixed-version drop')
      File.unlink(File.join(directory, 'reject-connect'))
      own_tun_connected(directory, connects: before_drop_connects + 1)
      observed[:mixed_drop_held_and_recovered] = true

      # 2) Disconnect while paired with v0.7.33 Helper: clean direct recovery.
      cli('disconnect')
      cli('wait', '--until', 'direct', '--timeout', '25')
      disc_status = cli_json('status')
      check(disc_status.dig('connection', 'state') == 'disconnected' && disc_status.dig('drop_protection', 'holding') == false,
            'Mixed-version disconnect did not clear state and hold')
      check(online?, 'Direct network was not reachable after mixed-version disconnect')
      observed[:mixed_disconnect_direct] = true

      # 3) Recover network while paired with v0.7.33 Helper.
      errors = File.join(scratch, 'recover-errors')
      recover_pid = Process.spawn(CLI, '--json', 'recover', out: File::NULL, err: errors)
      lifecycle_mark(id, 'recover-started')
      recover_status = nil
      wait_until(75, 'Mixed-version recover did not finish') do
        _, recover_status = Process.wait2(recover_pid, Process::WNOHANG)
        recover_status
      end
      check(recover_status.success?, "Mixed-version recover exited #{recover_status.exitstatus}: #{safe_error(File.read(errors))}")
      rec_status = cli_json('status')
      check(rec_status.dig('connection', 'state') == 'disconnected' && rec_status.dig('drop_protection', 'holding') == false,
            'Mixed-version recover left hold active')
      check(online?, 'Direct network was not reachable after mixed-version recover')
      observed[:mixed_recover_direct] = true

      # 4) Update Helper and verify candidate App automatically reconnects with drop protection,
      #    and exit protection (paused by recover per §94.3) re-enables cleanly on the new Helper.
      before_connects = own_tun_events(directory, 'connected').size
      lifecycle_mark(id, 'update-ready')
      lifecycle_wait(id, 'helper-updated', 150)
      tunnel_new = own_tun_connected(directory, connects: before_connects + 1)
      after = cli_json('status')
      check(after.dig('helper', 'matches_bundle') == true, 'Helper did not match candidate bundle after update')
      check(after.dig('drop_protection', 'on') == true, 'Drop protection did not stay on after Helper update')
      cli('egress', 'set', 'on') unless vm_egress_status['on'] == true
      wait_until(40, 'Exit protection did not reactivate after Helper update') { vm_egress_status['active'] == true }
      observed.merge!(reconnected_after_update: true, candidate_tunnel: tunnel_new, egress_active_after_update: true)
    rescue StandardError
      observed.merge!(own_tun_failure_evidence(directory, probe_handshakes))
      raise
    ensure
      File.unlink(File.join(directory, 'reject-connect')) if File.exist?(File.join(directory, 'reject-connect'))
      File.unlink(File.join(directory, 'drop-tunnel')) if File.exist?(File.join(directory, 'drop-tunnel'))
      if Open3.capture3(CLI, 'version').last.success?
        cli('egress', 'set', 'off') rescue nil
        cli('disconnect') rescue nil
        cli('wait', '--until', 'direct', '--timeout', '20') rescue nil
      end
    end
  end
  wait_until(15, 'Routes and DNS did not return to direct baseline after MIG-05') do
    own_tun_network == baseline && online?
  end
  observed
end
