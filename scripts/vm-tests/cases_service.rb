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
    check(VMFaults.inspect_guest('hysteria-runtime').fetch('entries') == 0,
          'Legacy Hysteria2 runtime directory has stale entries')
    after[:protected_https] = lifecycle_assert_denied(scratch, PROBE_HOST)
    { before: before, after: after, egress_active: true, old_hysteria_client_gone: true }
  ensure
    # The fixture owns both settings. Leaving exit protection enabled
    # keeps the standalone network engine alive after the proxy is disabled.
    cli('egress', 'set', 'off') if Open3.capture3(CLI, 'version').last.success?
  end
end
