# Guest-only. The signed uninstaller removes the active test lease along
# with the App. The detached runner outlives the uninstalled CLI.

public def case_uni_02(scratch)
  id = 'UNI-02'
  lifecycle_require_host(id)
  vm_fault_run(scratch, seconds: 300, offline: 35, require_receipt: true) do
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
        wait_until(15, 'The Hysteria2 client did not authenticate before uninstall') do
          !vm_hysteria_connection_times(log).empty?
        end
        running = vm_hysteria_running(scratch, address, fixture.fetch('tls'))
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
