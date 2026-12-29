# Guest-only end-to-end regression cases for F-01..F-06 (DESIGN §135, §141).
# Reuses connected_case, proxy fixtures, Hysteria2 helpers and VMFaults.

VM_PRX_28_CONNECTIONS = 80
VM_PRX_28_CPU_LIMIT_PERCENT = 50.0

def foresight_helper_cpu_seconds(pid)
  duration = command('/bin/ps', '-p', pid.to_s, '-o', 'time=').strip
  match = duration.match(/\A(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)\z/)
  check(match, "Could not read background service CPU time: #{duration.inspect}")
  match[1].to_i * 3600 + match[2].to_i * 60 + match[3].to_f
end

# F-01 (DESIGN §135.1): While login pauses waiting for phone approval under drop
# protection, a second network (different subnet and router) becomes preferred.
# Approval must finish connecting without opening any non-gateway destination.
def case_own_tun_28(scratch)
  id = 'OWN-TUN-28'
  observed = {}
  hold = ->(session) { FileUtils.touch(File.join(session.directory, 'hold-approval')) }
  switch_during_approval = lambda do |session|
    wait_until(40, 'The gateway never received the password before switching networks') do
      own_tun_events(session.directory, 'approval-pending').any?
    end
    wait_until(12, 'The App did not report waiting for phone approval') do
      status = cli_json('status')
      status['waiting'] == 'phone' && status.dig('drop_protection', 'holding') == true
    end
    observed[:held_before] = protection_block_rules(id, 'held-1')
    check(protection_curl_is_blocked(protection_https(session.address)),
          'A public site opened while login waited for phone approval')

    VMFaults.with_fault('second-interface', seconds: 130, parameters: ['other-router']) do |fault|
      observed[:second_network] = fault.applied
      check(fault.applied.fetch('router') != session.router &&
            fault.applied.fetch('router_interface') == fault.applied.fetch('interface'),
            'The second network did not establish a distinct preferred router')
      check(cli_json('status').dig('drop_protection', 'holding') == true,
            'Drop protection released when the second network appeared during login')
      observed[:held_after_switch] = protection_block_rules(id, 'held-2')
      observed[:login_rules] = protection_request(id, 'login-destinations-only')
      check(observed[:login_rules].fetch('safe') == true,
            "Login rules opened unexpected destinations: #{observed[:login_rules]['unexpected'].inspect}")
      check(protection_curl_is_blocked(protection_https(session.address)),
            'A public site opened after switching to the second network during login')

      File.unlink(File.join(session.directory, 'hold-approval'))
      observed[:tunnel_on_second] = own_tun_connected(session.directory)
      own_tun_dns(session.directory, session.options)
      logins = connected_counts(session.directory).fetch('login-complete')
      check(logins == 1, "Approval after switching networks took #{logins} logins instead of 1")
      observed[:logins] = logins
    end
  end

  connected_case(scratch, id, protect_first: true, before_connect: hold,
                 during_login: switch_during_approval) do |session|
    observed[:settled_after_rollback_s] = connected_settled(session)
    observed
  end
end

# F-03 (DESIGN §135.1): With only one network whose router stops forwarding,
# the session stays on it while drop protection holds. With a second working
# network present, two unanswered gateway probes make the App move to the
# second network and reconnect without leaking.
def case_own_tun_29(scratch)
  id = 'OWN-TUN-29'
  connected_case(scratch, id) do |session|
    gw_ip = session.options.fetch('address')
    drop_flag = File.join(session.directory, 'drop-tunnel')
    trigger_drop = lambda do
      before_drops = own_tun_events(session.directory, 'tunnel-dropped').size
      FileUtils.touch(drop_flag)
      wait_until(12, 'The staged gateway did not drop the tunnel') do
        own_tun_events(session.directory, 'tunnel-dropped').size > before_drops
      end
      FileUtils.rm_f(drop_flag)
    end

    observed = {}
    # Phase 1: only one network exists -> must stay on en0 and hold protection.
    before_single = connected_counts(session.directory)
    log_single = own_helper_log
    VMFaults.with_fault('first-router-dead', seconds: 45, parameters: [gw_ip]) do |dead|
      observed[:single_dead] = dead.applied
      trigger_drop.call
      connected_wait_for_hold
      sleep 12
      check(cli_json('status').dig('drop_protection', 'holding') == true,
            'Drop protection released while the sole network could not reach the gateway')
      check(protection_curl_is_blocked(protection_https(session.address)),
            'Public HTTPS leaked while the sole network could not reach the gateway')
      switched = own_new_log(log_single).any? { |line| line.include?('改用这台 Mac 的另一个网络') }
      check(!switched, 'The App tried to leave the sole network when no second network existed')
      observed[:single_stayed] = true
    end
    observed[:single_recovered_s] = connected_again(session, before_single)

    # Phase 2: attach second network (other router), kill first router -> must switch and reconnect.
    VMFaults.with_fault('second-interface', seconds: 160, parameters: ['other-router']) do |second|
      second_if = second.applied.fetch('interface')
      second_router = second.applied.fetch('router')
      observed[:second_network] = second.applied
      sleep 4
      check(connected_state == 'connected', 'Adding a second network disturbed the working session')

      before_dual = connected_counts(session.directory)
      log_dual = own_helper_log
      outcome = connected_without_leaks(session) do
        VMFaults.with_fault('first-router-dead', seconds: 100, parameters: [gw_ip]) do |dead|
          observed[:dual_dead] = dead.applied
          trigger_drop.call
          connected_wait_for_hold
          check(protection_curl_is_blocked(protection_https(session.address)),
                'Public HTTPS leaked while switching away from the dead router')
          started = lifecycle_now
          wait_until(60, "The App did not switch to #{second_if} and reconnect after the first router stopped forwarding") do
            own_tun_events(session.directory, 'connected').size > before_dual.fetch('connected') &&
              connected_state == 'connected'
          end
          switched_after = (lifecycle_now - started).round(2)
          own_tun_dns(session.directory, session.options)
          lines = own_new_log(log_dual)
          check(lines.any? { |line| line.include?('改用这台 Mac 的另一个网络') },
                'The background service log did not record leaving the dead network')
          check(lines.any? { |line| line.include?("network changed: now via #{second_if}") },
                "The background service did not switch to #{second_if}")
          gw_route = own_tun_route(gw_ip)
          check(gw_route.last == second_if,
                "Gateway route stayed on #{gw_route.inspect} instead of #{second_if}")
          { switched_after_s: switched_after, second_interface: second_if, second_router: second_router,
            gateway_route: gw_route }
        end
      end
      observed[:dual_switch] = outcome
    end
    observed[:settled_after_rollback_s] = connected_settled(session)
    observed
  ensure
    FileUtils.rm_f(File.join(session.directory, 'drop-tunnel')) if session
  end
end

# F-02 (DESIGN §135.1): In proxy-only mode, attach a second network (different
# router + its own working DNS) as preferred, silence the first network's DNS,
# and verify both ordinary and proxied domains continue to resolve and open.
def case_prx_26(scratch)
  directory = lifecycle_case_dir('PRX-26')
  second_dns = '192.0.2.54' # DNS_SWITCH_ADDRESS on the guest
  before_control = vm_dns_events(directory, VM_DNS_LOCAL).size
  control = vm_dns_dig(VM_DNS_LOCAL, server: second_dns)
  check(vm_dns_a(control) == [VM_DNS_LOCAL_IP] &&
        vm_dns_events(directory, VM_DNS_LOCAL).size > before_control,
        'The second network DNS fixture did not answer its positive control')

  observed = {}
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    observed[:baseline_ordinary] = vm_dns_a(vm_dns_dig(VM_DNS_LOCAL)).first
    check(observed[:baseline_ordinary] == VM_DNS_LOCAL_IP, 'Ordinary domain did not resolve at baseline')
    baseline_proxy_ip = address_after_rule_change(PROXY_HOST, synthetic: true)
    observed[:baseline_proxy_https] = vm_proxy_https(scratch, PROXY_HOST, baseline_proxy_ip)

    VMFaults.with_fault('second-interface', seconds: 80, parameters: ['other-router', second_dns, 'primary']) do |fault|
      observed[:second_network] = fault.applied
      begin
        vm_dns_control(vm_dns_system_peer, 'system', 'mode' => 'silent')
        before_second = vm_dns_events(directory, 'vm-slow.example').size
        wait_until(15, 'Only-proxy DNS forwarder did not follow the preferred second network') do
          reply = vm_dns_dig('vm-slow.example', options: ['+time=1', '+tries=1'])
          vm_dns_a(reply) == ['203.0.113.35'] && vm_dns_events(directory, 'vm-slow.example').size > before_second
        end
        ordinary = vm_dns_dig(VM_DNS_LOCAL, options: ['+time=2', '+tries=1'])
        check(vm_dns_a(ordinary) == [VM_DNS_LOCAL_IP],
              'Ordinary domain failed to resolve after the first network DNS went silent')
        direct_stream = vm_proxy_direct_stream(scratch, 'example.com', VM_PROXY_DIRECT_IP)
        direct_stream.close
        check(online?, 'Ordinary site did not open over the direct network after first-network DNS went silent')
        proxied_ip = vm_dns_synthetic(vm_dns_dig(PROXY_HOST, options: ['+time=2', '+tries=1']))
        proxied_exit = vm_proxy_https(scratch, PROXY_HOST, proxied_ip)
        observed.merge!(ordinary_after: vm_dns_a(ordinary).first, direct_https_ok: true,
                        proxied_ip: proxied_ip, proxied_https_exit: proxied_exit,
                        second_dns_queries: vm_dns_events(directory, 'vm-slow.example').size - before_second)
      ensure
        vm_dns_control(vm_dns_system_peer, 'system', 'mode' => 'normal')
      end
    end
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed)
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

# F-04 (DESIGN §135.2): In proxy-only mode with a live long connection over a
# managed proxy (Hysteria2), switch directly to another preferred card without
# an offline gap; a new proxied connection must recover within 15 seconds.
def case_prx_27(scratch)
  observed = {}
  stream = nil
  vm_with_hysteria_fixture(scratch) do |fixture, address, log|
    port = fixture.fetch('tls')
    observed[:before] = vm_hysteria_running(scratch, address, port)
    stream = fixture_stream(scratch, HYSTERIA_TARGET, address, port: port)
    vm_proxy_request(stream, HYSTERIA_TARGET)
    observed[:long_connection_opened] = true

    VMFaults.with_fault('second-interface', seconds: 50, parameters: ['other-router']) do |fault|
      switched_at = vm_proxy_now
      observed[:second_network] = fault.applied
      attempts = []
      observed[:probes] = attempts
      reopened = vm_hysteria_link_recovery(scratch, address, port, switched_at, attempts)
      check(reopened && reopened.fetch(:elapsed_ms) <= 15_000,
            'Managed proxy did not recover a new connection within 15 seconds after direct card switch')
      clients = vm_hysteria_client_pids
      check(clients.size == 1 && proxy_running?,
            "Managed proxy was not healthy after card switch (clients=#{clients.inspect})")
      observed[:after] = { elapsed_ms: reopened.fetch(:elapsed_ms), client_pids: clients,
                           authenticated_events: vm_hysteria_connection_times(log).size }
    end
  ensure
    stream&.close
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed)
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

# F-05 (DESIGN §135.3): With 80 proxied long-lived connections open at once,
# ordinary DNS lookups keep answering and the background service does not peg CPU.
def case_prx_28(scratch)
  observed = {}
  streams = []
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    check(vm_proxy_route_tun(address), 'Proxied traffic must route through the product proxy interface')
    pid = vm_dns_helper_pid
    before_connects = vm_proxy_routing_requests(scratch)
    VM_PRX_28_CONNECTIONS.times do |index|
      stream = fixture_stream(scratch, PROXY_HOST, address)
      vm_proxy_request(stream, PROXY_HOST)
      streams << stream
    rescue StandardError => err
      raise "Failed opening proxied connection #{index + 1}/#{VM_PRX_28_CONNECTIONS}: #{err.message}"
    end
    observed[:open_connections] = streams.size
    observed[:socks_connects] = vm_tun_data_requests(scratch, before_connects, 'socks5', 443)
    check(observed[:socks_connects] >= VM_PRX_28_CONNECTIONS,
          "Expected at least #{VM_PRX_28_CONNECTIONS} SOCKS5 connections, observed #{observed[:socks_connects]}")

    cpu_before = foresight_helper_cpu_seconds(pid)
    wall_before = vm_proxy_now
    dns_results = 5.times.map do |round|
      name = round.even? ? VM_DNS_LOCAL : 'vm-slow.example'
      expected = round.even? ? VM_DNS_LOCAL_IP : '203.0.113.35'
      t0 = vm_proxy_now
      reply = vm_dns_dig(name, options: ['+time=2', '+tries=1'])
      elapsed = (vm_proxy_now - t0).round(3)
      matched = vm_dns_a(reply) == [expected]
      check(matched && elapsed <= 2.0,
            "Ordinary DNS lookup #{name} failed or exceeded 2s under #{VM_PRX_28_CONNECTIONS} connections (elapsed=#{elapsed}s)")
      sleep 0.6
      { name: name, elapsed_s: elapsed, matched: matched }
    end
    wall_elapsed = [vm_proxy_now - wall_before, 0.5].max
    check(vm_dns_helper_pid == pid, 'The background service restarted under 80 concurrent connections')
    cpu_after = foresight_helper_cpu_seconds(pid)
    cpu_percent = ((cpu_after - cpu_before) / wall_elapsed * 100.0).round(2)
    status_res = connected_timed_capture(CLI, '--json', 'status', limit: 4)
    check(status_res[:ok] && status_res[:seconds] <= 2.0,
          "alwaysconnect --json status failed or was slow under 80 connections (#{status_res[:seconds]}s)")
    check(cpu_percent < VM_PRX_28_CPU_LIMIT_PERCENT,
          "Background service CPU reached #{cpu_percent}% under #{VM_PRX_28_CONNECTIONS} connections (limit #{VM_PRX_28_CPU_LIMIT_PERCENT}%)")
    observed.merge!(dns_lookups: dns_results, helper_cpu_percent: cpu_percent,
                    sample_seconds: wall_elapsed.round(2), status_seconds: status_res[:seconds])
  ensure
    streams.each { |s| s.close rescue nil }
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed)
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

# F-06 (DESIGN §135.4): System HTTP and HTTPS proxies point at an unused local
# port. Cisco connects and stays connected past the 30-second self-check for a
# full 60 seconds, while the panel explains that the system proxy is not running.
def case_own_tun_30(scratch)
  id = 'OWN-TUN-30'
  dead_port = TCPServer.open('127.0.0.1', 0) { |server| server.addr.fetch(1) }
  refused = begin
    guest_tcp('127.0.0.1', dead_port, 1) { false }
  rescue Errno::ECONNREFUSED
    true
  end
  check(refused, 'The unused local proxy port unexpectedly accepted TCP')

  observed = { dead_proxy_port: dead_port }
  VMFaults.with_fault('system-proxy', seconds: 160, parameters: [dead_port]) do |proxy_fault|
    observed[:system_proxy] = proxy_fault.applied
    connected_case(scratch, id) do |session|
      started = lifecycle_now
      healthy_until = started + 60
      while lifecycle_now < healthy_until
        check(connected_state == 'connected',
              "Cisco disconnected after #{(lifecycle_now - started).round(1)}s with a dead local system proxy")
        sleep 2
      end
      observed[:stayed_connected_s] = (lifecycle_now - started).round(2)
      answered = own_tun_events(session.directory, 'web-request').size
      check(answered.positive?, 'The App never reached its tunnel test site while system proxy was set')
      observed[:test_site_requests] = answered

      neighbor_item = cli_json('checkup').dig('result', 'items')
                                         &.find { |item| item['id'] == 'connection.neighbors' }
      observed[:checkup_neighbors] = neighbor_item
      check(neighbor_item && neighbor_item['warning'] == true,
            'Checkup did not flag the non-running local system proxy')

      lifecycle_mark(id, 'proxy-warning-ready')
      lifecycle_wait(id, 'panel-verified', 60)
      check(connected_state == 'connected', 'Cisco disconnected during panel verification')
      observed[:panel_explains_dead_proxy] = true
      observed
    end
  end
end

public :case_own_tun_28, :case_own_tun_29, :case_own_tun_30, :case_prx_26, :case_prx_27, :case_prx_28
