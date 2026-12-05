# Signed guest acceptance for the active proxy utun.

def vm_tun_pool_routes
  command('/usr/sbin/netstat', '-rn', '-f', 'inet').lines.map do |line|
    fields = line.split
    destination = fields.first.to_s
    next unless destination.match?(/\A198\.19\.\d{1,3}(?:\.\d{1,3})?(?:\/\d{1,2})?\z/)

    address, prefix = destination.split('/', 2)
    address += '.0' if address.count('.') == 2
    fields.take(4) if (prefix.nil? || prefix.to_i >= 17) && SYNTHETIC.include?(IPAddr.new(address))
  end.compact.sort
end

def case_tun_06(scratch)
  control_host = 'vm-egress-other.example'
  original_routes = vm_tun_pool_routes
  vm_case_proxy_fixture(scratch, sites: [PROXY_RULE, "full:#{control_host}"]) do |fixture|
    vm_proxy_settings(scratch) do |settings|
      settings.fetch('proxyRoutes') << { id: SecureRandom.uuid, name: 'VM alternate HTTP', kind: 'http',
                                        host: '127.0.0.1', port: fixture.fetch('http_proxy'),
                                        sites: [PROXY_RULE], enabled: true }
    end
    vm_proxy_on
    cached = address_after_rule_change(PROXY_HOST, synthetic: true)
    control_ip = address_after_rule_change(control_host, synthetic: true)
    interface = vm_proxy_route_tun(cached)
    check(interface && vm_proxy_route_tun(control_ip) == interface, 'Both fixture routes must use the product proxy utun')

    before = vm_proxy_routing_requests(scratch)
    old = fixture_stream(scratch, PROXY_HOST, cached)
    unchanged = fixture_stream(scratch, control_host, control_ip)
    vm_proxy_request(old, PROXY_HOST)
    vm_proxy_request(unchanged, control_host)
    first = vm_proxy_routing_new_requests(scratch, before)
    check(first.any? { |row| row.values_at('transport', 'host', 'port') == ['socks5', PROXY_HOST, 443] },
          'The changed target did not start on the SOCKS5 peer')

    started = vm_proxy_now
    proxy_config('proxy.exceptions', [PROXY_RULE])
    check(stream_ended?(old), 'The established stream did not close after changing its proxy rule')
    closed_ms = ((vm_proxy_now - started) * 1000).round
    vm_proxy_request(unchanged, control_host)

    resolved = address_after_rule_change(PROXY_HOST, synthetic: true)
    check(vm_proxy_route_tun(resolved) == interface, 'The new route left the existing proxy utun')
    before_switch = vm_proxy_routing_requests(scratch)
    vm_proxy_https(scratch, PROXY_HOST, resolved)
    after = vm_proxy_routing_new_requests(scratch, before_switch)
    transports = after.select { |row| row.values_at('host', 'port') == [PROXY_HOST, 443] }
                      .map { |row| row.fetch('transport') }
    check(transports == ['http'], 'The new connection did not use only the HTTP peer')

    vm_proxy_off
    wait_until(10, 'The proxy utun or synthetic route survived proxy shutdown') do
      !vm_proxy_tun_present? && vm_tun_pool_routes == original_routes
    end
    { interface: interface, cached: cached.to_s, resolved: resolved.to_s, changed_socket_closed_ms: closed_ms,
      unchanged_socket_replied: true, new_transport: transports.first, proxy_interface_removed: true }
  ensure
    old&.close
    unchanged&.close
  end
end

def vm_tun_observe_loopback_skip(scratch, address)
  interface = vm_proxy_route_tun(address)
  check(interface, 'The signed candidate did not route the fixture through the proxy utun')
  vm_proxy_routing_visit(scratch, 'socks5')
  runtime = VMFaults.inspect_guest('proxy-runtime')
  check(runtime.values_at('filter_rules', 'nat_rules') == [0, 0], 'The legacy proxy PF anchor was not empty')
  VMFaults.with_fault('lo0-skip', seconds: 45) do |fault|
    check(fault.applied.fetch('lo0_skipped'), 'The guest loopback skip was not applied')
    if !vm_fault_residue.fetch('skipped').include?('lo0')
      raise VMFaults::Error.new('inject-failed', 'Loopback filtering was restored before the sample')
    end
    check(vm_proxy_route_tun(address) == interface, 'The proxy route changed during the injected fault')
    visit = vm_proxy_routing_visit(scratch, 'socks5')
    if !vm_fault_residue.fetch('skipped').include?('lo0')
      raise VMFaults::Error.new('inject-failed', 'Loopback filtering was restored before the end of the sample')
    end
    restored = fault.restore
    check(restored.fetch('lo0_skipped') == false, 'The guest loopback fault remained after rollback')
    { interface: interface, skipped_during_proxy_https: true, proxy_visit: visit, restored: restored }
  end
end

def case_tun_07(scratch)
  evidence = nil
  run = vm_fault_run(scratch, require_receipt: true, seconds: 145) do |finish|
    vm_case_proxy_fixture(scratch) do
      vm_proxy_on
      address = address_after_rule_change(PROXY_HOST, synthetic: true)
      evidence = vm_tun_observe_loopback_skip(scratch, address)
    end
    finish.call
  end
  evidence.merge(run: run)
end

def case_tun_08(scratch)
  vm_hysteria_transport(scratch) do |address|
    interface = vm_proxy_route_tun(address)
    check(interface, 'The Hysteria2 synthetic target did not use the product proxy utun')
    { proxy_interface: interface }
  end
end
