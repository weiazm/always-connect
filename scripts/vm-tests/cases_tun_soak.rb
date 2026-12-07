# The original socket must survive two 60-second product checks on each interface.
VM_TUN_SOAK_SECONDS = 130

def vm_tun_soak_counters(address)
  interface = vm_proxy_route_tun(address)
  check(interface, 'The established stream lost its proxy route')
  output = command('/usr/sbin/netstat', '-ibn', '-I', interface)
  row = output.lines.find { |line| line.match?(/^#{interface}\s+\d+\s+<Link#\d+>/) }
  fields = row&.split
  check(fields && fields.length >= 10, 'netstat did not report proxy interface counters')
  { name: interface, index: Integer(fields[2][/\d+/]), received: Integer(fields[-7]),
    sent: Integer(fields[-4]) }
end

def vm_tun_soak_health(scratch, interface, index)
  check(proxy_checkup.dig('proxy.tun', 'passed') == true, 'Proxy interface checkup failed during the soak')
  path = File.join(scratch, 'tun-soak-diagnostics.txt')
  cli('diag', 'export', path)
  route_count = File.read(path)[/^代理网卡：#{interface}，确认路由 (\d+) 条，.*，自检通过$/, 1]
  check(route_count && route_count.to_i.positive?, 'Diagnostics did not confirm installed routes and a passing probe')
  journal = VMFaults.inspect_guest('proxy-route-journal')
  check(journal.values_at('routes', 'interfaces') == [route_count.to_i, [[interface, index]]],
        'The proxy route journal did not converge to the current interface')
  route_count.to_i
end

def vm_tun_soak_window(scratch, address, initial, evidence)
  stream = fixture_stream(scratch, PROXY_HOST, address)
  started = vm_proxy_now
  next_checkup = started
  previous = initial
  evidence.merge!(initial: initial, requests: 0, checkups: [])
  loop do
    vm_proxy_request(stream, PROXY_HOST)
    evidence[:requests] += 1
    now = vm_proxy_now
    current = vm_tun_soak_counters(address)
    evidence[:latest] = current
    check(current.values_at(:name, :index) == initial.values_at(:name, :index),
          'The proxy interface was replaced during the established stream')
    check(%i[received sent].all? { |field| current[field] >= previous[field] },
          'The proxy interface counters reset during the established stream')
    previous = current
    if now >= next_checkup || now - started >= VM_TUN_SOAK_SECONDS
      name, index = current.values_at(:name, :index)
      evidence[:checkups] << { elapsed_seconds: (now - started).round(2),
                               confirmed_routes: vm_tun_soak_health(scratch, name, index) }
      next_checkup = now + 30
    end
    if now - started >= VM_TUN_SOAK_SECONDS
      evidence[:elapsed_seconds] = (now - started).round(2)
      break
    end
    sleep 2
  end
  check(%i[received sent].all? { |field| previous[field] > initial[field] },
        'The established stream did not send and receive packets on the proxy interface')
  check(evidence[:checkups].map { |sample| sample.fetch(:confirmed_routes) }.uniq.size == 1,
        'The confirmed proxy route count did not stay stable')
ensure
  stream&.close
end

def case_tun_10(scratch)
  observed = { before_rebuild: {}, after_rebuild: {} }
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    original = vm_tun_soak_counters(address)
    vm_tun_soak_window(scratch, address, original, observed.fetch(:before_rebuild))

    vm_proxy_off
    old_name = original.fetch(:name)
    wait_until(10, 'The old proxy interface did not go away') { !VMFaults.interfaces.include?(old_name) }
    replacement = nil
    VMFaults.with_fault('tun-reserve', seconds: 30, parameters: [old_name]) do |lease|
      observed[:reservation] = lease.applied
      vm_proxy_on
      address = address_after_rule_change(PROXY_HOST, synthetic: true)
      replacement = observed[:replacement] = vm_tun_soak_counters(address)
      observed[:reservation_cleanup] = lease.restore
    end
    if replacement[:index] == original[:index]
      raise VMFaults::Error.new('inject-failed', 'The rebuilt proxy interface did not acquire a new kernel index', observed)
    end
    vm_tun_soak_window(scratch, address, replacement, observed.fetch(:after_rebuild))
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed.merge(error.observed))
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end
