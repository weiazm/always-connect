# DESIGN §95.10: with the old interface's row still in the route journal, every
# 60-second check of the product rebuilt the proxy interface and cut all proxied
# connections. One connection must outlive a full 60-second check + tolerance.
VM_TUN_SOAK_SECONDS = 75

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
  evidence.merge!(requests: 0, checkups: [])
  loop do
    begin
      vm_proxy_request(stream, PROXY_HOST)
    rescue StandardError => error
      raise "The proxied connection was cut after #{(vm_proxy_now - started).round} s (#{safe_error(error.message)})"
    end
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
      next_checkup = now + 25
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
  observed = {}
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_https(scratch, PROXY_HOST, address)
    before = observed[:before] = vm_tun_soak_counters(address)
    row = before.values_at(:name, :index)
    vm_tun_soak_health(scratch, *row)

    VMFaults.with_fault('tun-rebuild', seconds: 75) do |lease|
      observed[:rebuild] = lease.applied
      unless lease.applied.dig('journal', 'interfaces') == [row]
        raise VMFaults::Error.new('inject-failed', 'The killed service did not leave its row in the route journal')
      end
      wait_until(40, 'Only-proxy mode did not come back after the service was killed') do
        proxy_running? && vm_proxy_route_tun(address)
      end
      after = observed[:after] = vm_tun_soak_counters(address)
      unless after[:name] == before[:name] && after[:index] != before[:index]
        raise VMFaults::Error.new('inject-failed', 'The rebuilt proxy interface did not keep its name under a new index')
      end
    end
    address = wait_until(10, 'The proxied site did not resolve after the service restart') do
      system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
    end
    vm_tun_soak_window(scratch, address, observed.fetch(:after), observed[:window] = {})
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed.merge(error.observed))
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end
