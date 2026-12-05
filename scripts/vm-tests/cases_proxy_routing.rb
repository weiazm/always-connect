# Guest-only cases. Load after the common and proxy case helpers and run inside
# the guest's alwaysconnect run. Both peers are supplied by fixtures.rb.

def vm_proxy_routing_requests(scratch)
  path = File.join(scratch, 'proxy-requests.jsonl')
  return [] unless File.file?(path)

  File.readlines(path).select { |line| line.end_with?("\n") }.map { |line| JSON.parse(line) }
end

def vm_proxy_routing_new_requests(scratch, before)
  after = vm_proxy_routing_requests(scratch)
  check(after.take(before.size) == before, 'The fixture request log was replaced or truncated')
  after.drop(before.size)
end

def vm_proxy_routing_visit(scratch, transport)
  address = address_after_rule_change(PROXY_HOST, synthetic: true)
  before = vm_proxy_routing_requests(scratch)
  https_exit = vm_proxy_https(scratch, PROXY_HOST, address)
  requests = vm_proxy_routing_new_requests(scratch, before)
  request = requests.first
  check(requests.size == 1 && request.values_at('transport', 'host', 'port') == [transport, PROXY_HOST, 443],
        "Expected one #{transport} CONNECT carrying the fixture hostname and no CONNECT on another peer")
  { transport: request.fetch('transport'), target: request.fetch('host'), port: request.fetch('port'),
    https_exit: https_exit, fixture_requests: requests.size }
end

def case_prx_03(scratch)
  vm_case_proxy_fixture(scratch) do |fixture|
    { 'socks5' => 'proxy', 'http' => 'http_proxy' }.to_h do |transport, listener|
      vm_proxy_settings(scratch) do |settings|
        route = settings.fetch('proxyRoutes').fetch(0)
        route['kind'] = transport
        route['port'] = fixture.fetch(listener)
        # Applying the snapshot avoids the switch's separate health CONNECT.
        settings['proxiesPaused'] = false
      end
      wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
      observed = vm_proxy_routing_visit(scratch, transport)
      vm_proxy_off
      [transport, observed]
    end
  end
end

def case_prx_04(scratch)
  vm_case_proxy_fixture(scratch) do |fixture|
    port = fixture.fetch('http_proxy')
    check(port.is_a?(Integer) && (1..65_535).cover?(port) && port != fixture.fetch('proxy'),
          'The fixture did not publish a separate HTTP proxy listener')
    vm_proxy_settings(scratch) do |settings|
      settings.fetch('proxyRoutes') << { id: SecureRandom.uuid, name: 'VM HTTP CONNECT', kind: 'http',
                                        host: '127.0.0.1', port: port, sites: [PROXY_RULE], enabled: true }
    end
    vm_proxy_on
    before = vm_proxy_routing_visit(scratch, 'socks5')

    proxy_config('proxy.exceptions', [PROXY_RULE])
    check(setting('proxy.0.exceptions') == [PROXY_RULE], 'The first proxy exception was not saved')
    # Allow the documented reroute coalescing window before the single measured request.
    sleep 1.1
    after = vm_proxy_routing_visit(scratch, 'http')
    { before_exception: before.merge(other_proxy_requests: 0),
      after_exception: after.merge(other_proxy_requests: 0) }
  end
end

def vm_proxy_routing_control_addresses
  Timeout.timeout(6) { system_ipv4(PROBE_HOST) }.select(&:ipv4?).uniq.sort_by(&:to_i)
end

def case_prx_05(scratch)
  vm_case_proxy_fixture(scratch) do
    baseline = vm_proxy_routing_control_addresses
    check(!baseline.empty? && baseline.none? { |address| SYNTHETIC.include?(address) },
          'Missing ordinary IPv4 answers for the registered direct HTTPS control')
    vm_proxy_on
    resolved = vm_proxy_routing_control_addresses
    check(resolved == baseline, 'The nonmatching control did not retain its ordinary IPv4 answers')

    # The matching canary proves the recorder is observing production proxy traffic.
    vm_proxy_routing_visit(scratch, 'socks5')
    before = vm_proxy_routing_requests(scratch)
    output, _, status = https_probe('--ipv4', '--output', File::NULL, '--write-out', "%{remote_ip}\n%{http_code}\n")
    check(status.success?, 'Direct HTTPS failed for the registered control site')
    address, http = output.lines(chomp: true)
    check(resolved.map(&:to_s).include?(address) && http&.match?(/\A[23]\d\d\z/),
          'HTTPS did not use an ordinary address reported by the system resolver')

    default = command('/sbin/route', '-n', 'get', 'default')[/^\s*interface:\s+(\S+)/, 1]
    actual = command('/sbin/route', '-n', 'get', address)[/^\s*interface:\s+(\S+)/, 1]
    check(default&.match?(/\Aen\d+\z/) && actual == default, 'The control address did not use the default Ethernet interface')
    check(proxy_running?, 'Only-proxy mode stopped before the direct path was observed')
    requests = vm_proxy_routing_new_requests(scratch, before)
    check(requests.empty?, 'The proxy fixture recorded a request during the nonmatching HTTPS visit')
    { resolver_addresses: resolved.map(&:to_s), connected_address: address, http_status: Integer(http, 10),
      interface: actual, default_interface: default, proxy_requests: requests.size }
  end
end

public :case_prx_03, :case_prx_04, :case_prx_05
