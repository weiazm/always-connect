# The ordinary signed App connects to the staged fixture through CertificateRelay.
require 'securerandom'
require 'socket'

OWN_TUN_NAME = 'corp-tunnel.example'.freeze
OWN_TUN_ADDRESS = '198.18.200.2'.freeze
OWN_TUN_ANSWER = '198.18.200.20'.freeze

def own_tun_dir(id)
  File.join('/Volumes/My Shared Files/output', id, 'cstp')
end

def own_tun_host_gateway?(directory)
  $own_tun_host_gateway_cache ||= {}
  return $own_tun_host_gateway_cache[directory] if $own_tun_host_gateway_cache.key?(directory)

  options_path = File.join(directory, 'options.json')
  flag = File.file?(options_path) && JSON.parse(File.read(options_path))['host_gateway'] == true
  $own_tun_host_gateway_cache[directory] = flag
rescue StandardError
  false
end

def own_tun_unlink_quietly(path)
  File.unlink(path)
rescue Errno::ENOENT, Errno::ESTALE
  nil
end

def own_tun_event_lines(directory)
  if own_tun_host_gateway?(directory) && File.file?(File.join(directory, 'ready.json'))
    stem = "events-sync-#{SecureRandom.hex(8)}"
    req = File.join(directory, "#{stem}.req")
    reply = File.join(directory, "#{stem}.jsonl")
    begin
      File.write(req, '')
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 1.0
      until File.file?(reply) || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
        sleep 0.015
      end
      return File.readlines(reply) if File.file?(reply)
    rescue StandardError
      nil
    ensure
      own_tun_unlink_quietly(req)
      own_tun_unlink_quietly(reply)
    end
  end
  path = File.join(directory, 'events.jsonl')
  return [] unless File.file?(path)

  File.readlines(path)
end

def own_tun_events(directory, event)
  own_tun_event_lines(directory).select { |line| line.end_with?("\n") }
                                .map { |line| JSON.parse(line) }.select { |item| item.fetch('event') == event }
end

# Whether this case's gateway asks for the client certificate (host.py decides).
def own_tun_certificate?(directory)
  !File.exist?(File.join(directory, 'no-client-certificate'))
end

def own_tun_gateway(directory)
  options = JSON.parse(File.read(File.join(directory, 'options.json')))
  ready = File.join(directory, 'ready.json')
  child = nil
  if options['host_gateway']
    wait_until(8, 'The host test gateway was not ready') { File.file?(ready) }
  else
    staged = File.expand_path('../../guest-python/bin/python3.12', __dir__)
    python = File.executable?(staged) ? staged : '/usr/bin/python3'
    _, _, available = Open3.capture3(python, '-I', '-B', '-c', 'import ssl, sys; sys.exit(sys.version_info < (3, 9))')
    unless available.success?
      raise VMFaults::Error.new('blocked', 'No usable guest Python; stage with a uv-managed Python 3.12 on the host')
    end
    File.unlink(ready) if File.exist?(ready)
    identity = own_tun_certificate?(directory) ? ['--require-client-cert', File.join(directory, 'ca.pem')] : []
    child = Process.spawn(python, '-I', '-B', File.join(__dir__, 'mock_cstp_gateway.py'),
                          '--port', options.fetch('gateway_port').to_s,
                          '--cert', File.join(directory, 'server.pem'), '--key', File.join(directory, 'server.key'),
                          '--expected-server-name', options.fetch('hostname'),
                          *identity, '--control-dir', directory,
                          out: File::NULL, err: File::NULL)
    wait_until(8, 'The test gateway did not start') { File.file?(ready) }
  end
  guest_tcp(options.fetch('address'), options.fetch('port'), 3, &:close)
  probe_handshakes = wait_until(5, 'The NAT TCP relay did not reach the mock gateway') do
    count = own_tun_events(directory, 'tls-handshake-failed').size
    count if count.positive?
  end
  yield "https://#{options.fetch('hostname')}:#{options.fetch('port')}", options, probe_handshakes
ensure
  if child
    begin
      Process.kill('TERM', child)
    rescue Errno::ESRCH
      nil
    end
    Process.wait(child)
  end
end

# `placeholder:` adds a second server and starts on it, so a later
# `server switch` to the test gateway starts the App's gateway lookup.
def own_tun_configure(scratch, endpoint, placeholder: false)
  snapshot = File.join(scratch, 'tunnel-settings.json')
  cli('config', 'export', snapshot, '--snapshot')
  configuration = JSON.parse(File.read(snapshot))
  servers = [{ 'id' => SecureRandom.uuid, 'name' => 'VM CSTP', 'address' => endpoint }]
  servers << { 'id' => SecureRandom.uuid, 'name' => 'VM placeholder', 'address' => OWN_TUN_PLACEHOLDER } if placeholder
  configuration.fetch('profile').merge!(
    'server' => placeholder ? OWN_TUN_PLACEHOLDER : endpoint, 'group' => '', 'autoConnectOnLaunch' => false,
    'allowNetworks' => [], 'servers' => servers
  )
  settings = configuration.fetch('settings')
  settings.merge!('dropProtection' => false, 'egressProtection' => nil,
                  'directSites' => [], 'directExceptions' => [], 'tunnelDNS' => nil, 'onDemandEnabled' => false)
  File.write(snapshot, JSON.generate(configuration))
  cli('config', 'import', snapshot, '--snapshot')
end

OWN_TUN_PLACEHOLDER = 'https://vm-placeholder.invalid'

# A first protected own-engine login without a prepared gateway address has
# a 2.5-second budget (DESIGN §68.4, §108.13). Choose the server after
# turning on protection, as a user does in the panel, and connect once the
# App's lookup reached the gateway. Requires `own_tun_configure(placeholder: true)`.
def own_tun_protect_and_wait_for_lookup(directory)
  seen = lambda do
    %w[tls-handshake-failed tls-established].sum { |event| own_tun_events(directory, event).size }
  end
  before = seen.call
  cli('drop-protection', 'on')
  # The App starts a lookup only once it sees protection on and the network direct.
  wait_until(10, 'Drop protection did not turn on') do
    status = cli_json('status')
    status.dig('drop_protection', 'on') == true && status.dig('drop_protection', 'holding') == false
  end
  sleep 1
  begin
    # A switch made while the App is still settling the new protection
    # state can be dropped; choose the server again until the lookup starts.
    looked_up = 3.times.any? do |round|
      cli('server', 'switch', 'VM placeholder') if round.positive?
      cli('server', 'switch', 'VM CSTP')
      begin
        wait_until(8, 'lookup round') { seen.call > before }
        true
      rescue StandardError
        false
      end
    end
    raise 'The App did not look up the gateway after the server was chosen' unless looked_up
  rescue StandardError => error
    lines = cli_json('logs', '--source', 'app', '--since', '3m').fetch('result').fetch('lines')
    tail = lines.last(30).map { |line| line.gsub(/\b(?:\d{1,3}\.){3}\d{1,3}\b/, 'ADDR')[0, 200] }
    raise VMFaults::Error.new('fail', error.message, { app_log_tail: tail })
  end
  sleep 1
end

def own_tun_state
  cli_json('status').fetch('connection').values_at('engine', 'state')
end

def own_tun_interface
  interfaces = command('/sbin/ifconfig', '-a').split(/(?=^\S+: flags=)/)
  match = interfaces.find { |row| row.match?(/^\s*inet #{Regexp.escape(OWN_TUN_ADDRESS)}\s/) }
  match&.match(/\A(utun\d+):/)&.[](1)
end

def own_tun_route(target = 'default')
  route = command('/sbin/route', '-n', 'get', '-inet', target)
  %w[gateway interface].map { |field| route[/^\s*#{field}:\s+(\S+)/, 1] }
end

def own_tun_network
  [own_tun_route, own_tun_route(OWN_TUN_ANSWER), command('/usr/sbin/scutil', '--dns')]
end

def own_tun_preflight(directory, options, observed)
  hostname = options.fetch('hostname')
  address = options.fetch('address')
  _, _, trust = Open3.capture3('/usr/bin/security', 'verify-cert', '-q', '-L', '-p', 'ssl',
                               '-n', hostname, '-c', File.join(directory, 'server.pem'))
  status = cli_json('status')
  router = own_tun_route.first
  gateway, interface = own_tun_route(address)
  observed[:preflight] = {
    certificate_trusted: trust.success?,
    gateway_dns_matches: system_ipv4(hostname).map(&:to_s) == [address],
    gateway_interface: interface,
    # The userspace network puts the host fixture on the guest's own subnet,
    # so the route is on-link (no gateway line) rather than via the router.
    gateway_on_physical_path: address != router && (gateway.nil? || gateway == router),
    drop_protection_on: status.dig('drop_protection', 'on'),
    firewall_holding: status.dig('drop_protection', 'holding'),
  }
  unless observed[:preflight].values_at(:certificate_trusted, :gateway_dns_matches, :gateway_interface,
                                        :gateway_on_physical_path, :drop_protection_on,
                                        :firewall_holding) == [true, true, 'en0', true, false, false]
    raise VMFaults::Error.new('blocked', 'Guest SSL trust, DNS, route or drop protection did not match the handshake preflight',
                              preflight: observed[:preflight])
  end
end

def own_tun_connected(directory, connects: 1)
  cli('wait', '--until', 'connected', '--timeout', '75')
  check(own_tun_state == %w[own connected], 'The connected engine was not OpenConnect')
  wait_until(12, 'The gateway did not see a CSTP upgrade with the expected client identity') do
    events = own_tun_events(directory, 'connected')
    events.size >= connects && events.all? { |item| item.fetch('client_certificate') == own_tun_certificate?(directory) }
  end
  tunnel = own_tun_interface
  check(tunnel && own_tun_route(OWN_TUN_ANSWER).last == tunnel, 'The test VPN address did not have a real utun route')
  _, _, ping = Open3.capture3('/sbin/ping', '-n', '-c', '1', '-W', '1500', OWN_TUN_ANSWER)
  check(ping.success?, 'The tunnel did not carry an ICMP round trip')
  tunnel
end

def own_tun_last_handshake_timeout
  path = File.expand_path('~/Library/Logs/AlwaysConnect/relay.log')
  tail = File.open(path, 'rb') do |log|
    log.seek([log.size - 8192, 0].max)
    log.read(8192).to_s.scrub
  end
  record = tail.scan(/handshake timeout \(openconnect ready: (true|false), gateway ready: (true|false)\) errno=(\w+) if=(en\d+|lo0|-)/).last
  return unless record

  { openconnect_ready: record[0] == 'true', gateway_ready: record[1] == 'true',
    gateway_errno: record[2], interface: record[3] }
rescue SystemCallError
  nil
end

def own_tun_failure_evidence(directory, probe_handshakes)
  status = begin
    cli_json('status')
  rescue StandardError
    {}
  end
  events = %w[tls-established login-username-form login-password-form approval-pending
              login-complete connected connect-rejected]
  gateway_events = begin
    events.to_h { |name| [name, own_tun_events(directory, name).size] }
  rescue StandardError
    {}
  end
  failures = begin
    own_tun_events(directory, 'tls-handshake-failed').drop(probe_handshakes)
      .group_by { |event| event.fetch('reason') }.transform_values(&:size)
  rescue StandardError
    {}
  end
  server_names = begin
    own_tun_events(directory, 'tls-server-name')
      .group_by { |event| event.fetch('outcome') }.transform_values(&:size)
  rescue StandardError
    {}
  end
  relay = begin
    Array(cli_json('logs', '--source', 'relay', '--redact').dig('result', 'lines')).last(8)
  rescue StandardError
    []
  end
  routes = {
    default: (own_tun_route rescue nil),
    tunnel_dns: (own_tun_route(OWN_TUN_ANSWER) rescue nil)
  }
  route_table = begin
    command('/usr/sbin/netstat', '-rn', '-f', 'inet').lines.drop(4)
      .map { |line| line.split.first(4).join(' ') }.first(60)
  rescue StandardError
    []
  end
  relay_log_path = File.expand_path('~/Library/Logs/AlwaysConnect/relay.log')
  relay_log = begin
    if File.file?(relay_log_path)
      File.readlines(relay_log_path, encoding: 'UTF-8').last(30).map { |line| line.scrub.strip[0, 240] }
    else
      []
    end
  rescue StandardError
    []
  end
  service_log = begin
    own_helper_log.last(70).map { |line| line[0, 240] }
  rescue StandardError
    []
  end
  { connection: status.dig('connection', 'state'), last_error: status['last_error'],
    waiting: status['waiting'], gateway_events: gateway_events,
    gateway_tls_failures: failures, tls_server_names: server_names,
    relay_handshake_timeout: (own_tun_last_handshake_timeout rescue nil),
    relay_events: relay, routes: routes, route_table: route_table,
    relay_log: relay_log, service_log: service_log }
end

# Failure diagnostics for protected-site exit checks inside a live tunnel
# (OWN-TUN-24, DNS-08): full egress status, gateway exit/DNS event counts,
# resolved addresses and routes for the protected host, plus the last curl error.
def own_tun_egress_failure_evidence(directory, host: PROXY_HOST, last_curl: nil)
  egress = begin
    cli_json('egress', 'status')
  rescue StandardError => error
    { error: safe_error(error.message) }
  end
  counts = %w[exit-trace exit-business dns doh].to_h do |name|
    [name, (own_tun_events(directory, name).size rescue nil)]
  end
  counts['dns_for_host'] = (own_tun_events(directory, 'dns').count { |row| row['name'] == host } rescue nil)
  counts['doh_for_host'] = (own_tun_events(directory, 'doh').count { |row| row['name'] == host } rescue nil)
  dig_ips = (vm_dns_a(vm_dns_dig(host, options: ['+time=2', '+tries=1'])) rescue [])
  sys_ips = (system_ipv4(host).map(&:to_s) rescue [])
  route_targets = ([DNS_TUNNEL_ANSWER] + dig_ips + sys_ips).compact.uniq
  routes = { default: (own_tun_route rescue nil) }
  route_targets.each { |ip| routes[ip] = (own_tun_route(ip) rescue nil) }
  evidence = {
    egress_status: egress,
    gateway_egress_events: counts,
    protected_host: { host: host, dig_a: dig_ips, system_ipv4: sys_ips, routes: routes }
  }
  evidence[:last_curl] = last_curl if last_curl
  evidence
end

def own_tun_dns(directory, options)
  seen = own_tun_events(directory, 'dns').count { |event| event['name'] == OWN_TUN_NAME }
  wait_until(10, 'The system resolver did not use the tunnel DNS') do
    system_ipv4(OWN_TUN_NAME).map(&:to_s).include?(OWN_TUN_ANSWER) &&
      own_tun_events(directory, 'dns').count { |event| event['name'] == OWN_TUN_NAME } > seen
  end
  check(vm_dns_events(options.fetch('physical_dns'), OWN_TUN_NAME).empty?,
        'The physical DNS peer received a tunnel-only lookup')
end

def own_tun_proxy(scratch, tunnel)
  address = wait_until(12, 'DNS did not return the proxy synthetic address') do
    system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
  end
  # DNS answers for a proxied site a moment before its route is in, so that no
  # connection starts towards the real address meanwhile.
  proxy = wait_until(5, 'The proxied address did not get its route') { vm_proxy_route_tun(address) }
  check(proxy != tunnel && proxy != 'en0', 'Tunnel, proxy and physical interfaces were not distinct')
  check(command('/sbin/ifconfig', 'en0').match?(/^\s*inet /), 'Physical Ethernet interface was inactive')
  body, _, status = proxy_curl(scratch)
  check(status.success? && body.strip == PROXY_ORIGIN, 'HTTPS did not cross the SOCKS5 proxy')
  proxy
end

def own_tun_capture(directory, phase)
  request = File.join(directory, "#{phase}.request")
  File.write(request, '')
  wait_until(10, "Packet observer did not start #{phase}") { File.file?(File.join(directory, "#{phase}.ready")) }
  begin
    yield
  ensure
    File.write(File.join(directory, "#{phase}.stop"), '')
  end
  reply = File.join(directory, "#{phase}.json")
  wait_until(10, "Packet observer did not finish #{phase}") { File.file?(reply) }
  result = JSON.parse(File.read(reply))
  check(result.fetch('drops').zero?, 'Packet observer lost packets')
  result.fetch('packets')
end

def own_tun_drop(directory, options, scratch, tunnel)
  proxy = own_tun_proxy(scratch, tunnel)
  File.write(File.join(directory, 'reject-connect'), '')
  File.write(File.join(directory, 'drop-tunnel'), '')
  wait_until(12, 'The gateway did not forcibly drop the CSTP tunnel') do
    !own_tun_events(directory, 'tunnel-dropped').empty?
  end
  File.unlink(File.join(directory, 'drop-tunnel'))
  begin
    cli('wait', '--until', 'holding', '--timeout', '50')
  rescue GuestCommandFailed => error
    status = cli_json('status')
    rules_confirmed = proxy_checkup.dig('protection.rules', 'passed') == true
    probe_exit = nil
    packets = own_tun_capture(directory, 'holding') do
      probe_exit = protection_https(options.fetch('public_probe'), seconds: 3)
    end
    raise VMFaults::Error.new('fail', safe_error(error.message),
                              { reconnect_blocking: { state: status.dig('connection', 'state'),
                                                       reported_holding: status.dig('drop_protection', 'holding'),
                                                       rules_confirmed: rules_confirmed,
                                                       https_blocked: protection_curl_is_blocked(probe_exit),
                                                       physical_probe_packets: packets } })
  end
  check(cli_json('status').dig('drop_protection', 'holding') == true, 'Expected a protection hold')
  check(proxy_checkup.dig('protection.rules', 'passed') == true, 'The loaded pf rule chain did not pass checkup')
  packets = own_tun_capture(directory, 'holding') do
    code = protection_https(options.fetch('public_probe'), seconds: 3)
    check(protection_curl_is_blocked(code), 'Public HTTPS was not blocked during holding')
    check(cli_json('status').dig('drop_protection', 'holding') == true, 'Protection released during the probe')
  end
  check(packets.zero?, 'The physical interface carried forbidden probe packets')
  wait_until(20, 'The guest did not try to reconnect while the gateway rejected CONNECT') do
    !own_tun_events(directory, 'connect-rejected').empty?
  end
  File.unlink(File.join(directory, 'reject-connect'))
  recovered = own_tun_connected(directory, connects: 2)
  own_tun_dns(directory, options)
  active_proxy = own_tun_proxy(scratch, recovered)
  { proxy_interface: proxy, recovered_vpn_interface: recovered, recovered_proxy_interface: active_proxy,
    pf_holding: true, forbidden_probe_packets: packets }
end

def own_tun_exercise(id, scratch, proxy:)
  directory = own_tun_dir(id)
  baseline = own_tun_network
  check(baseline.first.last == 'en0', 'Expected a direct IPv4 baseline on en0')
  observed = { physical_interface: 'en0' }
  own_tun_gateway(directory) do |endpoint, options, probe_handshakes|
    own_tun_configure(scratch, endpoint)
    physical_dns = command('/usr/sbin/ipconfig', 'getifaddr', 'en0').strip
    probe_name = 'example.com'
    initial_queries = vm_dns_events(options.fetch('physical_dns'), probe_name).size
    answer = vm_dns_dig(probe_name, server: physical_dns)
    check(vm_dns_a(answer) == ['203.0.113.32'] &&
          vm_dns_events(options.fetch('physical_dns'), probe_name).size > initial_queries,
          'The physical DNS fixture did not record the control query')
    if proxy
      observed[:baseline_probe_packets] = own_tun_capture(directory, 'direct') do
        check(protection_https(options.fetch('public_probe'), seconds: 5).zero?, 'Direct HTTPS control failed')
      end
      check(observed[:baseline_probe_packets].positive?, 'Packet observer missed the direct HTTPS control')
    end
    exercise = lambda do |_ports = nil|
      proxy_utun_before = nil
      proxy_addr_before = nil
      begin
        if proxy
          # Folded from IMM-08: verify proxy-only -> tunnel -> proxy-only handoff preserves proxy utun.
          observed[:phase] = 'proxy-only-before-handoff'
          vm_proxy_on
          proxy_addr_before = wait_until(12, 'Proxy-only did not assign synthetic IP before tunnel handoff') do
            system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
          end
          proxy_utun_before = wait_until(8, 'Proxy utun missing before tunnel handoff') do
            vm_proxy_route_tun(proxy_addr_before)
          end
          body1, _, st1 = proxy_curl(scratch)
          check(st1.success? && body1.strip == PROXY_ORIGIN, 'Proxy-only HTTPS failed before tunnel handoff')
        end
        observed[:phase] = 'handshake-preflight'
        own_tun_preflight(directory, options, observed)
        observed[:phase] = 'initial-connect'
        cli('connect')
        tunnel = own_tun_connected(directory)
        observed[:phase] = 'tunnel-dns'
        own_tun_dns(directory, options)
        observed.merge!(engine: 'own', vpn_interface: tunnel, client_certificate: true,
                        tunnel_dns_answer: OWN_TUN_ANSWER, physical_dns_queries: 0, icmp_echo: true)
        rows = proxy_checkup
        checks = %w[connection.default_route connection.bound_route dns.company]
        check(checks.all? { |name| rows.dig(name, 'passed') == true }, 'Tunnel route or DNS path failed checkup')
        observed[:checkup] = checks
        if proxy
          proxy_utun_during = wait_until(8, 'Proxy utun route lost after connecting tunnel') do
            vm_proxy_route_tun(proxy_addr_before)
          end
          check(proxy_utun_during == proxy_utun_before,
                "Proxy utun changed across proxy->tunnel handoff (#{proxy_utun_before} -> #{proxy_utun_during})")
          body2, _, st2 = proxy_curl(scratch)
          check(st2.success? && body2.strip == PROXY_ORIGIN, 'Proxy HTTPS failed after handoff into tunnel')
          observed[:phase] = 'protected-reconnect'
          cli('drop-protection', 'on')
          check(proxy_checkup.dig('protection.rules', 'passed') == true, 'Protection was not active before injection')
          observed.merge!(own_tun_drop(directory, options, scratch, tunnel))
          observed[:phase] = 'tunnel-to-proxy-only-handoff'
          cli('disconnect')
          cli('wait', '--until', 'disconnected', '--timeout', '20')
          proxy_utun_after = wait_until(8, 'Proxy utun lost after disconnecting tunnel') do
            vm_proxy_route_tun(proxy_addr_before)
          end
          check(proxy_utun_after == proxy_utun_before,
                "Proxy utun changed across tunnel->proxy handoff (#{proxy_utun_before} -> #{proxy_utun_after})")
          body3, _, st3 = proxy_curl(scratch)
          check(st3.success? && body3.strip == PROXY_ORIGIN, 'Proxy HTTPS failed after returning to proxy-only')
          observed[:proxy_handoff_preserved] = true
        end
      rescue StandardError
        observed.merge!(own_tun_failure_evidence(directory, probe_handshakes))
        raise
      ensure
        failure = $!
        begin
          cli('disconnect')
          vm_proxy_off if proxy
          cli('wait', '--until', 'direct', '--timeout', '20')
        rescue StandardError => cleanup
          observed[:disconnect_failure] = safe_error(cleanup.message)
          raise unless failure
        end
      end
    end
    proxy ? with_proxy_fixture(scratch, &exercise) : exercise.call
  end
  wait_until(15, 'Routes, interface or system DNS did not return to direct mode') do
    own_tun_state.last == 'disconnected' && !own_tun_interface && !vm_proxy_tun_present? &&
      own_tun_network == baseline && online?
  end
  observed.delete(:phase)
  observed.merge(routes_restored: true, dns_restored: true)
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, error.message, (observed || {}).merge(error.observed || {}))
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), (observed || {}).merge(stage_failure: safe_error(error.message)))
end

def case_own_tun_01(scratch)
  own_tun_exercise('OWN-TUN-01', scratch, proxy: false)
end

def case_own_tun_02(scratch)
  own_tun_exercise('OWN-TUN-02', scratch, proxy: true)
end
