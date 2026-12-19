# Guest-only cases. Load after guest.rb's common and proxy helpers and run
# network-changing cases inside the guest's bounded `alwaysconnect run`.

VM_PROXY_CONTROL_HOST = 'vm-local.example'.freeze
VM_PROXY_CONTROL_RULE = "full:#{VM_PROXY_CONTROL_HOST}".freeze
VM_PROXY_DIRECT_IP = '203.0.113.31'.freeze
VM_PROXY_DIRECT_ORIGIN = 'alwaysconnect-guest-direct-origin'.freeze
VM_EGRESS_RULE = 'VM exit rule'.freeze

def vm_proxy_now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def vm_proxy_settings(scratch)
  path = File.join(scratch, "case-snapshot-#{SecureRandom.hex(8)}.json")
  cli('config', 'export', path, '--snapshot')
  snapshot = JSON.parse(File.read(path))
  yield snapshot.fetch('settings')
  File.write(path, JSON.generate(snapshot))
  cli('config', 'import', path, '--snapshot')
ensure
  File.unlink(path) if path && File.exist?(path)
end

def vm_proxy_restore_settings(scratch)
  path = File.join(scratch, 'case-original-settings.json')
  cli('config', 'export', path, '--snapshot')
  yield
ensure
  if path && File.file?(path)
    cli('config', 'import', path, '--snapshot')
    File.unlink(path)
  end
end

def vm_case_proxy_fixture(scratch, **options, &block)
  check(cli_json('status').dig('connection', 'state') == 'disconnected', 'Proxy cases require a disconnected guest')
  vm_proxy_restore_settings(scratch) { with_proxy_fixture(scratch, **options, &block) }
end

def vm_proxy_on
  cli('split', 'proxy', 'on')
  wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
end

def vm_proxy_off
  cli('split', 'proxy', 'off')
  wait_until(12, 'Only-proxy mode did not stop') { !proxy_running? }
end

def vm_proxy_https(scratch, host, address, port: 443)
  body, _, status = proxy_curl(scratch, '--ipv4', '--resolve', "#{host}:#{port}:#{address}", host: host, port: port)
  check(status.success? && body.strip == PROXY_ORIGIN, "Expected fixture HTTPS response (curl #{status.exitstatus})")
  status.exitstatus
end

def vm_proxy_denied(scratch, host, address)
  started = vm_proxy_now
  _, _, status = proxy_curl(scratch, '--ipv4', '--resolve', "#{host}:443:#{address}", host: host)
  elapsed = vm_proxy_now - started
  check([7, 35, 52, 55, 56].include?(status.exitstatus),
        "Expected a transport failure (curl #{status.exitstatus})")
  { curl_exit: status.exitstatus, elapsed_ms: (1000 * elapsed).round }
end

def vm_proxy_dns_queries(scratch)
  path = File.join(scratch, 'dns-queries.jsonl')
  return [] unless File.file?(path)

  File.readlines(path).select { |line| line.end_with?("\n") }.map { |line| JSON.parse(line) }
end

def vm_proxy_fixture_ip(host, expected)
  addresses = Timeout.timeout(6) { system_ipv4(host) }.map(&:to_s)
  check(addresses == [expected], 'The system resolver did not return the staged direct origin address')
  expected
end

def vm_proxy_direct_stream(scratch, host, address)
  stream = fixture_stream(scratch, host, address)
  vm_proxy_request(stream, host, expected: VM_PROXY_DIRECT_ORIGIN)
  stream
rescue StandardError
  stream&.close
  raise
end

def vm_proxy_request(stream, host, expected: PROXY_ORIGIN)
  Timeout.timeout(5) do
    stream.write("GET / HTTP/1.1\r\nHost: #{host}\r\nConnection: keep-alive\r\n\r\n")
    check(stream.gets.to_s.start_with?('HTTP/1.1 200 '), 'Fixture did not return HTTP 200')
    length = nil
    while (header = stream.gets) && header != "\r\n"
      length = Integer(header.split(':', 2).last) if header.downcase.start_with?('content-length:')
    end
    check(length && (1..256).cover?(length) && stream.read(length).to_s.strip == expected,
          'Fixture returned the wrong body')
  end
end

def vm_egress_level(level)
  wait_until(8, "Exit protection did not report #{level}") do
    status = vm_egress_status
    status if status['active'] == true && status['level'] == level
  end
end

def vm_egress_enable(*rules)
  cli('drop-protection', 'on')
  vm_egress_set_rules(*rules)
  cli('egress', 'set', 'on')
  wait_until(12, 'Exit protection did not become active') do
    status = vm_egress_status
    status['on'] == true && status['active'] == true
  end
end

def case_prx_12(scratch)
  vm_case_proxy_fixture(scratch) do
    upstream = vm_proxy_fixture_ip(HYSTERIA_TARGET, '127.0.0.1')
    route = command('/sbin/route', '-n', 'get', upstream)[/^\s*interface: (\S+)/, 1]
    check(route == 'lo0', 'The synthetic proxy server is not on the direct loopback route')
    vm_proxy_settings(scratch) do |settings|
      proxy = settings.fetch('proxyRoutes').fetch(0)
      proxy['host'] = HYSTERIA_TARGET
      proxy['sites'] = [PROXY_RULE, "full:#{HYSTERIA_TARGET}"]
    end
    vm_proxy_on
    vm_proxy_fixture_ip(HYSTERIA_TARGET, upstream)
    visit = vm_proxy_routing_visit(scratch, 'socks5')
    { upstream_host: HYSTERIA_TARGET, upstream_interface: route, upstream_address: upstream,
      proxied_origin: visit }
  end
end

def prx_13_health(expected, evidence, observed)
  split = cli_case_result('split', 'status')
  rows = split['proxy_health']
  evidence[:proxy_count] = split['proxy_count'] if split['proxy_count'].is_a?(Integer)
  evidence[:proxy_running] = split['proxy_running'] == true
  evidence[:split] = Array(rows).grep(Hash).map do |row|
    index = row['proxy_index']
    state = row['state']
    { proxy_index: index.is_a?(Integer) ? index : nil,
      state: %w[ok failing unknown].include?(state) ? state : nil }
  end
  checkup = cli_case_result('checkup').fetch('items').select { |item| item['id'] == 'proxy.health' }
  evidence[:checkup] = checkup.map do |row|
    index = row['proxy_index']
    { proxy_index: index.is_a?(Integer) ? index : nil, passed: row['passed'] == true,
      informational: row['informational'] == true, warning: row['warning'] == true }
  end
  expected_rows = expected.each_with_index.map { |state, index| { 'proxy_index' => index + 1, 'state' => state } }
  unless evidence[:proxy_count] == expected.size && evidence[:proxy_running] && rows == expected_rows
    raise VMFaults::Error.new('fail', 'Split status did not report the observed SOCKS5 health by index', observed)
  end
  actual = checkup.map { |row| row.values_at('proxy_index', 'passed', 'informational') }
  expected_checks = expected.each_with_index.map { |state, index| [index + 1, state == 'ok', false] }
  unless actual.size == expected_checks.size && expected_checks.all? { |row| actual.include?(row) }
    raise VMFaults::Error.new('fail', 'Checkup proxy health did not agree with the observed SOCKS5 traffic', observed)
  end
end

def case_prx_13(scratch)
  observed = {}
  stage = 'fixture setup'
  second = File.join(scratch, 'second-socks')
  FileUtils.mkdir(second)
  hits = lambda do |directory, host|
    vm_proxy_routing_requests(directory).count { |row| row.values_at('transport', 'host', 'port') == ['socks5', host, 443] }
  end
  vm_case_proxy_fixture(scratch) do |fixture|
    second_port = fixture.fetch('second_proxy')
    check(second_port != fixture.fetch('proxy'), 'Expected distinct SOCKS5 listeners')
    alternate_host = 'example.com'
    vm_proxy_settings(scratch) do |settings|
      settings.fetch('proxyRoutes') << { id: SecureRandom.uuid, name: 'VM second SOCKS5', kind: 'socks5',
                                        host: '127.0.0.1', port: second_port, sites: ["full:#{alternate_host}"],
                                        enabled: true }
      settings['proxiesPaused'] = false
    end
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    addresses = [PROXY_HOST, alternate_host].map { |host| address_after_rule_change(host, synthetic: true) }
    check(addresses.uniq.size == 2, 'The two targets did not get distinct synthetic addresses')
    stage = 'two live fixture requests'
    baseline = observed[:baseline] = {}
    baseline[:https_exits] = [vm_proxy_https(scratch, PROXY_HOST, addresses[0]),
                             vm_proxy_https(scratch, alternate_host, addresses[1])]
    baseline[:matching_connects] = [hits.call(scratch, PROXY_HOST), hits.call(second, alternate_host)]
    check(baseline[:matching_connects] == [1, 1], 'Both SOCKS5 listeners did not carry their own target')
    stage = 'baseline health'
    prx_13_health(%w[ok ok], baseline, observed)
    yield('healthy', baseline) if block_given?

    stage = 'one SOCKS5 listener stopped answering'
    File.write(File.join(second, 'proxy-down'), '')
    smoke_verify_socks_outage(second_port)
    outage = observed[:outage] = { stopped_proxy_index: 2, socks_greeting_failed: true }
    prior = [scratch, second].map { |dir| vm_proxy_routing_requests(dir) }
    outage[:failed_https] = vm_proxy_denied(scratch, alternate_host, addresses[1])
    outage[:healthy_https_exit] = vm_proxy_https(scratch, PROXY_HOST, addresses[0])
    new_requests = [scratch, second].zip(prior).map { |dir, before| vm_proxy_routing_new_requests(dir, before) }
    outage[:connects_by_peer] = new_requests.map(&:size)
    check(outage[:connects_by_peer] == [1, 0] &&
          new_requests[0][0].values_at('transport', 'host', 'port') == ['socks5', PROXY_HOST, 443],
          'The healthy listener did not carry only its own target during the outage')
    stage = 'mixed health'
    prx_13_health(%w[ok failing], outage, observed)
    yield('mixed', outage) if block_given?
    stage = 'fixture cleanup'
  end
  observed
rescue VMFaults::Error
  raise
rescue StandardError
  raise VMFaults::Error.new('fail', "PRX-13 failed during #{stage}", observed)
end

def case_egr_11(scratch)
  vm_case_proxy_fixture(scratch) do |fixture|
    vm_proxy_on
    target = address_after_rule_change(PROXY_HOST, synthetic: true)
    affected = fixture_stream(scratch, PROXY_HOST, target)
    unchanged = Socket.tcp('127.0.0.1', fixture.fetch('http'), connect_timeout: 3)
    vm_proxy_request(affected, PROXY_HOST)
    vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)

    vm_egress_enable(vm_egress_rule)
    check(stream_ended?(affected), 'The connection to the now-protected target remained open')
    vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)

    # The stock origin reports a location outside this rule's allowed set.
    # Require a new verdict after opening the new protected connection.
    before = vm_egress_level('unknown')
    check(before.fetch('alerts').empty?, 'Exit protection already had a verdict before the new connection')
    denied = vm_proxy_denied(scratch, PROXY_HOST, target)
    after = vm_egress_level('partial')
    alerts = after.fetch('alerts')
    check(alerts.size == 1 && alerts.first.fetch('rule').is_a?(Integer), 'No exit rule recorded the new blocked connection')
    vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)
    { protected_stream: 'closed', before_level: before.fetch('level'), after_level: after.fetch('level'),
      rule_id: alerts.first.fetch('rule'), new_protected_connection: denied, same_control_stream_responses: 3 }
  ensure
    affected&.close
    unchanged&.close
    vm_egress_set_rules
  end
end

def vm_egress_rule
  { name: VM_EGRESS_RULE, rules: [PROXY_RULE], countries: ['US'], enabled: true, when_unverified: 'block' }
end

def vm_egress_set_rules(*rules)
  cli('config', 'set', 'egress.rule', JSON.generate(rules))
end

def vm_egress_status
  cli_json('egress', 'status').fetch('result')
end

def vm_hysteria_client_pids
  binary = '/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy'
  output, _, status = Open3.capture3('/usr/bin/pgrep', '-f', "^#{Regexp.escape(binary)} run -c stdin( |$)")
  check([0, 1].include?(status.exitstatus), 'Could not inspect managed proxy engine PIDs')
  output.split.map { |pid| Integer(pid, 10) }
end

def vm_hysteria_server(scratch, port, fixture, udp_port: nil, setup_status: 'blocked')
  certificate = File.expand_path('../../fixture-cert.pem', __dir__)
  key = File.expand_path('../../fixture-key.pem', __dir__)
  check(File.file?(certificate) && File.file?(key), 'The staged guest fixture TLS files are missing')
  config = File.join(scratch, 'hysteria-case.json')
  rules = [
    { domain_suffix: [HYSTERIA_TARGET], port: [fixture.fetch('tls')], action: 'route',
      outbound: 'direct', override_address: '127.0.0.1' }
  ]
  outbounds = [{ type: 'direct', tag: 'direct' }, { type: 'block', tag: 'block' }]
  if udp_port
    rules << { domain_suffix: [HYSTERIA_TARGET], port: [udp_port], action: 'route', outbound: 'fixture_udp' }
    outbounds << { type: 'socks', tag: 'fixture_udp', server: '127.0.0.1', server_port: fixture.fetch('proxy') }
  end
  settings = {
    log: { level: 'info', timestamp: true },
    inbounds: [{
      type: 'hysteria2', tag: 'hy2-in', listen: '127.0.0.1', listen_port: port,
      users: [{ password: 'vm-fixture-auth' }],
      tls: { enabled: true, certificate_path: certificate, key_path: key }
    }],
    outbounds: outbounds,
    route: { rules: rules, final: 'block' }
  }
  File.open(config, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.write(JSON.generate(settings)) }
  log = File.join(scratch, 'hysteria-case.log')
  binary = ENV['ALWAYSCONNECT_VM_PROXY_TEST_SERVER']
  binary = File.expand_path('../../sing-box-test-server', __dir__) if binary.nil? || binary.empty?
  begin
    check(File.executable?(binary), 'The staged test-only sing-box server binary is missing')
    pid = Process.spawn(binary, 'run', '-c', config, out: log, err: [:child, :out])
    wait_until(8, 'The local Hysteria2 server did not start') do
      if Process.waitpid(pid, Process::WNOHANG)
        pid = nil
        raise 'The local Hysteria2 server exited during startup'
      end
      File.read(log).include?('sing-box started')
    end
  rescue RuntimeError, SystemCallError => error
    raise VMFaults::Error.new(setup_status, safe_error(error.message))
  end
  yield log, pid
ensure
  if pid
    begin
      Process.kill('TERM', pid)
      Timeout.timeout(2) { Process.wait(pid) }
    rescue Timeout::Error
      begin
        Process.kill('KILL', pid)
      rescue Errno::ESRCH
        # The server exited after the timeout.
      ensure
        Process.wait(pid)
      end
    rescue Errno::ESRCH
      Process.wait(pid)
    end
  end
  File.unlink(config) if config && File.exist?(config)
end

def vm_hysteria_fixture(scratch)
  port = UDPSocket.open do |socket|
    socket.bind('127.0.0.1', 0)
    socket.addr[1]
  end
  vm_case_proxy_fixture(scratch, sites: ["full:#{HYSTERIA_TARGET}"], hysteria_port: port) do |fixture|
    yield fixture, port
  end
end

def vm_with_hysteria_fixture(scratch, udp_port: nil)
  vm_hysteria_fixture(scratch) do |fixture, port|
    vm_hysteria_server(scratch, port, fixture, udp_port: udp_port) do |log|
      vm_proxy_on
      address = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
      yield fixture, address, log
    end
  end
end

def case_hy_06(scratch)
  vm_with_hysteria_fixture(scratch) do |fixture, address|
    vm_proxy_settings(scratch) do |settings|
      settings.fetch('proxyRoutes') << { id: SecureRandom.uuid, name: 'VM Unrelated SOCKS5', kind: 'socks5',
                                        host: '127.0.0.1', port: fixture.fetch('proxy'),
                                        sites: ['full:vm-unmatched.example'], enabled: true }
    end
    vm_proxy_https(scratch, HYSTERIA_TARGET, address, port: fixture.fetch('tls'))
    before = vm_hysteria_client_pids
    check(before.size == 1, 'Expected exactly one managed Hysteria2 client')
    new_rules = [VM_PROXY_CONTROL_RULE]
    cli('config', 'set', 'proxy.rules', JSON.generate(name: 'VM Unrelated SOCKS5', value: new_rules))
    check(setting('proxy.1.rules') == new_rules, 'The unrelated proxy rule was not saved')
    # Sample the managed process across the reroute coalescing window.
    finish = vm_proxy_now + 2
    loop do
      check(vm_hysteria_client_pids == before, 'The managed Hysteria2 client PID changed with an unrelated rule')
      break if vm_proxy_now >= finish

      sleep 0.2
    end
    https_exit = vm_proxy_https(scratch, HYSTERIA_TARGET, address, port: fixture.fetch('tls'))
    after = vm_hysteria_client_pids
    check(after == before, 'The managed Hysteria2 client PID changed before the next request')
    { client_pid_before: before.first, client_pid_after: after.first, https_exit: https_exit }
  end
end

def vm_hysteria_transport(scratch)
  UDPSocket.open do |origin|
    origin.bind('127.0.0.1', 0)
    udp_port = origin.addr[1]
    File.write(File.join(scratch, 'hysteria-udp-origin-port'), udp_port.to_s)
    vm_with_hysteria_fixture(scratch, udp_port: udp_port) do |fixture, address|
      path = block_given? ? yield(address) : {}
      https_exit = vm_proxy_https(scratch, HYSTERIA_TARGET, address, port: fixture.fetch('tls'))
      reply = UDPSocket.open do |udp|
        probe = "fixture-datagram-#{SecureRandom.hex(8)}"
        udp.connect(address.to_s, udp_port)
        udp.send(probe, 0)
        unless IO.select([origin], nil, nil, 5)
          evidence = { synthetic_address: address.to_s, https_exit: https_exit, udp_origin_port: udp_port,
                       fixture_forward_attempted: File.exist?(File.join(scratch, 'hysteria-udp-forward-attempt')) }
          raise VMFaults::Error.new('fail', 'The Hysteria2 UDP origin received no datagram', evidence)
        end
        request, sender = origin.recvfrom(128)
        check(request == probe && sender[3] == '127.0.0.1', 'Unexpected datagram at the Hysteria2 UDP origin')
        origin.send(PROXY_ORIGIN, 0, sender[3], sender[1])
        check(IO.select([udp], nil, nil, 5), 'UDP through Hysteria2 did not receive a fixture response')
        udp.recv(128)
      end
      check(reply == PROXY_ORIGIN, 'UDP through Hysteria2 returned the wrong fixture response')
      path.merge(synthetic_address: address.to_s, https_exit: https_exit, https_body: PROXY_ORIGIN,
                 origin_udp_datagrams: 1, udp_reply: reply)
    end
  end
end

def case_hy_01(scratch)
  vm_hysteria_transport(scratch)
end

def vm_hysteria_synthetic_address
  addresses = Timeout.timeout(6) { system_ipv4(HYSTERIA_TARGET) }
  check(addresses.size == 1 && SYNTHETIC.include?(addresses.first),
        'The system resolver did not return only a Hysteria2 synthetic address')
  addresses.first
end

def vm_hysteria_proxy_status
  status = cli_json('status')
  split = status.fetch('split').slice('proxy', 'proxy_running')
  check(status.dig('connection', 'state') == 'disconnected' && split.values_at('proxy', 'proxy_running') == [true, true],
        'Only-proxy mode did not stay enabled and running with VPN disconnected')
  split
end

def vm_hysteria_https_sample(scratch, port, limit)
  address = vm_hysteria_synthetic_address
  started = vm_proxy_now
  body, _, status = proxy_curl(scratch, '--ipv4', '--resolve', "#{HYSTERIA_TARGET}:#{port}:#{address}",
                              '--max-time', format('%.3f', limit), host: HYSTERIA_TARGET, port: port)
  { address: address.to_s, curl_exit: status.exitstatus, elapsed_ms: (1000 * (vm_proxy_now - started)).round,
    response_bytes: body.bytesize, fixture_body: body.strip == PROXY_ORIGIN }
end

def case_hy_02(scratch)
  observed = {}
  connections = File.join(scratch, 'origin-connections')
  File.write(connections, '')
  vm_hysteria_fixture(scratch) do |fixture, port|
    origin_port = fixture.fetch('tls')
    direct = address_after_rule_change(HYSTERIA_TARGET, synthetic: false)
    check(direct.to_s == '127.0.0.1', 'The guest DNS fixture did not return the direct origin')
    vm_proxy_https(scratch, HYSTERIA_TARGET, direct, port: origin_port)
    check(File.readlines(connections).size == 1, 'The HTTPS origin did not count the direct control')

    vm_hysteria_server(scratch, port, fixture) do |log, pid|
      vm_proxy_on
      address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
      address = vm_hysteria_synthetic_address
      https_exit = vm_proxy_https(scratch, HYSTERIA_TARGET, address, port: origin_port)
      observed[:baseline] = { server_pid: pid, address: address.to_s,
                              curl_exit: https_exit,
                              proxy: vm_hysteria_proxy_status, client_pids: vm_hysteria_client_pids }
      check(observed[:baseline][:client_pids].size == 1 && vm_hysteria_connection_times(log).any?,
            'Expected one authenticated managed proxy engine connected to the first server')
    end

    # The first server has been reaped. Verify the exact UDP listener is gone.
    begin
      UDPSocket.open { |socket| socket.bind('127.0.0.1', port) }
    rescue Errno::EADDRINUSE
      raise VMFaults::Error.new('inject-failed', 'The stopped Hysteria2 server port was still occupied')
    end
    observed[:server_udp_port] = port
    outage = { started_at: Time.now.utc.iso8601, probes: [], proxy_before: vm_hysteria_proxy_status }
    observed[:outage] = outage
    origin_before = File.readlines(connections).size
    stopped_at = vm_proxy_now
    until vm_proxy_now >= stopped_at + 30
      outage[:probes] << vm_hysteria_https_sample(scratch, origin_port, 5)
      remaining = stopped_at + 30 - vm_proxy_now
      sleep [2, remaining].min if remaining.positive?
    end
    # The direct control proves the origin stayed up. Subtract its single accept.
    outage[:direct_control_exit] = vm_proxy_https(scratch, HYSTERIA_TARGET, direct, port: origin_port)
    outage[:origin_accepts] = File.readlines(connections).size - origin_before - 1
    outage[:proxy_after] = vm_hysteria_proxy_status
    outage[:ended_at] = Time.now.utc.iso8601
    outage[:elapsed_ms] = (1000 * (vm_proxy_now - stopped_at)).round

    # Restore only the server. The App, its settings, and the managed client
    # are left alone throughout the outage and recovery observation.
    restarted_at = vm_proxy_now
    recovery = { attempts: 0 }
    observed[:recovery] = recovery
    vm_hysteria_server(scratch, port, fixture, setup_status: 'inject-failed') do |log, pid|
      recovery[:server_pid] = pid
      deadline = restarted_at + 60
      loop do
        remaining = deadline - vm_proxy_now
        break if remaining < 0.25

        recovery[:attempts] += 1
        sample = vm_hysteria_https_sample(scratch, origin_port, [5, remaining].min)
        recovery[:last_probe] = sample
        if sample[:curl_exit] == 0 && sample[:fixture_body] &&
           vm_hysteria_connection_times(log).any? && vm_proxy_now <= deadline
          recovery[:authenticated_and_served] = true
          break
        end
        remaining = deadline - vm_proxy_now
        sleep [1, remaining].min if remaining.positive?
      end
      recovery[:elapsed_ms] = (1000 * (vm_proxy_now - restarted_at)).round
      recovery[:proxy] = vm_hysteria_proxy_status
      recovery[:client_pids] = vm_hysteria_client_pids
    end

    check(outage[:origin_accepts].zero?, 'The HTTPS origin received traffic while the Hysteria2 server was down')
    promptly_denied = outage[:probes].all? do |sample|
      [7, 35, 52, 55, 56].include?(sample[:curl_exit]) && sample[:response_bytes].zero? && sample[:elapsed_ms] <= 5_000
    end
    check(!outage[:probes].empty? && promptly_denied,
          'A matching HTTPS request did not fail promptly with the Hysteria2 server down')
    check(recovery[:authenticated_and_served], 'HTTPS did not recover automatically through the restarted server within 60 seconds')
    observed
  end
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed)
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

def case_imm_02(scratch)
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    before = address_after_rule_change(PROXY_HOST, synthetic: true)
    tcp = fixture_stream(scratch, PROXY_HOST, before)
    fixture_request(tcp)
    udp = proxied_datagram(before)

    vm_proxy_off
    check(stream_ended?(tcp), 'Established proxy TCP survived disabling the proxy')
    udp_result = begin
      udp.send('fixture-datagram', 0)
      IO.select([udp], nil, nil, 1) ? 'received' : 'no_datagram'
    rescue Errno::ECONNREFUSED, Errno::EHOSTUNREACH, Errno::ENETUNREACH, Errno::EADDRNOTAVAIL => error
      error.class.name
    end
    check(udp_result != 'received', 'Established proxy UDP still received a datagram while off')

    vm_proxy_on
    after = address_after_rule_change(PROXY_HOST, synthetic: true)
    check(after == before, 'Re-enabling the proxy changed the synthetic address')
    https_exit = vm_proxy_https(scratch, PROXY_HOST, after)
    proxied_datagram(after).close
    { before: before.to_s, after: after.to_s, off_tcp: 'closed', off_udp: udp_result,
      recovered_https_exit: https_exit, recovered_udp: PROXY_ORIGIN }
  ensure
    tcp&.close
    udp&.close
  end
end

def case_imm_01(scratch)
  vm_case_proxy_fixture(scratch) do |fixture|
    explicit = vm_proxy_fixture_ip(PROXY_HOST, VM_PROXY_DIRECT_IP)
    # The direct origin lives on lo0, which DESIGN §93.2 leaves alone, so the
    # reset of an old direct connection is checked against a real server in
    # PUB-07. A separate loopback origin serves the unmatched site's control stream.
    unchanged = Socket.tcp('127.0.0.1', fixture.fetch('http'), connect_timeout: 3)
    vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)

    vm_proxy_on
    after = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)
    https_exit = vm_proxy_https(scratch, PROXY_HOST, after)
    { cached_address: explicit, resolved_address: after.to_s, old_direct_tcp: 'PUB-07',
      same_direct_control_responses: 2, proxied_https_exit: https_exit }
  ensure
    unchanged&.close
  end
end

def vm_reroute_stream(scratch, address)
  return vm_proxy_direct_stream(scratch, PROXY_HOST, address) unless SYNTHETIC.include?(IPAddr.new(address))

  stream = fixture_stream(scratch, PROXY_HOST, address)
  vm_proxy_request(stream, PROXY_HOST)
  stream
rescue StandardError
  stream&.close
  raise
end

def vm_reroute_step(scratch, key, value, from, unchanged, synthetic:)
  affected = vm_reroute_stream(scratch, from)
  vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)
  proxy_config(key, value)
  to = address_after_rule_change(PROXY_HOST, synthetic: synthetic).to_s
  check(synthetic || to == VM_PROXY_DIRECT_IP, 'Rule change did not restore the staged direct address')
  # A proxied stream goes through the relay, which must end it. A direct
  # stream reaches the lo0 origin, which DESIGN §93.2 leaves alone; PUB-08
  # checks that half against a real server.
  relayed = SYNTHETIC.include?(IPAddr.new(from))
  check(stream_ended?(affected), "Established proxied connection survived #{key} change") if relayed
  vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)
  vm_reroute_stream(scratch, to).close
  [to, { before: from, after: to, old_tcp: relayed ? 'closed' : 'PUB-08', same_control_stream_responses: 2 }]
ensure
  affected&.close
end

def case_imm_03(scratch)
  other = ['full:vm-unmatched.example']
  vm_case_proxy_fixture(scratch, sites: other) do |fixture|
    vm_proxy_on
    direct = vm_proxy_fixture_ip(PROXY_HOST, VM_PROXY_DIRECT_IP)
    unchanged = Socket.tcp('127.0.0.1', fixture.fetch('http'), connect_timeout: 3)
    rules = other + [PROXY_RULE]
    proxied, added = vm_reroute_step(scratch, 'proxy.rules', rules, direct, unchanged, synthetic: true)
    direct, removed = vm_reroute_step(scratch, 'proxy.rules', other, proxied, unchanged, synthetic: false)
    proxy_config('proxy.rules', rules)
    proxied = address_after_rule_change(PROXY_HOST, synthetic: true).to_s
    _, excepted = vm_reroute_step(scratch, 'proxy.exceptions', [PROXY_RULE], proxied, unchanged, synthetic: false)

    proxy_config('proxy.exceptions', [])
    proxied = address_after_rule_change(PROXY_HOST, synthetic: true).to_s
    old = vm_reroute_stream(scratch, proxied)
    vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)
    before = vm_proxy_dns_queries(scratch).size
    proxy_config('proxy.dns', { primary: '192.0.2.53' })
    after, dns = Timeout.timeout(2) do
      wait_until(2, 'The system lookup did not adopt the new proxy DNS peer') do
        answer = system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        query = vm_proxy_dns_queries(scratch).drop(before).find do |row|
          row['peer'] == 'primary' && row['name'] == PROXY_HOST && row['type'] == 1 && row['reply_bytes'].positive?
        end
        [answer.to_s, query] if answer && query
      end
    end
    check(stream_ended?(old), 'Established connection retained its old DNS route')
    vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)
    vm_reroute_stream(scratch, after).close
    { added: added, removed: removed, excepted: excepted,
      dns: { before: proxied, after: after, peer: dns.fetch('peer'), old_tcp: 'closed', same_control_stream_responses: 2 } }
  ensure
    unchanged&.close
    old&.close
  end
end

def case_imm_06(scratch)
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    before = address_after_rule_change(PROXY_HOST, synthetic: true)
    stream = fixture_stream(scratch, PROXY_HOST, before)
    fixture_request(stream)
    renamed = 'VM Renamed Proxy'
    vm_proxy_settings(scratch) { |settings| settings.fetch('proxyRoutes').fetch(0)['name'] = renamed }
    check(setting('proxy.0.name') == renamed, 'Renamed proxy was not saved')

    # Leave the same socket in use across the one-second reroute coalescing window.
    finish = vm_proxy_now + 2
    requests = 0
    loop do
      fixture_request(stream)
      requests += 1
      break if vm_proxy_now >= finish

      sleep 0.2
    end
    { proxy_name: renamed, synthetic_address: before.to_s, same_stream_responses: requests }
  ensure
    stream&.close
  end
end

def vm_egress_reject(rule)
  before = cli_json('config', 'get').fetch('result').fetch('toml')
  reply = cli_json('config', 'set', 'egress.rule', JSON.generate([rule]), expect: 2)
  check(reply.dig('error', 'code') == 'usage' && cli_json('config', 'get').dig('result', 'toml') == before,
        'Invalid exit rule did not leave the settings intact')
  2
end

def case_egr_15(scratch)
  # Keep this validation-only rule disabled so it never changes guest traffic.
  vm_proxy_restore_settings(scratch) do
    rule = vm_egress_rule.merge(enabled: false)
    empty = vm_egress_reject(rule.merge(rules: []))
    country = vm_egress_reject(rule.merge(countries: ['NOT-A-COUNTRY']))
    valid = { lowercase_country: { countries: ['us'] }, duplicate_rules: { rules: [PROXY_RULE, PROXY_RULE] },
              clash_rule: { rules: ["DOMAIN,#{PROXY_HOST},DIRECT"] }, full_rule: { rules: [PROXY_RULE] } }
    normalized = valid.to_h do |label, edit|
      vm_egress_set_rules(rule.merge(edit))
      saved = setting('egress.rule').find { |row| row['name'] == VM_EGRESS_RULE }
      check(saved && saved['rules'] == [PROXY_RULE] && saved['countries'] == ['US'],
            'Valid exit rule was not normalized and deduplicated')
      [label, { rules: saved.fetch('rules'), countries: saved.fetch('countries') }]
    end
    bad_rule = vm_egress_reject(rule.merge(rules: ['full:']))
    { rejected: { empty_rules: empty, invalid_country: country, invalid_rule: bad_rule }, saved: normalized }
  end
end

public :case_prx_12, :case_hy_01, :case_hy_02, :case_hy_06, :case_egr_11, :case_egr_15,
       :case_imm_01, :case_imm_02, :case_imm_03, :case_imm_06
