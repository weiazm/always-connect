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

def vm_proxy_https(scratch, host, address, port: 443, expected: PROXY_ORIGIN)
  body, _, status = proxy_curl(scratch, '--ipv4', '--resolve', "#{host}:#{port}:#{address}", host: host, port: port)
  check(status.success? && body.strip == expected, "Expected fixture HTTPS response (curl #{status.exitstatus})")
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

def vm_proxy_control(scratch, filename, data)
  path = File.join(scratch, filename)
  File.write(path + '.partial', JSON.generate(data))
  File.rename(path + '.partial', path)
end

def vm_proxy_events(scratch, filename)
  path = File.join(scratch, filename)
  return [] unless File.file?(path)

  File.readlines(path).select { |line| line.end_with?("\n") }.map { |line| JSON.parse(line) }
end

def vm_origin_events(scratch, host = PROXY_HOST)
  vm_proxy_events(scratch, 'origin-events.jsonl').select { |row| row.fetch('host') == host }
end

def vm_proxy_connects(scratch, host = PROXY_HOST)
  vm_proxy_events(scratch, 'proxy-events.jsonl').select { |row| row.fetch('host') == host && row['port'] == 443 }
end

def vm_trace(scratch, loc: 'US', mode: 'normal')
  vm_proxy_control(scratch, 'origin.json', loc: loc, mode: mode)
end

def vm_proxy_route(scratch, fixture, protocol)
  vm_proxy_settings(scratch) do |settings|
    route = settings.fetch('proxyRoutes').fetch(0)
    route['kind'] = protocol
    route['port'] = fixture.fetch(protocol == 'http' ? 'http_proxy' : 'proxy')
  end
end

def vm_proxy_second_route(scratch, fixture, sites)
  vm_proxy_settings(scratch) do |settings|
    settings.fetch('proxyRoutes') << { id: SecureRandom.uuid, name: 'VM HTTP', kind: 'http', host: '127.0.0.1',
                                      port: fixture.fetch('http_proxy'), sites: sites, enabled: true }
  end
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
    check(length && stream.read(length).to_s.strip == expected, 'Fixture returned the wrong body')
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

def vm_egress_blocked(scratch, address)
  prior = vm_origin_events(scratch).size
  denied = vm_proxy_denied(scratch, PROXY_HOST, address)
  status = vm_egress_level('partial')
  events = vm_origin_events(scratch).drop(prior)
  check(events.any? { |row| row['kind'] == 'trace' } && events.none? { |row| row['kind'] == 'business' },
        'Expected an exit probe and zero business requests while blocked')
  denied.merge(level: status.fetch('level'), trace_requests: events.count { |row| row['kind'] == 'trace' },
               business_requests: 0)
end

def case_prx_02(scratch)
  vm_case_proxy_fixture(scratch) do |fixture|
    vm_proxy_route(scratch, fixture, 'http')
    vm_proxy_on
    synthetic = address_after_rule_change(PROXY_HOST, synthetic: true)
    proxied_exit = vm_proxy_https(scratch, PROXY_HOST, synthetic)
    vm_proxy_off
    direct = address_after_rule_change(PROXY_HOST, synthetic: false).to_s
    check(direct == VM_PROXY_DIRECT_IP, 'Disabling the HTTP proxy did not restore the direct fixture address')
    direct_exit = vm_proxy_https(scratch, PROXY_HOST, direct, expected: VM_PROXY_DIRECT_ORIGIN)
    { proxied_address: synthetic.to_s, proxied_https_exit: proxied_exit, proxied_body: PROXY_ORIGIN,
      direct_address: direct, direct_https_exit: direct_exit, direct_body: VM_PROXY_DIRECT_ORIGIN }
  end
end

def case_prx_03(scratch)
  vm_case_proxy_fixture(scratch) do |fixture|
    %w[socks5 http].to_h do |protocol|
      vm_proxy_route(scratch, fixture, protocol)
      vm_proxy_on
      address = address_after_rule_change(PROXY_HOST, synthetic: true)
      before = vm_proxy_events(scratch, 'proxy-events.jsonl').size
      vm_proxy_https(scratch, PROXY_HOST, address)
      attempts = vm_proxy_events(scratch, 'proxy-events.jsonl').drop(before).select { |row| row['port'] == 443 }
      check(attempts.size == 1 && attempts.all? { |row| row['protocol'] == protocol && row['host'] == PROXY_HOST },
            "#{protocol} did not receive exactly one CONNECT addressed by fixture hostname")
      vm_proxy_off
      [protocol, { destination: attempts.first.fetch('host'), port: attempts.first.fetch('port'),
                   synthetic_address: address.to_s }]
    end
  end
end

def case_prx_04(scratch)
  vm_case_proxy_fixture(scratch) do |fixture|
    vm_proxy_second_route(scratch, fixture, [PROXY_RULE])
    vm_proxy_on
    first = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_https(scratch, PROXY_HOST, first)
    initial = vm_proxy_connects(scratch)
    check(initial.map { |row| row['protocol'] } == ['socks5'], 'Only the first matching proxy should receive the first request')

    proxy_config('proxy.exceptions', [PROXY_RULE])
    after = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_https(scratch, PROXY_HOST, after)
    remaining = vm_proxy_connects(scratch).drop(initial.size)
    check(remaining.map { |row| row['protocol'] } == ['http'], 'Exception did not select only the second proxy')
    { before_connect_protocols: initial.map { |row| row.fetch('protocol') },
      after_connect_protocols: remaining.map { |row| row.fetch('protocol') } }
  end
end

def case_prx_05(scratch)
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    addresses = Timeout.timeout(6) { system_ipv4(PROBE_HOST) }
    check(!addresses.empty? && addresses.none? { |ip| SYNTHETIC.include?(ip) },
          'The registered nonmatching control name did not resolve to its ordinary IPv4 address')
    address = addresses.first.to_s
    default = command('/sbin/route', '-n', 'get', 'default')[/^\s*interface: (\S+)/, 1]
    actual = command('/sbin/route', '-n', 'get', address)[/^\s*interface: (\S+)/, 1]
    check(default && default != 'lo0' && actual == default, 'The control site did not use the default interface')

    # Prove the proxy recorder is live before relying on its zero count.
    matched = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_https(scratch, PROXY_HOST, matched)
    check(!vm_proxy_connects(scratch).empty?, 'Proxy fixture did not record the matching baseline')
    before = vm_proxy_events(scratch, 'proxy-events.jsonl').size
    _, _, status = https_probe('--ipv4', '--resolve', "#{PROBE_HOST}:443:#{address}")
    check(status.success?, 'The registered direct HTTPS control failed')
    count = vm_proxy_events(scratch, 'proxy-events.jsonl').drop(before).count do |row|
      [PROBE_HOST, address].include?(row['host'])
    end
    check(count.zero?, 'The proxy received the nonmatching control request')
    { dns_outside_synthetic_pool: true, route_interface: actual, https_exit: status.exitstatus, proxy_requests: count }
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
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    https_exit = vm_proxy_https(scratch, PROXY_HOST, address)
    fault = File.join(scratch, 'proxy-down')
    File.write(fault, '')
    denied = vm_proxy_denied(scratch, PROXY_HOST, address)
    File.unlink(fault)
    recovered = vm_proxy_https(scratch, PROXY_HOST, address)
    { upstream_host: HYSTERIA_TARGET, upstream_interface: route, upstream_address: upstream,
      synthetic_address: address.to_s, https_exit: https_exit, stopped_proxy: denied, recovered_https_exit: recovered }
  ensure
    File.unlink(fault) if fault && File.exist?(fault)
  end
end

def case_egr_03(scratch)
  vm_case_proxy_fixture(scratch) do
    vm_trace(scratch, loc: 'CA')
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_egress_enable(vm_egress_rule)
    blocked = vm_egress_blocked(scratch, address)

    vm_trace(scratch)
    before = vm_origin_events(scratch).size
    cli('egress', 'recheck', VM_EGRESS_RULE)
    vm_proxy_https(scratch, PROXY_HOST, address)
    after = vm_egress_level('ok')
    events = vm_origin_events(scratch).drop(before).map { |row| row.fetch('kind') }
    check(events.index('trace') && events.index('business') && events.index('trace') < events.index('business'),
          'The allowed request was not preceded by a new exit probe')
    { blocked: blocked, recovered_level: after.fetch('level'), observed_requests: events }
  ensure
    vm_egress_set_rules
  end
end

def case_egr_05(scratch)
  vm_case_proxy_fixture(scratch) do
    vm_trace(scratch, loc: 'CA')
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_egress_enable(vm_egress_rule)
    blocked = vm_egress_blocked(scratch, address)
    cli('egress', 'rule', 'set', VM_EGRESS_RULE, 'off')
    before = vm_origin_events(scratch).size
    vm_proxy_https(scratch, PROXY_HOST, address)
    off_requests = vm_origin_events(scratch).drop(before).map { |row| row.fetch('kind') }
    check(off_requests == ['business'], 'The disabled rule still verified exit or did not deliver business traffic')
    cli('egress', 'rule', 'set', VM_EGRESS_RULE, 'on')
    { initial_blocked: blocked, off_requests: off_requests, reenabled: vm_egress_blocked(scratch, address) }
  ensure
    vm_egress_set_rules
  end
end

def case_egr_06(scratch)
  vm_case_proxy_fixture(scratch) do
    vm_trace(scratch, loc: 'CA')
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_egress_enable(vm_egress_rule)
    blocked = vm_egress_blocked(scratch, address)
    cli('egress', 'set', 'off')
    paused = wait_until(8, 'Exit protection still reported on after being switched off') do
      status = vm_egress_status
      status if status['on'] == false
    end
    enabled = setting('local.egress_enabled')
    check(enabled == false, 'Exit protection still reported enabled after being switched off')
    https_exit = vm_proxy_https(scratch, PROXY_HOST, address)
    { initial_blocked: blocked, on: paused.fetch('on'), enabled: enabled,
      resumed_https_exit: https_exit }
  ensure
    vm_egress_set_rules
  end
end

def case_egr_07(scratch)
  vm_case_proxy_fixture(scratch) do |fixture|
    vm_trace(scratch, mode: 'no-reply')
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_egress_enable(vm_egress_rule)
    vm_proxy_https(scratch, PROXY_HOST, '127.0.0.1', port: fixture.fetch('tls'))

    before = vm_origin_events(scratch).size
    started = vm_proxy_now
    result = begin
      Socket.tcp(address.to_s, 443, connect_timeout: 1) do |tcp|
        remaining = 4 - (vm_proxy_now - started)
        Timeout.timeout(remaining) { tcp.readpartial(1); 'received_data' }
      end
    rescue Errno::ECONNRESET
      'ECONNRESET'
    rescue EOFError
      'EOF'
    rescue Timeout::Error
      'timeout'
    end
    elapsed = vm_proxy_now - started
    check(result == 'ECONNRESET' && elapsed <= 4, "Expected TCP reset within four seconds, observed #{result}")
    attempts = vm_origin_events(scratch).drop(before).map { |row| row.fetch('kind') }
    check(attempts.include?('trace') && !attempts.include?('business'), 'The unanswered trace did not gate business data')

    vm_trace(scratch)
    before = vm_origin_events(scratch).size
    https_exit = vm_proxy_https(scratch, PROXY_HOST, address)
    recovered = vm_origin_events(scratch).drop(before).map { |row| row.fetch('kind') }
    check(recovered.first == 'trace' && recovered.last == 'business', 'Recovery did not recheck the exit automatically')
    { denial: result, elapsed_ms: (1000 * elapsed).round, denied_requests: attempts,
      recovered_https_exit: https_exit, recovered_requests: recovered }
  ensure
    vm_egress_set_rules
  end
end

def case_egr_11(scratch)
  vm_case_proxy_fixture(scratch, sites: [PROXY_RULE, VM_PROXY_CONTROL_RULE]) do
    vm_trace(scratch)
    vm_proxy_on
    target = address_after_rule_change(PROXY_HOST, synthetic: true)
    control = address_after_rule_change(VM_PROXY_CONTROL_HOST, synthetic: true)
    affected = fixture_stream(scratch, PROXY_HOST, target)
    unchanged = fixture_stream(scratch, VM_PROXY_CONTROL_HOST, control)
    fixture_request(affected)
    fixture_request(unchanged)

    before = vm_origin_events(scratch).size
    vm_egress_enable(vm_egress_rule)
    check(stream_ended?(affected), 'The connection to the now-protected target remained open')
    fixture_request(unchanged)
    vm_proxy_https(scratch, PROXY_HOST, target)
    events = vm_origin_events(scratch).drop(before).map { |row| row.fetch('kind') }
    check(events.first == 'trace' && events.last == 'business', 'The new protected stream did not verify its exit first')
    fixture_request(unchanged)
    { protected_stream: 'closed', new_protected_requests: events, same_control_stream_responses: 3 }
  ensure
    affected&.close
    unchanged&.close
    vm_egress_set_rules
  end
end

def case_egr_09(scratch)
  vm_case_proxy_fixture(scratch, sites: [PROXY_RULE, VM_PROXY_CONTROL_RULE]) do
    vm_trace(scratch, loc: 'CA')
    vm_proxy_on
    target = address_after_rule_change(PROXY_HOST, synthetic: true)
    control = address_after_rule_change(VM_PROXY_CONTROL_HOST, synthetic: true)
    rule = vm_egress_rule(rules: [PROXY_RULE, VM_PROXY_CONTROL_RULE])
    vm_egress_enable(rule)
    initial = [vm_proxy_denied(scratch, PROXY_HOST, target), vm_proxy_denied(scratch, VM_PROXY_CONTROL_HOST, control)]
    [PROXY_HOST, VM_PROXY_CONTROL_HOST].each do |host|
      events = vm_origin_events(scratch, host).map { |row| row.fetch('kind') }
      check(events.include?('trace') && !events.include?('business'), 'The initial rule did not gate both hosts')
    end

    excepted = rule.merge(exceptions: [PROXY_RULE])
    vm_egress_set_rules(excepted)
    https_exit = vm_proxy_https(scratch, PROXY_HOST, target)
    other_result = vm_proxy_denied(scratch, VM_PROXY_CONTROL_HOST, control)
    check(vm_origin_events(scratch, VM_PROXY_CONTROL_HOST).none? { |row| row['kind'] == 'business' },
          'The exception unintentionally allowed the other host')

    before = vm_origin_events(scratch).size
    vm_egress_set_rules(excepted, vm_egress_rule('VM second exit rule'))
    final = vm_proxy_denied(scratch, PROXY_HOST, target)
    events = vm_origin_events(scratch).drop(before).map { |row| row.fetch('kind') }
    check(events.include?('trace') && !events.include?('business'), 'The second rule did not restore the gate')
    { initial_denials: initial, excepted_https_exit: https_exit, other_host_denial: other_result,
      second_rule_denial: final, second_rule_requests: events }
  ensure
    vm_egress_set_rules
  end
end

def case_egr_10(scratch)
  vm_case_proxy_fixture(scratch) do |fixture|
    vm_proxy_second_route(scratch, fixture, [PROXY_RULE])
    vm_trace(scratch)
    vm_proxy_on
    target = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_egress_enable(vm_egress_rule)
    vm_proxy_https(scratch, PROXY_HOST, target)
    before = vm_origin_events(scratch).size
    initial = vm_proxy_connects(scratch)
    check(initial.size >= 2 && initial.all? { |row| row['protocol'] == 'socks5' },
          'Initial exit probe and business request did not go through the first proxy')

    cli('config', 'set', 'local.proxy_order', JSON.generate(['VM HTTP', PROXY_NAME]))
    answer = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_https(scratch, PROXY_HOST, answer)
    remaining = vm_proxy_connects(scratch).drop(initial.size)
    kinds = vm_origin_events(scratch).drop(before).map { |row| row.fetch('kind') }
    check(remaining.size >= 2 && remaining.all? { |row| row['protocol'] == 'http' },
          'The new exit verification and request did not use the new proxy')
    check(kinds.first == 'trace' && kinds.last == 'business', 'The new proxy reused the old exit verdict')
    { before_protocol: initial.first.fetch('protocol'), after_protocol: remaining.first.fetch('protocol'),
      after_requests: kinds }
  ensure
    vm_egress_set_rules
  end
end

def vm_egress_rule(name = VM_EGRESS_RULE, rules: [PROXY_RULE], exceptions: [])
  { name: name, rules: rules, exceptions: exceptions, countries: ['US'], enabled: true, when_unverified: 'block' }
end

def vm_egress_set_rules(*rules)
  cli('config', 'set', 'egress.rule', JSON.generate(rules))
end

def vm_egress_status
  cli_json('egress', 'status').fetch('result')
end

def vm_hysteria_client_pids
  binary = '/Library/Application Support/AlwaysConnect-hysteria-client/bin/hysteria'
  output, _, status = Open3.capture3('/usr/bin/pgrep', '-f', "^#{Regexp.escape(binary)} client( |$)")
  check([0, 1].include?(status.exitstatus), 'Could not inspect managed Hysteria2 PIDs')
  output.split.map { |pid| Integer(pid, 10) }
end

def vm_hysteria_server(scratch, port, fixture)
  certificate = File.expand_path('../../fixture-cert.pem', __dir__)
  key = File.expand_path('../../fixture-key.pem', __dir__)
  check(File.file?(certificate) && File.file?(key), 'The staged guest fixture TLS files are missing')
  config = File.join(scratch, 'hysteria-case.json')
  File.open(config, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |file|
    file.write(JSON.generate(listen: "127.0.0.1:#{port}", tls: { cert: certificate, key: key },
                             auth: { type: 'password', password: 'vm-fixture-auth' },
                             resolver: { type: 'udp', udp: { addr: "127.0.0.1:#{fixture.fetch('dns')}", timeout: '2s' } },
                             acl: { inline: ["direct(suffix:#{HYSTERIA_TARGET}, *, 127.0.0.1)", 'reject(all)'] }))
  end
  log = File.join(scratch, 'hysteria-case.log')
  binary = File.join(APP, 'Contents/Resources/hysteria/bin/hysteria')
  pid = Process.spawn(binary, 'server', '-c', config, '--disable-update-check', '--log-format', 'json',
                      out: log, err: log)
  wait_until(8, 'The local Hysteria2 server did not start') { File.read(log).include?('server up and running') }
  yield log
ensure
  if pid
    begin
      Process.kill('TERM', pid)
      Timeout.timeout(2) { Process.wait(pid) }
    rescue Timeout::Error
      Process.kill('KILL', pid) rescue Errno::ESRCH
      Process.wait(pid) rescue Errno::ECHILD
    rescue Errno::ESRCH
      Process.wait(pid) rescue Errno::ECHILD
    end
  end
  File.unlink(config) if config && File.exist?(config)
end

def vm_with_hysteria_fixture(scratch)
  port = UDPSocket.open do |socket|
    socket.bind('127.0.0.1', 0)
    socket.addr[1]
  end
  vm_case_proxy_fixture(scratch, sites: ["full:#{HYSTERIA_TARGET}"], hysteria_port: port) do |fixture|
    vm_hysteria_server(scratch, port, fixture) do |log|
      vm_proxy_on
      address = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
      wait_until(15, 'The managed Hysteria2 client did not connect to the fixture') do
        File.read(log).include?('client connected')
      end
      yield fixture, address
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

def case_hy_01(scratch)
  vm_with_hysteria_fixture(scratch) do |fixture, address|
    https_exit = vm_proxy_https(scratch, HYSTERIA_TARGET, address, port: fixture.fetch('tls'))
    reply = UDPSocket.open do |udp|
      udp.connect(address.to_s, fixture.fetch('udp'))
      udp.send('fixture-datagram', 0)
      check(IO.select([udp], nil, nil, 5), 'UDP through Hysteria2 did not receive a fixture response')
      udp.recv(128)
    end
    check(reply == PROXY_ORIGIN, 'UDP through Hysteria2 returned the wrong fixture response')
    { synthetic_address: address.to_s, https_exit: https_exit, https_body: PROXY_ORIGIN, udp_reply: reply }
  end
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
    affected = vm_proxy_direct_stream(scratch, PROXY_HOST, explicit)
    # A separate loopback origin serves the unmatched site's control stream.
    unchanged = Socket.tcp('127.0.0.1', fixture.fetch('http'), connect_timeout: 3)
    vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)

    vm_proxy_on
    after = address_after_rule_change(PROXY_HOST, synthetic: true)
    check(stream_ended?(affected), 'The direct TCP connection survived enabling its proxy route')
    vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)
    https_exit = vm_proxy_https(scratch, PROXY_HOST, after)
    { cached_address: explicit, resolved_address: after.to_s, old_tcp: 'closed',
      same_direct_control_responses: 2, proxied_https_exit: https_exit }
  ensure
    affected&.close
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
  check(stream_ended?(affected), "Established connection survived #{key} change")
  vm_proxy_request(unchanged, VM_PROXY_CONTROL_HOST)
  vm_reroute_stream(scratch, to).close
  [to, { before: from, after: to, old_tcp: 'closed', same_control_stream_responses: 2 }]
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
    before = vm_proxy_events(scratch, 'dns-queries.jsonl').size
    proxy_config('proxy.dns', { primary: '192.0.2.53' })
    after, dns = Timeout.timeout(2) do
      wait_until(2, 'The system lookup did not adopt the new proxy DNS peer') do
        answer = system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        query = vm_proxy_events(scratch, 'dns-queries.jsonl').drop(before).find do |row|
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
