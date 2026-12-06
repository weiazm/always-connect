# Guest egress cases use synthetic origins and the guest rollback guard.

require_relative 'fixtures'

VM_EGRESS_WRONG_COUNTRY = 'CA'.freeze

def vm_egress_set_trace(scratch, country)
  control = File.join(scratch, TRACE_CONTROL)
  File.write(control + '.partial', "#{country}\n")
  File.rename(control + '.partial', control)
end

def vm_egress_expect_trace(scratch, since, country)
  matching = smoke_origin_events(scratch, 'trace').drop(since).count { |event| event['loc'] == country }
  check(matching.positive?, "The fixture did not see a new #{country} trace")
  matching
end

def vm_egress_path(state:, country:, rule: nil, name: '代理 #1', sole_path: true)
  result = cli_json('egress', 'status').fetch('result')
  paths = result.fetch('paths')
  check(result['on'] == true && result['active'] == true, 'Exit protection did not stay active')
  check(paths.is_a?(Array) && paths.all? { |path| path.is_a?(Hash) }, 'Invalid exit protection paths')
  matching = paths.select { |path| path['name'] == name && (rule.nil? || path['rule'] == rule) }
  check(matching.size == 1 && (!sole_path || paths.size == 1), "Expected one observation for #{name}")
  path = matching.first
  check(path['state'] == state, "Expected #{name} in state #{state}")
  check(path['rule'].is_a?(Integer) && path['rule'].positive? && (rule.nil? || path['rule'] == rule),
        'Exit protection status returned a different rule')
  if country
    check(path['country'] == country, "Expected #{name} to report #{country}")
  else
    check(!path.key?('country'), 'The silent trace acquired a country')
  end
  check(!sole_path || state != 'ok' || result['level'] == 'ok', 'Exit protection did not return to normal')
  rendered = JSON.generate(result)
  check([PROXY_NAME, PROXY_HOST, EGRESS_OTHER_HOST].none? { |value| rendered.include?(value) },
        'Exit protection status exposed the configured proxy or target')
  path.slice('rule', 'name', 'state', 'country')
end

def vm_egress_expect_denied(scratch, resolve, limit, host: PROXY_HOST)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  connected, _, status = proxy_curl(scratch, '--ipv4', *resolve, '--max-time', limit.to_s,
                                   '--write-out', '%{time_connect}', host: host)
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  check(status.exited? && [35, 52, 55, 56].include?(status.exitstatus) &&
        connected.match?(/\A[0-9]+\.[0-9]+\z/) && connected.to_f.positive? && elapsed <= limit,
        "Expected a blocked HTTPS connection within #{limit}s (curl #{status.exitstatus}, #{(elapsed * 1000).round} ms)")
  { curl_exit: status.exitstatus, elapsed_ms: (elapsed * 1000).round }
end

def vm_egress_seed_wrong_country(scratch, resolve)
  # Recheck operates on recorded failures, so first create one on this rule.
  vm_egress_set_trace(scratch, VM_EGRESS_WRONG_COUNTRY)
  trace_count = smoke_origin_events(scratch, 'trace').size
  vm_egress_expect_denied(scratch, resolve, 7)
  vm_egress_expect_trace(scratch, trace_count, VM_EGRESS_WRONG_COUNTRY)
  check(smoke_origin_events(scratch, 'business').empty?, 'The wrong-country setup leaked a business request')
  vm_egress_path(state: 'blocked', country: VM_EGRESS_WRONG_COUNTRY)
end

public def case_egr_02(scratch)
  smoke_with_only_proxy(scratch, protect: true) do |address|
    resolve = ['--resolve', "#{PROXY_HOST}:443:#{address}"]
    initial = vm_egress_seed_wrong_country(scratch, resolve)
    rule = initial.fetch('rule')
    trace_count = smoke_origin_events(scratch, 'trace').size
    cli('egress', 'recheck', rule.to_s)
    recheck_traces = vm_egress_expect_trace(scratch, trace_count, VM_EGRESS_WRONG_COUNTRY)

    denied = vm_egress_expect_denied(scratch, resolve, 1)
    business = smoke_origin_events(scratch, 'business').size
    check(business.zero?, 'The fixture received business traffic on the wrong exit')
    path = vm_egress_path(state: 'blocked', country: VM_EGRESS_WRONG_COUNTRY, rule: rule)
    { denied: denied, business_requests: business, path: path, recheck_trace_requests: recheck_traces }
  end
end

public def case_egr_03(scratch)
  smoke_with_only_proxy(scratch, protect: true) do |address|
    resolve = ['--resolve', "#{PROXY_HOST}:443:#{address}"]
    blocked = vm_egress_seed_wrong_country(scratch, resolve)
    rule = blocked.fetch('rule')
    vm_egress_set_trace(scratch, SMOKE_TRACE_COUNTRY)
    trace_count = smoke_origin_events(scratch, 'trace').size
    cli('egress', 'recheck', rule.to_s)
    recheck_traces = vm_egress_expect_trace(scratch, trace_count, SMOKE_TRACE_COUNTRY)

    https_exit = smoke_proxy_request(scratch, *resolve)
    business = smoke_origin_events(scratch, 'business').size
    check(business.positive?, 'The recovered business request did not reach the fixture')
    recovered = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY, rule: rule)
    { before: blocked, after: recovered, https_exit: https_exit,
      business_requests: business, recheck_trace_requests: recheck_traces }
  end
end

def vm_egress_fixture_rule(name, sites, exceptions: [])
  { name: name, rules: sites, countries: [SMOKE_TRACE_COUNTRY], exceptions: exceptions,
    enabled: true, when_unverified: 'block' }
end

def vm_egress_resolve(host)
  ['--resolve', "#{host}:443:#{address_after_rule_change(host, synthetic: true)}"]
end

def vm_egress_visit(scratch, host: PROXY_HOST, denied: false, origin: scratch,
                    trace_country: nil, trace_count: nil)
  resolve = vm_egress_resolve(host)
  before = smoke_origin_events(origin, host: host)
  if denied
    client = vm_egress_expect_denied(scratch, resolve, 7, host: host)
  else
    client = { curl_exit: smoke_proxy_request(scratch, *resolve, host: host) }
  end
  after = smoke_origin_events(origin, host: host)
  check(after.take(before.size) == before, 'The origin event log was replaced or truncated')
  events = after.drop(before.size)
  traces = events.select { |event| event['kind'] == 'trace' }
  business = events.count { |event| event['kind'] == 'business' }
  check(trace_count.nil? || traces.size == trace_count, "Unexpected trace count for #{host}: #{traces.size}")
  check(traces.all? { |event| event['loc'] == trace_country }, "Unexpected trace result for #{host}")
  check(business == (denied ? 0 : 1), "Unexpected business count for #{host}: #{business}")
  check(events.map { |event| event['kind'] } == (['trace'] * traces.size + ['business'] * business),
        "Business arrived before the exit trace for #{host}")
  client.merge(trace_requests: traces.size, trace_countries: traces.map { |event| event.fetch('loc') },
               business_requests: business, origin_sequence: events.map { |event| event.fetch('kind') })
end

public def case_egr_05(scratch)
  other = "full:#{EGRESS_OTHER_HOST}"
  rules = [vm_egress_fixture_rule('VM primary exit', [PROXY_RULE]), vm_egress_fixture_rule('VM second exit', [other])]
  vm_egress_set_trace(scratch, VM_EGRESS_WRONG_COUNTRY)
  smoke_with_only_proxy(scratch, protect: true, sites: [PROXY_RULE, other],
                        rules: rules.map { |rule| rule.merge(enabled: false) }, prefetch: 0) do
    first = vm_egress_visit(scratch, denied: true, trace_country: VM_EGRESS_WRONG_COUNTRY, trace_count: 1)
    rule = vm_egress_path(state: 'blocked', country: VM_EGRESS_WRONG_COUNTRY).fetch('rule')
    second = vm_egress_visit(scratch, host: EGRESS_OTHER_HOST, denied: true,
                            trace_country: VM_EGRESS_WRONG_COUNTRY, trace_count: 1)

    cli('egress', 'rule', 'set', rule.to_s, 'off')
    released = vm_egress_visit(scratch, trace_count: 0)
    still_blocked = vm_egress_visit(scratch, host: EGRESS_OTHER_HOST, denied: true,
                                  trace_country: VM_EGRESS_WRONG_COUNTRY)
    check(cli_json('egress', 'status').dig('result', 'active') == true,
          'Pausing a single rule stopped exit protection')

    cli('egress', 'rule', 'set', rule.to_s, 'on')
    blocked_again = vm_egress_visit(scratch, denied: true, trace_country: VM_EGRESS_WRONG_COUNTRY)
    paths = cli_json('egress', 'status').fetch('result').fetch('paths')
    check(paths.any? { |path| path.values_at('rule', 'state', 'country') == [rule, 'blocked', VM_EGRESS_WRONG_COUNTRY] },
          'The original rule did not return to the blocked state')
    { rule: rule, initially_blocked: first, second_rule_baseline: second, rule_off: released,
      second_rule_still_blocked: still_blocked, rule_on: blocked_again }
  end
end

public def case_egr_06(scratch)
  check(cli_json('status').dig('connection', 'state') == 'disconnected', 'Pause test requires a disconnected guest')
  vm_proxy_settings(scratch) do |settings|
    settings.merge!('proxyRoutes' => [], 'proxiesPaused' => true, 'egressPausedRules' => nil,
                    'egressProtection' => { enabled: false, groups: [], prefetch: 0 })
  end
  wait_until(12, 'The guest relay did not stop before the pause test') { !proxy_running? }
  FileUtils.cp(STAGED_CERTIFICATE, scratch)
  vm_egress_set_trace(EGRESS_PAUSE_DIR, VM_EGRESS_WRONG_COUNTRY)

  cli('drop-protection', 'on')
  rule = vm_egress_fixture_rule('VM paused exit', [PROXY_RULE])
  cli('config', 'set', 'egress.rule', JSON.generate([rule]))
  wait_until(12, 'Exit protection did not activate without a proxy') do
    cli_json('status').dig('egress', 'active') == true
  end
  blocked = vm_egress_expect_denied(scratch, vm_egress_resolve(PROXY_HOST), 7)
  path = vm_egress_path(state: 'blocked', country: VM_EGRESS_WRONG_COUNTRY, name: '本地网络')
  blocked_events = vm_local_egress_events(EGRESS_PAUSE_DIR)
  blocked_counts = vm_local_egress_phase(blocked_events, country: VM_EGRESS_WRONG_COUNTRY, business: 0)

  cli('egress', 'set', 'off')
  wait_until(12, 'The relay stayed active after pausing exit protection') { !proxy_running? }
  address = address_after_rule_change(PROXY_HOST, synthetic: false).to_s
  check(address == ADDRESS, 'The paused rule did not return the dedicated fixture address')
  https = smoke_proxy_request(scratch, '--resolve', "#{PROXY_HOST}:443:#{address}", expected: DIRECT_MARKER)
  direct_counts = vm_local_egress_phase(vm_local_egress_events(EGRESS_PAUSE_DIR).drop(blocked_events.size),
                                        country: nil, business: 1)
  status = cli_json('egress', 'status').fetch('result')
  enabled = setting('local.egress_enabled')
  # The CLI exposes the paused state through on/active and the saved switch.
  check(status.values_at('on', 'active', 'alerts', 'paths') == [false, false, [], []] && enabled == false,
        'Exit protection was not reported as paused')
  rules = setting('egress.rule')
  check(rules.size == 1 && rules.first.fetch('rules') == [PROXY_RULE], 'Pausing removed the configured rule')
  { initially_blocked: blocked.merge(blocked_counts), before_path: path, protection_off: direct_counts,
    https_exit: https, status: status.slice('on', 'active', 'alerts', 'paths'), enabled: enabled }
end

def vm_egress_udp_visit(address, expect_reply:)
  token = SecureRandom.hex(12)
  UDPSocket.open(Socket::AF_INET) do |client|
    client.connect(address.to_s, 443)
    check(client.send(token, 0) == token.bytesize, 'Could not submit the UDP/443 probe')
    ready = IO.select([client], nil, nil, expect_reply ? 5 : 3)
    if expect_reply
      check(ready && client.recv(256) == token, 'The UDP/443 fixture did not echo the control datagram')
      'echo'
    else
      return 'timeout' unless ready

      # utun returns ICMP port-unreachable. A connected UDP socket becomes
      # readable for that error as well as for an actual datagram.
      begin
        client.recv(256)
      rescue Errno::ECONNREFUSED
        return 'port-unreachable'
      end
      raise 'The protected UDP/443 probe received a datagram'
    end
  end
end

public def case_egr_08(scratch)
  File.write(File.join(scratch, 'egress-udp-origin'), '')
  smoke_with_only_proxy(scratch, prefetch: 0) do
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    baseline = smoke_origin_events(EGRESS_UDP_DIR, 'udp').size
    vm_egress_udp_visit(address, expect_reply: true)
    unprotected = smoke_origin_events(EGRESS_UDP_DIR, 'udp').size
    check(unprotected == baseline + 1, 'The UDP/443 origin did not count the unprotected probe')

    cli('drop-protection', 'on')
    rule = vm_egress_fixture_rule('VM UDP exit', [PROXY_RULE])
    cli('config', 'set', 'egress.rule', JSON.generate([rule]))
    tls = vm_egress_visit(scratch, trace_country: SMOKE_TRACE_COUNTRY, trace_count: 1)
    path = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY)
    protected_address = address_after_rule_change(PROXY_HOST, synthetic: true)
    protected_reply = vm_egress_udp_visit(protected_address, expect_reply: false)
    tcp_after_udp = vm_egress_visit(scratch, trace_country: SMOKE_TRACE_COUNTRY)
    protected_count = smoke_origin_events(EGRESS_UDP_DIR, 'udp').size - unprotected
    check(protected_count.zero?, 'The UDP/443 origin received a protected datagram')

    # A fresh flow through the same origin proves it still receives datagrams.
    cli('egress', 'set', 'off')
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_egress_udp_visit(address, expect_reply: true)
    final = smoke_origin_events(EGRESS_UDP_DIR, 'udp').size
    check(final == unprotected + 1, 'The UDP/443 origin did not count exactly one recovery control')
    { origin: "#{ADDRESS}:443", control_before: unprotected - baseline, protected_udp_packets: protected_count,
      protected_udp_reply: protected_reply,
      protected_tcp: tls, tcp_after_udp: tcp_after_udp, path: path, control_after: final - unprotected }
  end
end

public def case_egr_09(scratch)
  other = "full:#{EGRESS_OTHER_HOST}"
  sites = [PROXY_RULE, other]
  first_rule = vm_egress_fixture_rule('VM shared exit', sites)
  vm_egress_set_trace(scratch, VM_EGRESS_WRONG_COUNTRY)
  smoke_with_only_proxy(scratch, protect: true, sites: sites,
                        rules: [first_rule.merge(enabled: false)], prefetch: 0) do
    first = vm_egress_visit(scratch, denied: true, trace_country: VM_EGRESS_WRONG_COUNTRY, trace_count: 1)
    rule = vm_egress_path(state: 'blocked', country: VM_EGRESS_WRONG_COUNTRY).fetch('rule')
    second = vm_egress_visit(scratch, host: EGRESS_OTHER_HOST, denied: true,
                            trace_country: VM_EGRESS_WRONG_COUNTRY, trace_count: 1)
    vm_egress_path(state: 'blocked', country: VM_EGRESS_WRONG_COUNTRY, rule: rule)

    exception = first_rule.merge(exceptions: [PROXY_RULE])
    cli('config', 'set', 'egress.rule', JSON.generate([exception]))
    released = vm_egress_visit(scratch, trace_count: 0)
    other_blocked = vm_egress_visit(scratch, host: EGRESS_OTHER_HOST, denied: true,
                                   trace_country: VM_EGRESS_WRONG_COUNTRY)

    second_rule = vm_egress_fixture_rule('VM covering exit', [PROXY_RULE])
    cli('config', 'set', 'egress.rule', JSON.generate([exception, second_rule]))
    blocked_again = vm_egress_visit(scratch, denied: true, trace_country: VM_EGRESS_WRONG_COUNTRY, trace_count: 1)
    paths = cli_json('egress', 'status').fetch('result').fetch('paths')
    covered_by = paths.find do |path|
      path['rule'].is_a?(Integer) && path['rule'].positive? && path['rule'] != rule &&
        path.values_at('state', 'country') == ['blocked', VM_EGRESS_WRONG_COUNTRY]
    end
    check(covered_by, 'The newly covering rule did not report the block')
    status = cli_json('status')
    check(status.dig('connection', 'state') == 'disconnected' && status.dig('split', 'proxy_running') == true,
          'The exception test did not stay in only-proxy mode')
    { initial: [first, second], excepted_host: released, other_host: other_blocked,
      restored_block: blocked_again, original_rule: rule, covering_rule: covered_by.fetch('rule') }
  end
end

public def case_egr_10(scratch)
  second = File.join(scratch, 'second-socks')
  Dir.mkdir(second)
  smoke_with_only_proxy(scratch, protect: true, prefetch: 0) do
    cli('config', 'set', 'local.egress_half_life', '5')
    order = setting('local.proxy_order').fetch('ids')
    check(order.size == 2 && order.uniq.size == 2, 'Expected two distinct test proxies')
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    first = vm_egress_visit(scratch, trace_country: SMOKE_TRACE_COUNTRY, trace_count: 1)
    rule = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY).fetch('rule')
    cached = vm_egress_visit(scratch, trace_count: 0)
    before_switch = smoke_origin_events(scratch)
    check(smoke_origin_events(second).empty?, 'The second proxy was used before the reorder')

    cli('config', 'set', 'local.proxy_order', JSON.generate(ids: order.reverse))
    check(setting('local.proxy_order').fetch('ids') == order.reverse, 'The proxy order did not change')
    # The same hostname and the same path index now lead to a different endpoint.
    # Give the documented reroute coalescing window time to apply before measuring.
    sleep 1.1
    switched = vm_egress_visit(scratch, origin: second, trace_country: SMOKE_TRACE_COUNTRY, trace_count: 1)
    check(smoke_origin_events(second).size == 2, 'The second proxy did not see just one fresh trace followed by business')
    check(smoke_origin_events(scratch) == before_switch, 'The old proxy was used after the reorder')
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    check(elapsed < 300 && setting('local.egress_half_life') == 5, 'The old allow verdict could have expired before retesting')
    path = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY, rule: rule)
    { before: first, cache_control: cached, after: switched, path: path, elapsed_ms: (elapsed * 1000).round }
  end
end

public def case_egr_23(scratch)
  second = File.join(scratch, 'second-socks')
  Dir.mkdir(second)
  vm_egress_set_trace(scratch, VM_EGRESS_WRONG_COUNTRY)
  smoke_with_only_proxy(scratch, protect: true, prefetch: 0) do
    first = vm_egress_visit(scratch, denied: true, trace_country: VM_EGRESS_WRONG_COUNTRY, trace_count: 1)
    rule = vm_egress_path(state: 'blocked', country: VM_EGRESS_WRONG_COUNTRY).fetch('rule')
    previous = smoke_origin_events(scratch)
    check(smoke_origin_events(second).empty?, 'The second proxy was used before changing the proxy rule')
    order = setting('local.proxy_order').fetch('ids')
    check(order.size == 2 && order.uniq.size == 2, 'Expected two distinct test proxies')

    proxy_config('proxy.rules', ["full:#{EGRESS_OTHER_HOST}"])
    check(setting('proxy.0.rules') == ["full:#{EGRESS_OTHER_HOST}"] &&
          setting('local.proxy_order').fetch('ids') == order, 'The route edit did not preserve the second proxy index')
    sleep 1.1
    # The first business attempt must open through the second proxy on its own.
    revived = vm_egress_visit(scratch, origin: second, trace_country: SMOKE_TRACE_COUNTRY, trace_count: 1)
    check(smoke_origin_events(second).size == 2, 'The second proxy did not see just one fresh trace followed by business')
    check(smoke_origin_events(scratch) == previous, 'The old proxy was used after the rule edit')
    path = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY, rule: rule, name: '代理 #2', sole_path: false)
    { before: first, after: revived, path: path }
  end
end

def vm_local_egress_events(directory = DIRECT_EGRESS_DIR)
  File.readlines(File.join(directory, 'origin-events.jsonl'))
      .select { |line| line.end_with?("\n") }.map { |line| JSON.parse(line) }
end

def vm_local_egress_phase(events, country:, business:)
  traces = events.select { |event| event['kind'] == 'trace' }
  requests = events.count { |event| event['kind'] == 'business' }
  connections = events.count { |event| event['kind'] == 'accept' }
  correct_traces = country ? !traces.empty? && traces.all? { |event| event['loc'] == country } : traces.empty?
  check(correct_traces, "Unexpected trace observations for #{country || 'the direct control'}")
  check(requests == business, "Expected #{business} business requests, observed #{requests}")
  check(connections == traces.size + business, 'Direct origin accepted a connection outside the counted requests')
  { trace_requests: traces.size, business_requests: requests, origin_connections: connections }
end

public def case_egr_04(scratch)
  check(cli_json('status').dig('connection', 'state') == 'disconnected', 'Local exit protection requires a disconnected guest')
  # One minute is the shortest supported allow-cache lifetime. Disable background
  # refresh so the switch to the wrong country can be observed on demand.
  vm_proxy_settings(scratch) do |settings|
    settings.merge!('proxyRoutes' => [], 'proxiesPaused' => true, 'egressPausedRules' => nil,
                    'egressProtection' => { enabled: false, groups: [], prefetch: 0, halfLife: 1 })
  end
  wait_until(12, 'The guest relay did not stop before the direct control') { !proxy_running? }

  route = command('/sbin/route', '-n', 'get', SMOKE_DIRECT_ADDRESS)
  check(route.match?(/^\s*interface: lo0$/), 'The synthetic origin does not have its guest-only lo0 route')
  FileUtils.cp(File.expand_path('../../fixture-cert.pem', __dir__), scratch)
  vm_egress_set_trace(DIRECT_EGRESS_DIR, SMOKE_TRACE_COUNTRY)
  smoke_proxy_request(scratch, '--resolve', "#{PROXY_HOST}:443:#{SMOKE_DIRECT_ADDRESS}", expected: SMOKE_DIRECT_ORIGIN)
  control_events = vm_local_egress_events
  control = vm_local_egress_phase(control_events, country: nil, business: 1)

  cli('drop-protection', 'on')
  rules = [{ name: 'VM local exit rule', rules: [PROXY_RULE], countries: [SMOKE_TRACE_COUNTRY],
             enabled: false, when_unverified: 'block' }]
  cli('config', 'set', 'egress.rule', JSON.generate(rules))
  check(setting('local.egress_prefetch') == 0 && setting('local.egress_half_life') == 1,
        'The guest did not adopt the test cache settings')
  egress_started = true
  cli('egress', 'set', 'on')
  wait_until(12, 'Exit protection did not start the guest relay with zero proxies') do
    state = cli_json('status')
    state.dig('connection', 'state') == 'disconnected' && state.dig('split', 'proxy') == false &&
      state.dig('split', 'proxy_running') == true && state.dig('egress', 'active') == true
  end
  address = address_after_rule_change(PROXY_HOST, synthetic: true)
  resolve = ['--resolve', "#{PROXY_HOST}:443:#{address}"]
  smoke_proxy_request(scratch, *resolve, expected: SMOKE_DIRECT_ORIGIN)
  allowed = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY, name: '本地网络')
  allowed_events = vm_local_egress_events
  allowed_counts = vm_local_egress_phase(allowed_events.drop(control_events.size), country: SMOKE_TRACE_COUNTRY, business: 1)

  vm_egress_set_trace(DIRECT_EGRESS_DIR, VM_EGRESS_WRONG_COUNTRY)
  # The recheck API only revisits known failures. Let the real allow entry
  # expire, then seed a wrong-country verdict before timing the rechecked block.
  sleep 61
  address = address_after_rule_change(PROXY_HOST, synthetic: true)
  resolve = ['--resolve', "#{PROXY_HOST}:443:#{address}"]
  rule = allowed.fetch('rule')
  vm_egress_expect_denied(scratch, resolve, 7)
  vm_egress_path(state: 'blocked', country: VM_EGRESS_WRONG_COUNTRY, rule: rule, name: '本地网络')
  trace_count = smoke_origin_events(DIRECT_EGRESS_DIR, 'trace').size
  cli('egress', 'recheck', rule.to_s)
  wrong_recheck = vm_egress_expect_trace(DIRECT_EGRESS_DIR, trace_count, VM_EGRESS_WRONG_COUNTRY)
  denied = vm_egress_expect_denied(scratch, resolve, 1)
  blocked = vm_egress_path(state: 'blocked', country: VM_EGRESS_WRONG_COUNTRY, rule: rule, name: '本地网络')
  blocked_events = vm_local_egress_events
  blocked_counts = vm_local_egress_phase(blocked_events.drop(allowed_events.size), country: VM_EGRESS_WRONG_COUNTRY, business: 0)

  trace_count = smoke_origin_events(DIRECT_EGRESS_DIR, 'trace').size
  vm_egress_set_trace(DIRECT_EGRESS_DIR, SMOKE_TRACE_COUNTRY)
  cli('egress', 'recheck', rule.to_s)
  recovery_recheck = vm_egress_expect_trace(DIRECT_EGRESS_DIR, trace_count, SMOKE_TRACE_COUNTRY)
  smoke_proxy_request(scratch, *resolve, expected: SMOKE_DIRECT_ORIGIN)
  recovered = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY, rule: rule, name: '本地网络')
  recovered_counts = vm_local_egress_phase(vm_local_egress_events.drop(blocked_events.size),
                                          country: SMOKE_TRACE_COUNTRY, business: 1)

  { origin_ipv4: SMOKE_DIRECT_ADDRESS, origin_interface: 'lo0', synthetic_ipv4: address.to_s,
    direct_control: control, allowed: allowed.merge(allowed_counts), blocked: blocked.merge(blocked_counts),
    denied: denied, wrong_country_recheck_traces: wrong_recheck, recovery_recheck_traces: recovery_recheck,
    recovered: recovered.merge(recovered_counts) }
ensure
  cli('egress', 'set', 'off') if egress_started
end

def vm_egress_wait_for_tcp_close(address)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  outcome = begin
    Timeout.timeout(4) do
      Socket.tcp(address, 443, connect_timeout: 4) do |peer|
        # The relay starts its egress check as soon as the synthetic TCP connection opens.
        begin
          peer.readpartial(1)
          'data'
        rescue Errno::ECONNRESET
          'reset'
        rescue EOFError
          'eof'
        end
      end
    end
  rescue Timeout::Error
    'deadline'
  end
  [outcome, started, Process.clock_gettime(Process::CLOCK_MONOTONIC)]
end

public def case_egr_07(scratch)
  vm_egress_set_trace(scratch, TRACE_SILENT)
  smoke_with_only_proxy(scratch, protect: true) do |address|
    trace_count = smoke_origin_events(scratch, 'trace').size
    outcome, started, finished = vm_egress_wait_for_tcp_close(address)
    elapsed = finished - started
    silent = smoke_origin_events(scratch, 'trace').drop(trace_count).select do |event|
      event.key?('loc') && event['loc'].nil? && event.fetch('received_at').between?(started, finished)
    end
    check(!silent.empty?, 'The TCP attempt did not reach the silent trace')
    check(outcome == 'reset' && elapsed.between?(3, 4),
          "Expected a TCP reset after 3s of no response and within 4s (#{outcome}, #{(elapsed * 1000).round} ms)")
    check(smoke_origin_events(scratch, 'business').empty?, 'The silent trace phase leaked a business request')
    blocked = vm_egress_path(state: 'blocked', country: nil)

    trace_count = smoke_origin_events(scratch, 'trace').size
    vm_egress_set_trace(scratch, SMOKE_TRACE_COUNTRY)
    # The first connection after restoration must work without recheck or retries.
    https_exit = smoke_proxy_request(scratch, '--resolve', "#{PROXY_HOST}:443:#{address}")
    recovered_traces = vm_egress_expect_trace(scratch, trace_count, SMOKE_TRACE_COUNTRY)
    business = smoke_origin_events(scratch, 'business').size
    check(business.positive?, 'The first recovered request did not reach the fixture')
    recovered = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY, rule: blocked.fetch('rule'))
    { tcp_outcome: outcome, reset_ms: (elapsed * 1000).round, silent_trace_requests: silent.size,
      blocked: blocked, recovered: recovered, recovered_trace_requests: recovered_traces,
      https_exit: https_exit, recovered_business_requests: business }
  end
end


public def case_egr_21(scratch)
  delay_file = File.join(scratch, TRACE_DELAY)
  File.write(delay_file, '5')
  smoke_with_only_proxy(scratch, protect: true) do |address|
    initial_traces = smoke_origin_events(scratch, 'trace').size
    initial_requests = smoke_origin_events(scratch, 'business').size
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    first = Thread.new do
      proxy_curl(scratch, '--max-time', '8', '--resolve', "#{PROXY_HOST}:443:#{address}")
    end
    begin
      begin
        wait_until(1, 'No trace was in flight before link-down') do
          smoke_origin_events(scratch, 'trace').drop(initial_traces).any? { |event| event['delay_seconds'] == 5 }
        end
      rescue RuntimeError => error
        raise VMFaults::Error.new('inject-failed', safe_error(error.message))
      end
      sleep [started + 1 - Process.clock_gettime(Process::CLOCK_MONOTONIC), 0].max
      fault = VMFaults.with_fault('link-down', seconds: 10) do |lease|
        applied = lease.applied
        check(applied.values_at('interface_up', 'physical_default_present') == [false, false],
              'The ten-second link-down was not observed')
        check(first.join(7), 'The protected request was still open while the interface was down')
        body, _, status = first.value
        check(!status.success? && body.empty?, 'The protected request was released during link-down')
        check(smoke_origin_events(scratch, 'business').size == initial_requests,
              'The fixture received business traffic during link-down')
        restored = lease.wait
        check(restored.fetch('trigger') == 'deadline' && restored.fetch('interface_up') &&
              restored.fetch('same_default_route'), 'The guest route did not recover after link-down')
        { applied: applied, restored: restored, failed_request_exit: status.exitstatus }
      end

      # The interruption targets the first delayed probe. After link recovery,
      # keep the same origin and country and provide a timely verification reply.
      File.unlink(delay_file)
      recovery = {}
      begin
        wait_until(20, 'Only-proxy mode did not recover') do
          recovery[:proxy_running] = proxy_running?
        end
        reopened = address_after_rule_change(PROXY_HOST, synthetic: true)
        before_recheck = smoke_origin_events(scratch, 'trace').size
        https_exit = smoke_proxy_request(scratch, '--resolve', "#{PROXY_HOST}:443:#{reopened}")
        recovery[:fixture_https_exit] = https_exit
        trace_requests = vm_egress_expect_trace(scratch, before_recheck, SMOKE_TRACE_COUNTRY)
        recovered_path = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY)
        # The guarded runner checks public reachability after it restores
        # settings. A public probe here is diagnostic alongside the fixture.
        recovery[:public_https_exit] = https_probe.last.exitstatus
      rescue RuntimeError => error
        raise VMFaults::Error.new('fail', safe_error(error.message), { link_fault: fault, recovery: recovery })
      end
      { link_fault: fault, blocked_business_requests: 0, recovered_https_exit: https_exit,
        recovered_trace_requests: trace_requests, recovered_path: recovered_path, recovery: recovery }
    ensure
      first.join(9)
    end
  end
end
