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

def vm_egress_path(state:, country:, rule: nil, name: '代理 #1')
  result = cli_json('egress', 'status').fetch('result')
  paths = result.fetch('paths')
  check(result['on'] == true && result['active'] == true, 'Exit protection did not stay active')
  check(paths.is_a?(Array) && paths.size == 1 && paths.first.is_a?(Hash),
        'Expected one observed exit protection path')
  path = paths.first
  check(path['name'] == name && path['state'] == state, "Expected #{name} in state #{state}")
  check(path['rule'].is_a?(Integer) && path['rule'].positive? && (rule.nil? || path['rule'] == rule),
        'Exit protection status returned a different rule')
  if country
    check(path['country'] == country, "Expected #{name} to report #{country}")
  else
    check(!path.key?('country'), 'The silent trace acquired a country')
  end
  check(state != 'ok' || result['level'] == 'ok', 'Exit protection did not return to normal')
  rendered = JSON.generate(result)
  check(!rendered.include?(PROXY_NAME) && !rendered.include?(PROXY_HOST),
        'Exit protection status exposed the configured proxy or target')
  path.slice('rule', 'name', 'state', 'country')
end

def vm_egress_expect_denied(scratch, resolve, limit)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  connected, _, status = proxy_curl(scratch, '--ipv4', *resolve, '--max-time', limit.to_s,
                                   '--write-out', '%{time_connect}')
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

def vm_local_egress_events
  File.readlines(File.join(DIRECT_EGRESS_DIR, 'origin-events.jsonl'))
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
        check(applied.fetch('interface_up') == false && applied.fetch('default_route_present') == false,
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
      wait_until(20, 'Only-proxy mode did not recover') { proxy_running? && online? }
      reopened = address_after_rule_change(PROXY_HOST, synthetic: true)
      before_recheck = smoke_origin_events(scratch, 'trace').size
      https_exit = smoke_proxy_request(scratch, '--resolve', "#{PROXY_HOST}:443:#{reopened}")
      trace_requests = vm_egress_expect_trace(scratch, before_recheck, SMOKE_TRACE_COUNTRY)
      { link_fault: fault, blocked_business_requests: 0, recovered_https_exit: https_exit,
        recovered_trace_requests: trace_requests,
        recovered_path: vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY) }
    ensure
      first.join(9)
    end
  end
end
