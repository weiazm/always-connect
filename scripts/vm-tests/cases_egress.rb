# Guest egress cases use the smoke SOCKS5 origin and the guest rollback guard.

VM_EGRESS_WRONG_COUNTRY = 'CA'.freeze

def vm_egress_set_trace(scratch, country)
  control = File.join(scratch, SMOKE_TRACE_CONTROL)
  File.write(control + '.partial', "#{country}\n")
  File.rename(control + '.partial', control)
end

def vm_egress_expect_trace(scratch, since, country)
  matching = smoke_origin_events(scratch, 'trace').drop(since).count { |event| event['loc'] == country }
  check(matching.positive?, "The fixture did not see a new #{country} trace")
  matching
end

def vm_egress_path(state:, country:, rule: nil)
  result = cli_json('egress', 'status').fetch('result')
  paths = result.fetch('paths')
  check(result['on'] == true && result['active'] == true, 'Exit protection did not stay active')
  check(paths.is_a?(Array) && paths.size == 1 && paths.first.is_a?(Hash),
        'Expected one observed exit protection path')
  path = paths.first
  check(path['name'] == '代理 #1' && path['state'] == state, "Expected the redacted proxy path in state #{state}")
  check(path['rule'].is_a?(Integer) && path['rule'].positive? && (rule.nil? || path['rule'] == rule),
        'Exit protection status returned a different rule')
  if country
    check(path['country'] == country, "Expected the proxy path to report #{country}")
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
  vm_egress_set_trace(scratch, SMOKE_TRACE_SILENT)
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
