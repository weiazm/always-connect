# Signed-guest workloads for traffic, on-demand policy, and bounded logs.

def case_trf_01(scratch)
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    proxy = fixture_stream(scratch, PROXY_HOST, address)
    vm_proxy_request(proxy, PROXY_HOST)
    direct_ip = system_ipv4(PROBE_HOST).reject { |ip| SYNTHETIC.include?(ip) }.first
    check(direct_ip && own_tun_route(direct_ip.to_s).last == 'en0' && vm_proxy_route_tun(address),
          'The two live traffic samples do not have distinct system routes')
    direct = guest_tcp(direct_ip.to_s, 443, 4)
    targets = { 'proxy' => address.to_s, 'direct' => direct_ip.to_s }
    observed = wait_until(10, 'The live connections were not classified on their actual paths') do
      rows = cli_json('traffic').dig('result', 'rows')
      matching = targets.map do |path, ip|
        host = path == 'proxy' ? PROXY_HOST : PROBE_HOST
        rows.find do |row|
          row['via'] == path && row['protocol'].include?('TCP 443') &&
            [ip, host].any? { |target| row['address'].include?(target) }
        end
      end
      matching if matching.all?
    end
    check(vm_proxy_routing_requests(scratch).any? { |row| row['host'] == PROXY_HOST },
          'The proxy did not see the connection classified as proxied')
    evidence = { routes: observed.map { |row| row.slice('via', 'protocol', 'reason', 'count', 'proxy_name') } }
    unless observed.first['proxy_name'] == PROXY_NAME
      raise VMFaults::Error.new('fail', 'The proxied traffic row omitted the configured proxy name', evidence)
    end
    evidence
  ensure
    proxy&.close
    direct&.close
  end
end

def quality_on_demand_rule(name, domains:, action:)
  { id: SecureRandom.uuid, name: name, network: 'any', ssids: [], domains: domains, servers: [],
    probe: nil, action: action }
end

def quality_primary_dns_search_domain(domain)
  global = Open3.capture3('/usr/sbin/scutil', stdin_data: "show State:/Network/Global/IPv4\n").first
  service = global[/^\s*PrimaryService\s*:\s*([\da-f-]{36})\s*$/i, 1]
  on_ethernet = global.match?(/^\s*PrimaryInterface\s*:\s*en0\s*$/)
  return { primary_service_on_en0: on_ethernet, configured_search_domain: false, scoped_search_domain: false } unless service

  configured, scoped = %w[Setup State].map do |namespace|
    data = Open3.capture3('/usr/sbin/scutil', stdin_data: "show #{namespace}:/Network/Service/#{service}/DNS\n").first
    search = data[/^\s*SearchDomains\s*:\s*<array>\s*\{\n(.*?)^\s*\}/m, 1].to_s
    search.match?(/^\s*\d+\s*:\s*#{Regexp.escape(domain)}\s*$/) ||
      data.match?(/^\s*DomainName\s*:\s*#{Regexp.escape(domain)}\s*$/)
  end
  { primary_service_on_en0: on_ethernet, configured_search_domain: configured, scoped_search_domain: scoped }
end

def case_od_02(scratch)
  domain = 'corp.test'
  observed = {}
  receipt = vm_fault_run(scratch, seconds: 120, offline: 35) do |finish|
    TCPServer.open('127.0.0.1', 0) do |server|
      own_set_gateway("127.0.0.1:#{server.addr[1]}")
      cli('config', 'set', 'general.auto_connect_on_launch', 'on')
      cli('connect')
      own_fixture_accept(server, 12).close
      cli('disconnect')
      cli('wait', '--until', 'disconnected', '--timeout', '15')
      observed[:manual_positive_control] = true
      match = quality_on_demand_rule('Fixture search domain', domains: [domain], action: 'connect')
      fallback = quality_on_demand_rule('Fixture other wired network', domains: [], action: 'disconnect')
      fallback[:network] = 'wired'
      baseline = own_helper_log
      read_stops = lambda do
        cli_json('logs', '--source', 'app', '--since', '5m').dig('result', 'lines')
          .grep(/disconnected.*role=on.demand/i)
      end
      baseline_stops = read_stops.call
      cli('config', 'set', 'local.on_demand', JSON.generate(enabled: true, rules: [match, fallback]))
      check(own_tun_state.last == 'disconnected', 'The baseline network started a connection')
      VMFaults.with_fault('search-domain', seconds: 30, parameters: [domain]) do |fault|
        check(fault.applied.fetch('injected_value_present'), 'The search domain did not reach the system resolver')
        observed.merge!(quality_primary_dns_search_domain(domain))
        unless IO.select([server], nil, nil, 19)
          raise VMFaults::Error.new('fail', 'The injected search domain did not start an automatic connection',
                                    observed.merge(search_domain_present: true, status: own_tun_state,
                                    policy_enabled: setting('local.on_demand_enabled'),
                                    launch_auto_connect: setting('general.auto_connect_on_launch'),
                                    waiting: cli_json('status').fetch('waiting'),
                                    new_engine_attempts: own_attempts(own_new_log(baseline)).size))
        end
        peer = server.accept
        observed[:during] = own_tun_state
        check(observed[:during].first == 'own' && observed[:during].last != 'disconnected',
              'The matching DNS search domain did not start the saved connection')
        observed[:search_domain_restored] = !fault.wait.fetch('injected_value_present')
        wait_until(20, 'Removing the search domain did not stop the automatic connection') do
          own_tun_state.last == 'disconnected' && (read_stops.call - baseline_stops).any?
        end
        observed[:after] = own_tun_state
        observed[:connection_started] = own_attempts(own_new_log(baseline)).any?
        check(observed[:connection_started], 'The background service did not start the automatic connection')
      ensure
        peer&.close
      end
    end
    finish.call
  end
  observed.merge(guarded_run_exit: receipt.fetch(:exit))
end

def quality_rewrite_rules(snapshot)
  1_000.times do |index|
    proxy_config('proxy.rules', [PROXY_RULE, "full:vm-log-#{index % 2}.example"])
  end
  cli('config', 'export', snapshot, '--snapshot')
  routes = JSON.parse(File.read(snapshot)).dig('settings', 'proxyRoutes')
  check(routes.one? && routes.first.fetch('sites') == [PROXY_RULE, 'full:vm-log-1.example'],
        'The final proxy rule write was not applied')
end

def case_diag_08(scratch)
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    cli('drop-protection', 'off')
    quality_rewrite_rules(File.join(scratch, 'verify-proxy-rules.json'))
    own_unreachable_gateway do |target|
      own_set_gateway(target)
      baseline = own_helper_log
      cli('connect')
      wait_until(20, 'The background service did not process the log rotation login') do
        # The rotation may replace the log, so look for a line not seen before.
        own_attempts(own_helper_log - baseline).any?
      end
    ensure
      cli('disconnect')
      cli('wait', '--until', 'disconnected', '--timeout', '18')
    end
    { rule_changes: 1_000, login_ended: true }
  end
end

def quality_perf_samples(samples)
  %i[app background_service].each do |process|
    entry = samples.fetch(process)
    check(entry.fetch(:samples).size == 4 && entry.fetch(:medians).values.none?(&:nil?),
          "The guest did not provide four complete samples for #{process}")
  end
  samples
end

def case_egr_20(scratch)
  state = cli_json('status')
  check(state.dig('connection', 'state') == 'disconnected' && !state.dig('split', 'proxy_running'),
        'The overhead comparison did not start idle')
  disabled = quality_perf_samples(vm_proxy_perf_read)
  samples = vm_proxy_restore_settings(scratch) do
    smoke_with_only_proxy(scratch, protect: true) do |address|
      vm_proxy_https(scratch, PROXY_HOST, address)
      vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY)
      idle = quality_perf_samples(vm_proxy_perf_read)
      active = quality_perf_samples(quality_protected_workload(scratch, address))
      vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY)
      { disabled: disabled, protected_idle: idle, protected_active: active }
    end
  end
  wait_until(12, 'The proxy stayed active after the workload') { !proxy_running? }
  samples.merge(recovered: quality_perf_samples(vm_proxy_perf_read))
end

def quality_protected_workload(scratch, address)
  stop = false
  exchanges = Queue.new
  worker = Thread.new do
    until stop
      started = vm_proxy_now
      vm_proxy_https(scratch, PROXY_HOST, address)
      exchanges << vm_proxy_now
      pause = 0.25 - (vm_proxy_now - started)
      sleep(pause) if pause.positive?
    end
  end
  worker.report_on_exception = false
  wait_until(5, 'The protected HTTPS workload did not start') { !exchanges.empty? || !worker.alive? }
  start = vm_proxy_now
  samples = vm_proxy_perf_read
  elapsed = vm_proxy_now - start
  stop = true
  worker.value
  completed = Array.new(exchanges.size) { exchanges.pop }.select { |timestamp| timestamp >= start }
  check(completed.size >= 8 && completed.first - start <= 1 && completed.last - start >= elapsed - 1,
        'The protected HTTPS workload did not span the active sample window')
  samples.merge(https_requests: completed.size)
ensure
  stop = true
  worker&.join
end

def quality_stage(id, phase, observed = {}, seconds = 35)
  lifecycle_mark(id, phase, observed)
  lifecycle_wait(id, "#{phase}-observed", seconds)
end

def case_cli_11(scratch)
  id = 'CLI-11'
  smoke_with_only_proxy(scratch, protect: true) do
    quality_stage(id, 'fixture', {}, 90)
  end

  directory = own_tun_dir(id)
  own_tun_gateway(directory) do |endpoint, options, _|
    own_tun_configure(scratch, endpoint)
    own_tun_preflight(directory, options, {})
    cli('connect')
    tunnel = own_tun_connected(directory)
    cli('drop-protection', 'on')
    quality_stage(id, 'connected', {}, 55)
    check(own_tun_state == %w[own connected] && own_tun_interface == tunnel,
          'The connection did not persist through the console changes')
  ensure
    failure = $!
    begin
      cli('disconnect')
      cli('wait', '--until', 'direct', '--timeout', '20')
    rescue StandardError
      raise unless failure
    end
  end
  check(online?, 'Direct HTTPS did not recover after the connected CLI test')

  # Exit protection's configured and paused states remain visible on the
  # panel while disconnected. Use those states for the sharing round trip.
  rollback = File.join(scratch, 'rollback.json')
  share = File.join(scratch, 'configuration.toml')
  rule_name = 'VM CLI Share'
  cli('drop-protection', 'on')
  cli('config', 'set', 'egress.rule', '[]')
  cli('config', 'export', rollback, '--snapshot')
  rule = vm_egress_fixture_rule(rule_name, ['full:vm-cli-share.example']).merge(enabled: false)
  cli('config', 'set', 'egress.rule', JSON.generate([rule]))
  cli('config', 'export', share)
  cli('config', 'import', rollback, '--snapshot')
  quality_stage(id, 'sharing', { rollback: rollback, share: share, rule_name: rule_name }, 85)
  { live_tunnel: true, egress_rule_counts: [0, 1, 0], snapshot_restored_by_console: true }
end

def case_drop_13(scratch)
  id = 'DROP-13'
  disconnect_wait_s = nil
  observed = vm_fault_run(scratch, seconds: 140, offline: 110) do |finish|
    cli('config', 'set', 'general.auto_connect_on_launch', 'off')
    cli('config', 'set', 'cisco.server', JSON.generate([{ name: 'VPN-A', address: '192.0.2.29' }]))
    cli('drop-protection', 'on')
    command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', 'vm-fixture')
    cli('connect')
    wait_until(18, 'The test connection did not enter the protected hold') { lifecycle_status.fetch(:holding) }
    check(!online?, 'Public HTTPS succeeded during the protection hold')
    lifecycle_mark(id, 'held')
    deadline = vm_proxy_now + 80
    wait_until(80, 'The signed control channel did not return after the crash') do
      check(!File.file?(File.join(lifecycle_case_dir(id), 'orchestration-failed')), 'The console observation stopped')
      File.file?(File.join(lifecycle_case_dir(id), 'crashed')) &&
        Open3.capture3(CLI, '--json', 'status').last.success?
    end
    wait_until([deadline - vm_proxy_now, 12].min, 'Protection was not still holding after relaunch') do
      lifecycle_status.fetch(:holding)
    end
    check(!online?, 'Public HTTPS succeeded after the process crash')
    quality_stage(id, 'resumed')
    disconnect_started = vm_proxy_now
    cli('disconnect')
    # After an App crash, state is already disconnected while holding=true;
    # wait for --until direct (holding=false) before exiting the guarded run so
    # `alwaysconnect run` does not probe while PF is still flushing.
    cli('wait', '--until', 'direct', '--timeout', '18')
    disconnect_wait_s = (vm_proxy_now - disconnect_started).round(3)
    finish.call
  end
  check(online?, 'Public HTTPS did not recover after the explicit disconnect')
  { blocked_before_and_after_crash: true, guarded_run_exit: observed.fetch(:exit),
    disconnect_wait_s: disconnect_wait_s, public_https_recovered: true }
end

def case_prx_16(scratch)
  case_prx_13(scratch) do |phase, evidence|
    quality_stage('PRX-16', phase, evidence)
  end
end

def case_egr_16(scratch)
  id = 'EGR-16'
  sites = [PROXY_RULE, "full:#{EGRESS_OTHER_HOST}"]
  rule = vm_egress_fixture_rule('VM exit states', sites).merge(enabled: false)
  smoke_with_only_proxy(scratch, protect: true, sites: sites, rules: [rule], prefetch: 0) do |address|
    vm_proxy_https(scratch, PROXY_HOST, address)
    normal = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY)
    quality_stage(id, 'normal', normal)
    vm_egress_set_trace(scratch, VM_EGRESS_WRONG_COUNTRY)
    # A new site on the same rule and proxy forces a real exit verification.
    # Explicit recheck is reserved for observations already marked blocked.
    blocked = vm_egress_visit(scratch, host: EGRESS_OTHER_HOST, denied: true,
                              trace_country: VM_EGRESS_WRONG_COUNTRY, trace_count: 1)
    path = vm_egress_path(state: 'blocked', country: VM_EGRESS_WRONG_COUNTRY, rule: normal.fetch('rule'))
    quality_stage(id, 'blocked', blocked.merge(path: path))
    quality_stage(id, 'restart')
    wait_until(15, 'The matching service did not return') { cli_json('status').dig('helper', 'matches_bundle') }
    cli('egress', 'set', 'off')
    quality_stage(id, 'paused', vm_egress_status.slice('on', 'active', 'level'))
    { normal_and_blocked_at_origin: true, egress_paused: true }
  end
end

def case_egr_17(scratch)
  id = 'EGR-17'
  File.write(File.join(scratch, 'quality-egress-control'), '')
  other = "full:#{EGRESS_OTHER_HOST}"
  control = 'full:example.com'
  rules = [vm_egress_fixture_rule('Country fixture', [PROXY_RULE]),
           vm_egress_fixture_rule('Exception fixture', [other, control])]
  smoke_with_only_proxy(scratch, protect: true, sites: [PROXY_RULE, other, control], rules: rules) do
    vm_egress_set_trace(scratch, VM_EGRESS_WRONG_COUNTRY)
    before = vm_egress_visit(scratch, denied: true, trace_country: VM_EGRESS_WRONG_COUNTRY)
    quality_stage(id, 'country', before, 55)
    country = vm_egress_visit(scratch, trace_country: VM_EGRESS_WRONG_COUNTRY)
    before_other = vm_egress_visit(scratch, host: EGRESS_OTHER_HOST, denied: true,
                                  trace_country: VM_EGRESS_WRONG_COUNTRY)
    quality_stage(id, 'exception', before_other, 55)
    exception = vm_egress_visit(scratch, host: EGRESS_OTHER_HOST, trace_count: 0)
    control_still_denied = vm_egress_visit(scratch, host: 'example.com', denied: true,
                                          trace_country: VM_EGRESS_WRONG_COUNTRY)
    path = File.join(scratch, 'egress-rules.json')
    cli('config', 'export', path, '--snapshot')
    country_rule, exception_rule = JSON.parse(File.read(path)).dig('settings', 'egressProtection', 'groups')
    check(country_rule.fetch('expect').include?(VM_EGRESS_WRONG_COUNTRY) &&
          !exception_rule.fetch('expect').include?(VM_EGRESS_WRONG_COUNTRY) &&
          exception_rule.fetch('exceptions') == [other], 'The UI did not persist both scoped changes')
    quality_stage(id, 'persisted', {}, 55)
    { country_before: before, country_after: country, exception_before: before_other,
      exception_after: exception, control_still_denied: control_still_denied, settings_persisted: true }
  end
end

def case_trf_02(scratch)
  id = 'TRF-02'
  File.write(File.join(scratch, 'serve-speed'), '')
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    quality_stage(id, 'idle-before')
    body, error, status = proxy_curl(scratch, '--resolve', "#{PROXY_HOST}:443:#{address}",
                                    '--max-time', '55', '--limit-rate', '2M', '--output', File::NULL,
                                    '--write-out', '%{size_download} %{speed_download}', path: '/speed')
    check(status.success?, "The 50 MiB HTTPS transfer failed: #{safe_error(error)}")
    size, rate = body.split.map { |field| Float(field) }
    check(size == 50 * 1024 * 1024 && rate.positive?, 'The client did not receive the 50 MiB fixture')
    quality_stage(id, 'idle-after', { bytes: size.to_i, bytes_per_second: rate })
    { bytes: size.to_i, bytes_per_second: rate }
  end
end
