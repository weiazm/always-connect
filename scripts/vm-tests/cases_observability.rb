# Guest-only checks. Route and service faults run through the private worker.
OBS_LOGIN_GATEWAY = '192.0.2.29'.freeze

def obs_online
  wait_until(24, 'Guest HTTPS did not recover before the next observability phase') { online? }
end

def obs_incidents
  cli_json('diag', 'incidents', '--last', '20', '--redact').fetch('result').fetch('incidents')
end

def obs_export(scratch, name)
  path = File.join(scratch, name)
  cli('diag', 'export', path)
  File.read(path)
end

def obs_section(report, title)
  report.split("\n[#{title}] ", 2).last.to_s.split("\n[", 2).first.to_s
end

def obs_login_progress
  status = cli_json('status')
  tags = {
    'helper' => ['[engine] start', '[engine] exit', 'spawning openconnect', 'protected login paused'],
    'relay' => ['relay ready', 'asking the service to start', 'service took the connect', 'step failed'],
  }
  logs = tags.transform_values { {} }
  tags.each do |source, prefixes|
    lines = cli_json('logs', '--source', source, '--since', '2m').dig('result', 'lines') || []
    logs[source] = prefixes.to_h { |prefix| [prefix, lines.count { |line| line.include?(prefix) }] }
  end
  { state: status.dig('connection', 'state'), holding: status.dig('drop_protection', 'holding'),
    waiting: status['waiting'], log_counts: logs }
end

def obs_guarded_login(scratch, protected_login: true, drop_protection: 'off', fault: 'observability-gateway',
                      fault_seconds: 65, run_seconds: 150, offline: 60, leave_keychain_prompt_open: false)
  result = nil
  reopened_for_cleanup = false
  waiting_after_disconnect = nil
  receipt = vm_fault_run(scratch, seconds: run_seconds, offline: offline) do |finish|
    prev_user_out, _, prev_user_status = Open3.capture3('/usr/bin/defaults', 'read', 'group.com.alwaysconnect.app', 'username')
    had_prev_user = prev_user_status.success?
    prev_user = prev_user_out.strip
    begin
      cli('config', 'set', 'general.auto_connect_on_launch', 'off')
      cli('config', 'set', 'local.on_demand_enabled', 'off')
      cli('config', 'set', 'cisco.server', JSON.generate([{ name: 'VPN-A', address: OBS_LOGIN_GATEWAY }]))
      cli('server', 'select', 'VPN-A')
      command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', 'vm-fixture')
      if protected_login
        protection_hold
        result = yield
      else
        cli('drop-protection', drop_protection)
        VMFaults.with_fault(fault, seconds: fault_seconds) do
          cli('connect')
          result = yield
        end
      end
    ensure
      cli('disconnect')
      begin
        cli('wait', '--until', 'direct', '--timeout', '15')
      rescue GuestCommandFailed => error
        raise unless !protected_login && error.command_exit_code == 5

        cli('app', 'quit')
        wait_for_app_quit
        open_app
        wait_until(22, 'The guest App did not reopen for login cleanup') { Open3.capture3(CLI, 'version').last.success? }
        cli('wait', '--until', 'direct', '--timeout', '15')
        reopened_for_cleanup = true
      end
      if leave_keychain_prompt_open
        # OBS-02 (DESIGN §125.19) intentionally leaves the macOS SecurityAgent
        # keychain dialog unclicked through disconnect and `alwaysconnect run`
        # rollback, so status['waiting'] truthfully remains 'keychain' here.
        waiting_after_disconnect = cli_json('status')['waiting']
      else
        last_status = nil
        begin
          wait_until(8, 'The guest App stayed waiting for input after disconnect') do
            last_status = cli_json('status')
            last_status['waiting'].nil?
          end
        rescue RuntimeError => error
          raise VMFaults::Error.new('fail', safe_error(error.message),
                                    waiting: last_status&.fetch('waiting', nil),
                                    connection: last_status&.fetch('connection', nil))
        end
      end
      if had_prev_user
        Open3.capture3('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', prev_user)
      else
        Open3.capture3('/usr/bin/defaults', 'delete', 'group.com.alwaysconnect.app', 'username')
      end
    end
    finish.call
  end
  # After `vm_fault_run` has verified rollback with the OS keychain prompt still
  # open, restart the App once so macOS dismisses its SecurityAgent dialog and
  # reuse_gate sees `waiting == nil` even on a shared clone.
  if leave_keychain_prompt_open && !cli_json('status')['waiting'].nil?
    cli('app', 'quit')
    wait_for_app_quit
    open_app
    wait_until(22, 'The guest App did not reopen after dismissing the keychain prompt') do
      Open3.capture3(CLI, 'version').last.success?
    end
    wait_until(8, 'The guest App stayed waiting for input after restart') do
      cli_json('status')['waiting'].nil?
    end
    reopened_for_cleanup = true
  end
  extra = { run_exit: receipt.fetch(:exit), reopened_for_cleanup: reopened_for_cleanup }
  extra[:waiting_after_disconnect] = waiting_after_disconnect if leave_keychain_prompt_open
  result.merge(extra)
end

def obs_proxy_failure(scratch)
  smoke_with_only_proxy(scratch) do |address, fixture|
    control = File.join(scratch, 'proxy-down')
    smoke_proxy_request(scratch, '--resolve', "#{PROXY_HOST}:443:#{address}")
    File.write(control, "offline\n")
    begin
      smoke_verify_socks_outage(fixture.fetch('proxy'))
      _, _, request = proxy_curl(scratch, '--resolve', "#{PROXY_HOST}:443:#{address}", '--max-time', '3')
      check(!request.success?, 'The proxy request unexpectedly succeeded during the outage')
      yield
    ensure
      File.unlink(control) if File.exist?(control)
      cli('split', 'proxy', 'off')
    end
  end
end

def case_obs_01(scratch)
  previous = obs_incidents.map { |row| row['id'] }
  incident = nil
  receipt = vm_fault_run(scratch, seconds: 120, offline: 55) do |finish|
    VMFaults.with_fault('router-arp', seconds: 40) do
      incident = wait_until(30, 'No automatic router ARP snapshot within 30 seconds') do
        Open3.capture3('/sbin/ping', '-c', '1', '-W', '350', '203.0.113.31')
        row = obs_incidents.find { |entry| entry['reason'] == 'router-arp-failure' && !previous.include?(entry['id']) }
        if row
          log = cli_json('logs', '--source', 'helper', '--since', '2m').dig('result', 'lines')
          row if log.any? { |line| line.include?('[net] router-arp-failure') }
        end
      end
    end
    wait_until(18, 'The restored router did not pass the checkup') do
      online? && cli_json('checkup').dig('result', 'items').any? { |row| row['id'] == 'router.reachable' && row['passed'] }
    end
    finish.call
  end
  section = obs_section(obs_export(scratch, 'arp-diagnostics.txt'), 'network.incidents')
  check(section.include?('router-arp-failure') && !section.match?(/\b(?:\d{1,3}\.){3}\d{1,3}\b/),
        'The report missed the router event or included a network address')
  { snapshot: incident.fetch('id'), router_restored: true, run_exit: receipt.fetch(:exit) }
end

# 2026-12-18 (DESIGN §116): the router stopped answering ARP, every login
# attempt ended before the gateway answered, and the panel only said the
# connection ended before the tunnel while the user waited for a phone
# prompt that could not come. The gateway (TEST-NET, not attached) is
# reached through the unanswered router, so the login never leaves the Mac.
OBS_NO_ROUTER = '这台 Mac 找不到路由器，登录发不出去；网络恢复后自动继续，久了可关开一次 Wi-Fi'.freeze

def obs_lost_router(scratch, drop_protection:)
  obs_online
  observed = []
  obs_guarded_login(scratch, protected_login: false, drop_protection: drop_protection, fault: 'router-lost',
                    fault_seconds: 200, run_seconds: 260, offline: 220) do
    started = Time.now
    status = nil
    begin
      wait_until(170, 'The own connection never said this Mac cannot find its router') do
        status = cli_json('status')
        error = status['last_error']
        observed << error unless error.nil? || observed.include?(error)
        error == OBS_NO_ROUTER
      end
    rescue RuntimeError => error
      raise VMFaults::Error.new('fail', safe_error(error.message), last_errors: observed.first(6),
                                service_log: own_log_excerpt(cli_json('logs', '--source', 'helper', '--since', '4m').dig('result', 'lines'),
                                                             pattern: /path check|\[engine\]|\[net\]/),
                                connection: status&.dig('connection', 'state'))
    end
    log = cli_json('logs', '--source', 'helper', '--since', '4m').dig('result', 'lines')
    check(log.any? { |line| line.include?('path check (网关探测): 路由器地址解析不到') }, 'The service log did not name the lost router')
    { router_lost_reported: true, seconds_to_report: (Time.now - started).round, earlier_errors: observed.size - 1 }
  end
end

# With drop protection the service is told the gateway's address up front.
def case_obs_07(scratch)
  obs_lost_router(scratch, drop_protection: 'on')
end

# Without it, and without a login certificate, the service has no gateway
# address to try. The router alone has to answer the question.
def case_obs_09(scratch)
  obs_lost_router(scratch, drop_protection: 'off')
end

def case_obs_02(scratch)
  obs_guarded_login(scratch, leave_keychain_prompt_open: true) do
    snapshot = cli_json('diag', 'snapshot').fetch('result').fetch('text')
    check(snapshot.match?(/^pf .*kind=login rules=[1-9]/), 'The snapshot did not verify the installed login rules')
    check(snapshot.match?(/^pf-holder=\S+ gateways=[1-9]\d* port=443$/), 'The login rules let no gateway through')
    check(snapshot.include?("path role=vpn-gateway address=#{OBS_LOGIN_GATEWAY} "), 'The configured gateway path is missing')
    { login_rules: true, gateway_path: true }
  end
end

def case_obs_03(scratch)
  original = obs_incidents
  previous = original.map { |row| row['id'] }
  last_update = original.select { |row| %w[update-before update-after].include?(row['reason']) }
                        .map { |row| row['at'] }.max
  # Candidate enrollment can also replace a service. Let the per-reason
  # capture window expire before testing a separate replacement.
  if last_update
    delay = last_update + 302 - Time.now.to_i
    sleep delay if delay.positive?
  end
  reasons = []
  receipt = vm_fault_run(scratch, seconds: 145, offline: 55) do |finish|
    VMFaults.with_fault('observability-swap', seconds: 48) do
      wait_until(15, 'The old and new service did not both capture their network state') do
        reasons = obs_incidents.reject { |row| previous.include?(row['id']) }.map { |row| row['reason'] }
        %w[update-before update-after].all? { |reason| reasons.include?(reason) }
      end
      log = cli_json('logs', '--source', 'helper', '--since', '3m').dig('result', 'lines')
      check(log.any? { |line| line.match?(/\[service\] retired name=\S+ signal=SIGKILL/) }, 'No forced leftover process in the service log')
    end
    finish.call
  end
  { before_and_after: true, forced_process_logged: true, run_exit: receipt.fetch(:exit) }
rescue VMFaults::Error
  raise
rescue RuntimeError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), capture_reasons: reasons)
end

# The five-minute, hourly and daily windows are covered by unit tests
# (core/src/network_snapshot/store.rs); here the first request is kept and the
# next ones are refused, and what is on disk stays small and private.
def case_obs_04(_scratch)
  previous = obs_incidents.map { |row| row['id'] }
  replies = 3.times.map do
    stdout, _, status = Open3.capture3(CLI, '--json', 'diag', 'snapshot', '--redact')
    refusal = JSON.parse(stdout).dig('error', 'message').to_s
    check(status.success? || refusal.include?('限频'), 'Unexpected snapshot refusal')
    sleep 1
    status.success? ? 'kept' : 'limited'
  end
  check(replies == %w[kept limited limited], "Three quick requests were #{replies.join(', ')}")
  fresh = obs_incidents.reject { |row| previous.include?(row['id']) || row['reason'] != 'manual' }
  check(fresh.length == 1, "Three quick requests left #{fresh.length} records")
  sizes = VMFaults.inspect_guest('incident-disk')
  check(sizes.fetch('files').between?(1, 20) && sizes.fetch('largest_bytes') <= 32 * 1024, 'Incident retention exceeded its bound')
  { replies: replies, retention: sizes }
end

# A proxy that stops answering leaves the network state of that moment on disk.
# A proxy that answers but cannot open one site does not.
OBS_REFUSED_SITE = 'vm-refused.example'.freeze

def case_obs_10(scratch)
  previous = obs_incidents.map { |row| row['id'] }
  captured = -> { obs_incidents.reject { |row| previous.include?(row['id']) }.map { |row| row['reason'] } }
  stop = File.join(scratch, 'proxy-down')
  observed = {}
  vm_case_proxy_fixture(scratch, sites: [PROXY_RULE, "full:#{OBS_REFUSED_SITE}"]) do
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_https(scratch, PROXY_HOST, address)
    asked = vm_proxy_routing_requests(scratch).size
    vm_proxy_denied(scratch, OBS_REFUSED_SITE, address_after_rule_change(OBS_REFUSED_SITE, synthetic: true))
    check(vm_proxy_routing_requests(scratch).drop(asked).any? { |row| row['host'] == OBS_REFUSED_SITE },
          'The proxy never received the site that it refuses')
    vm_proxy_https(scratch, PROXY_HOST, address)
    sleep 3
    observed[:after_refused_site] = captured.call
    check(observed[:after_refused_site].empty?, 'A site that the working proxy refused was recorded as a network failure')

    outage = lambda do
      File.write(stop, '')
      vm_proxy_denied(scratch, PROXY_HOST, address)
    end
    outage.call
    begin
      wait_until(10, 'The unreachable proxy left no network snapshot') { captured.call.include?('proxy-unreachable') }
    ensure
      observed[:after_first_outage] = captured.call
    end
    section = obs_section(obs_export(scratch, 'proxy-incident.txt'), 'network.incidents')
    check(section.include?('proxy-unreachable'), 'The diagnostic export does not list the snapshot')
    check(!section.match?(/\b(?:\d{1,3}\.){3}\d{1,3}\b/) && [PROXY_HOST, PROXY_NAME].none? { |name| section.include?(name) },
          'The exported snapshot names an address, a site or the proxy')

    File.unlink(stop)
    vm_proxy_https(scratch, PROXY_HOST, address)
    outage.call
    sleep 4
    observed[:after_second_outage] = captured.call
    check(observed[:after_second_outage] == ['proxy-unreachable'], 'The same reason was recorded twice within five minutes')
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed.merge(error.observed))
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

def case_obs_06(scratch)
  observed_events = []
  observed_login = {}
  phase = 'login'
  # The synthetic account persists across App reopen. Keep all guarded
  # phases on the same no-autoconnect baseline, including rollback.
  cli('config', 'set', 'general.auto_connect_on_launch', 'off')
  cli('config', 'set', 'local.on_demand_enabled', 'off')
  obs_online
  login = obs_guarded_login(scratch, protected_login: false) do
    wait_until(40, 'The gateway failure was not recorded') do
      events = obs_section(obs_export(scratch, 'login.txt'), 'events')
      observed_events = events.scan(/^\d{4}-\d{2}-\d{2}T\S+ ([a-z-]+(?: (?:role|errno)=[a-zA-Z-]+)?)\b/).flatten.uniq
      observed_login = obs_login_progress
      observed_events.any? { |event| event.start_with?('gateway-unreachable', 'login-transport-failed') }
    end
    { login_failure: true }
  end
  phase = 'proxy'
  obs_online
  vm_fault_run(scratch, seconds: 145, offline: 55) do |finish|
    obs_proxy_failure(scratch) do
      wait_until(20, 'The proxy outage was not recorded') do
        obs_section(obs_export(scratch, 'proxy.txt'), 'events').include?('proxy-unreachable')
      end
    end
    finish.call
  end
  phase = 'service-replacement'
  obs_online
  previous_service_events = obs_section(obs_export(scratch, 'before-replacement.txt'), 'events').lines.grep(/ service-replaced\b/)
  vm_fault_run(scratch, seconds: 145, offline: 55) do |finish|
    VMFaults.with_fault('observability-swap', seconds: 48) do
      wait_until(15, 'The service restart was not recorded') do
        current = obs_section(obs_export(scratch, 'replaced.txt'), 'events').lines.grep(/ service-replaced\b/)
        !(current - previous_service_events).empty?
      end
    end
    finish.call
  end
  phase = 'after-restart'
  quit_app
  open_app
  wait_until(25, 'The guest App did not reopen') { Open3.capture3(CLI, 'version').last.success? }
  report = obs_export(scratch, 'after-restart.txt')
  events = obs_section(report, 'events')
  check((events.include?('gateway-unreachable') || events.include?('login-transport-failed')) &&
        %w[proxy-unreachable service-replaced].all? { |event| events.include?(event) },
        'At least one earlier failure was lost across restart')
  # Every section of every export, not only the history: the failed login and
  # the replaced service leave their traces elsewhere too.
  exports = %w[login.txt proxy.txt replaced.txt after-restart.txt].map { |name| File.read(File.join(scratch, name)) }
  leaked = [OBS_LOGIN_GATEWAY, PROXY_HOST, 'vm-fixture', 'VPN-A'].select { |secret| exports.any? { |text| text.include?(secret) } }
  check(!events.match?(/\b(?:\d{1,3}\.){3}\d{1,3}\b/) && leaked.empty?, 'A diagnostic export includes private fields')
  obs_online
  { gateway_failure: true, proxy_failure: true, service_restart: true, after_app_restart: true, redacted: true,
    reopened_for_login_cleanup: login.fetch(:reopened_for_cleanup) }
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, error.message,
                           error.observed.merge(phase: phase, observed_events: observed_events, login: observed_login))
rescue RuntimeError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), phase: phase,
                           observed_events: observed_events, login: observed_login)
end
