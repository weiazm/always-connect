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

def obs_guarded_login(scratch, protected_login: true)
  result = nil
  reopened_for_cleanup = false
  receipt = vm_fault_run(scratch, seconds: 150, offline: 60) do |finish|
    begin
      cli('config', 'set', 'general.auto_connect_on_launch', 'off')
      cli('config', 'set', 'local.on_demand_enabled', 'off')
      cli('config', 'set', 'cisco.server', JSON.generate([{ name: 'VPN-A', address: OBS_LOGIN_GATEWAY }]))
      cli('mode', 'set', 'own')
      cli('server', 'select', 'VPN-A')
      command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', 'vm-fixture')
      if protected_login
        protection_hold
        result = yield
      else
        cli('drop-protection', 'off')
        VMFaults.with_fault('observability-gateway', seconds: 65) do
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
        command('/usr/bin/open', '-g', APP)
        wait_until(22, 'The guest App did not reopen for login cleanup') { Open3.capture3(CLI, 'version').last.success? }
        cli('wait', '--until', 'direct', '--timeout', '15')
        reopened_for_cleanup = true
      end
    end
    finish.call
  end
  result.merge(run_exit: receipt.fetch(:exit), reopened_for_cleanup: reopened_for_cleanup)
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

def case_obs_02(scratch)
  obs_guarded_login(scratch) do
    snapshot = cli_json('diag', 'snapshot').fetch('result').fetch('text')
    check(snapshot.match?(/^pf .*kind=login rules=[1-9]/), 'The snapshot did not verify the installed login rules')
    check(snapshot.match?(/^pf-holder=\S+ gateways=\d+ port=443$/), 'Login gateway count or port is missing')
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

def case_obs_04(scratch)
  previous = obs_incidents.map { |row| row['id'] }
  receipt = vm_fault_run(scratch, seconds: 500, offline: 65) do |finish|
    obs_proxy_failure(scratch) do
      began = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      until Process.clock_gettime(Process::CLOCK_MONOTONIC) - began > 360
        stdout, _, status = Open3.capture3(CLI, '--json', 'diag', 'snapshot', '--redact')
        result = JSON.parse(stdout)
        check(status.success? || result.dig('error', 'message').to_s.include?('限频'), 'Unexpected snapshot refusal')
        sleep 12
      end
    end
    finish.call
  end
  incidents = obs_incidents
  fresh = incidents.reject { |row| previous.include?(row['id']) || row['reason'] != 'manual' }
  check(fresh.length.between?(1, 2), 'A repeated trigger escaped the five-minute limit')
  sizes = VMFaults.inspect_guest('incident-disk')
  check(sizes.fetch('files') <= 20 && sizes.fetch('largest_bytes') <= 32 * 1024, 'Incident retention exceeded its bound')
  { consecutive_seconds: 360, manual_snapshots: fresh.length, retention: sizes, run_exit: receipt.fetch(:exit) }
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
  command('/usr/bin/open', '-g', APP)
  wait_until(25, 'The guest App did not reopen') { Open3.capture3(CLI, 'version').last.success? }
  events = obs_section(obs_export(scratch, 'after-restart.txt'), 'events')
  check((events.include?('gateway-unreachable') || events.include?('login-transport-failed')) &&
        %w[proxy-unreachable service-replaced].all? { |event| events.include?(event) },
        'At least one earlier failure was lost across restart')
  check(!events.match?(/\b(?:\d{1,3}\.){3}\d{1,3}\b/) &&
        [PROXY_HOST, 'vm-fixture', 'VPN-A'].none? { |secret| events.include?(secret) }, 'The diagnostic history includes private fields')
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
