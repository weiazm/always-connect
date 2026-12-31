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

def obs_wait_past_after_release_window(window_seconds: 63)
  lines = cli_json('logs', '--source', 'helper', '--since', '2m').dig('result', 'lines') || []
  latest = nil
  lines.each do |line|
    next unless line.match?(/\[guard\] flush\b|guard: released\b/)
    m = line.match(/\A(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\b/)
    next unless m
    ts = Time.iso8601(m[1]).to_f rescue nil
    latest = ts if ts && (latest.nil? || ts > latest)
  end
  return 0.0 unless latest

  remaining = window_seconds - (Time.now.utc.to_f - latest)
  return 0.0 if remaining <= 0

  wait_s = [remaining, window_seconds.to_f].min
  sleep(wait_s)
  wait_s.round(2)
end

def case_obs_01(scratch)
  # Ensure a recent pf flush from an earlier case on the same shared clone does
  # not fall inside NetworkSnapshot's 60 s `after-release` classification window
  # (core/src/network_snapshot.rs), keeping `reason == 'router-arp-failure'` strict.
  waited_release = obs_wait_past_after_release_window
  previous = obs_incidents.map { |row| row['id'] }
  incident = nil
  seen_snapshot = nil
  receipt = vm_fault_run(scratch, seconds: 140, offline: 75) do |finish|
    VMFaults.with_fault('router-arp', seconds: 55) do
      # Product writes the router-arp-failure snapshot immediately, but buffers
      # `[net] router-arp-failure` for WINDOW=10s and flushes on HelperDaemon's
      # idleTimer (15s repeating + 3s leeway). Wait 45s to cover worst-case ARP
      # detection + aggregation + flush phase, and dump incidents + helper logs
      # on timeout while separating missing snapshot from missing log line.
      begin
        incident = wait_until(45, 'No automatic router ARP snapshot within 45 seconds') do
          Open3.capture3('/sbin/ping', '-c', '1', '-W', '350', '203.0.113.31')
          row = obs_incidents.find { |entry| entry['reason'] == 'router-arp-failure' && !previous.include?(entry['id']) }
          if row
            seen_snapshot ||= row
            log = cli_json('logs', '--source', 'helper', '--since', '2m').dig('result', 'lines') || []
            row if log.any? { |line| line.include?('[net] router-arp-failure') }
          end
        end
      rescue RuntimeError
        current = begin
          obs_incidents
        rescue StandardError
          []
        end
        new_incidents = current.reject { |entry| previous.include?(entry['id']) }
        seen_snapshot ||= new_incidents.find { |entry| entry['reason'] == 'router-arp-failure' }
        helper_lines = begin
          cli_json('logs', '--source', 'helper', '--since', '3m').dig('result', 'lines') || []
        rescue StandardError
          []
        end
        message = if seen_snapshot
                    'Router ARP snapshot was recorded, but [net] router-arp-failure did not flush to helper log within 45 seconds'
                  else
                    'No automatic router ARP snapshot within 45 seconds'
                  end
        raise VMFaults::Error.new(
          'fail',
          message,
          snapshot_id: seen_snapshot&.dig('id'),
          new_incidents: new_incidents.first(10),
          service_log: own_log_excerpt(helper_lines, limit: 40, pattern: /\[net\]|snapshot|incident|arp|router|\[guard\]|\[service\]/i),
          service_log_tail: own_log_excerpt(helper_lines, limit: 12, pattern: /./)
        )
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
  { snapshot: incident.fetch('id'), router_restored: true, run_exit: receipt.fetch(:exit),
    waited_after_release_s: waited_release }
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

# A proxy that stops answering leaves the network state of that moment on disk.
# A proxy that answers but cannot open one site does not.
OBS_REFUSED_SITE = 'vm-refused.example'.freeze
