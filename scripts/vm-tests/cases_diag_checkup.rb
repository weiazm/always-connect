# Guest-only. The delayed DNS peer marks when checkup has captured the active
# proxy path. The CLI omits detail text, so compare the fixed path-row shape.

VM_DIAG_CHECKUP_LOCAL_ROWS = %w[certificate.expiry connection.lan connection.neighbors geodata.version helper.version].freeze

def vm_diag_checkup_path_rows(rows)
  rows.reject { |row| VM_DIAG_CHECKUP_LOCAL_ROWS.include?(row.fetch('id')) }
end

def vm_diag_checkup_idle_path?(rows)
  path = vm_diag_checkup_path_rows(rows)
  path.size == 1 &&
    path.first.values_at('id', 'passed', 'informational', 'warning') == ['connection.tunnel', false, true, false]
end

def vm_diag_checkup_pending?(output, checker)
  checker.alive? && !IO.select([output], nil, nil, 0)
end

def vm_diag_05_interrupted(scratch, observed)
  name = 'example.com' # The product's fixed DNS checkup query.
  before = vm_dns_events(scratch, name).size
  # Exceed the product's 800 ms single-peer DNS budget. Its real deadline
  # stays in force, so a missed overlap is an injection failure.
  vm_dns_control(scratch, 'primary', names: { name => { mode: 'delay', seconds: 2 } })
  Open3.popen3(CLI, '--json', 'checkup') do |input, output, _, checker|
    input.close
    begin
      deadline = vm_proxy_now + 4
      loop do
        unless vm_diag_checkup_pending?(output, checker) && vm_proxy_now < deadline
          raise VMFaults::Error.new('inject-failed', 'No delayed DNS query was observed while the first checkup was pending')
        end
        probe = vm_dns_events(scratch, name).drop(before).any? do |row|
          row.values_at('peer', 'transport', 'type', 'mode', 'delay_ms') == ['primary', 'socks-tcp', 1, 'delay', 2000]
        end
        break if probe

        sleep 0.02
      end
      observed[:delayed_probe_observed] = true
      unless vm_diag_checkup_pending?(output, checker)
        raise VMFaults::Error.new('inject-failed', 'The first checkup finished before the proxy toggle')
      end

      vm_proxy_off
      observed[:proxy_off_before_reply] = vm_diag_checkup_pending?(output, checker)
      unless checker.join(12)
        raise VMFaults::Error.new('blocked', 'The first checkup did not return after the proxy toggle')
      end
      reply = JSON.parse(output.read)
      rows = reply.dig('result', 'items')
      unless checker.value.success? && rows.is_a?(Array)
        raise VMFaults::Error.new('blocked', 'The first checkup did not expose its result rows')
      end
      rows
    ensure
      if checker.alive?
        begin
          Process.kill('KILL', checker.pid)
        rescue Errno::ESRCH
          # It exited between the liveness check and the kill.
        end
        checker.join
      end
    end
  end
ensure
  vm_dns_control(scratch, 'primary', mode: 'normal')
end

def case_diag_05(scratch)
  observed = {}
  vm_case_proxy_fixture(scratch) do
    status = cli_json('status')
    unless status.dig('egress', 'on') == false && status.dig('drop_protection', 'holding') == false
      raise VMFaults::Error.new('blocked', 'DIAG-05 requires a disconnected guest without an active protection rule or hold')
    end
    proxy_config('proxy.dns', { primary: '192.0.2.53' })
    vm_proxy_on
    baseline = proxy_checkup
    expected_path = ['connection.local', 'dns.forwarder', vm_proxy_checkup_row_id(baseline), 'dns.custom']
    observed[:baseline_path_ids] = expected_path.select { |id| baseline.dig(id, 'passed') == true }
    unless observed[:baseline_path_ids] == expected_path
      raise VMFaults::Error.new('blocked', 'Only-proxy checkup did not confirm the fixture routing and custom DNS path')
    end

    first = vm_diag_05_interrupted(scratch, observed)
    observed[:first_path_rows] = vm_diag_checkup_path_rows(first)
    if observed[:first_path_rows].any? { |row| row['id'] == 'checkup.service' }
      raise VMFaults::Error.new('blocked', 'The background service did not expose the interrupted checkup result')
    end
    first_cleared = vm_diag_checkup_idle_path?(first)
    observed[:first_path_cleared] = first_cleared
    if !first_cleared && !observed[:proxy_off_before_reply]
      raise VMFaults::Error.new('inject-failed', 'The fixture did not prove that proxy shutdown completed before the first reply')
    end

    current = smoke_checkup_rows
    observed[:second_path_rows] = vm_diag_checkup_path_rows(current)
    status = cli_json('status')
    observed[:current_mode] = { connection: status.dig('connection', 'state'),
                                proxy: status.dig('split', 'proxy'), proxy_running: status.dig('split', 'proxy_running') }
    check(first_cleared, 'The interrupted checkup still reported a path from before the proxy toggle')
    check(observed[:current_mode].values == ['disconnected', false, false] && vm_diag_checkup_idle_path?(current),
          'The second checkup did not reflect the disconnected proxy-off state')
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed)
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

public :case_diag_05

def vm_diag_12_network
  route = command('/sbin/route', '-n', 'get', 'default')
  gateway = route[/^\s*gateway:\s+(\S+)/, 1]
  interface = route[/^\s*interface:\s+(\S+)/, 1]
  check(gateway && interface && !interface.start_with?('utun'), 'Expected a physical IPv4 default route')
  [gateway, interface, command('/usr/sbin/scutil', '--dns')]
end

def vm_diag_12_busy?
  reply, status, = cli_case_observe('checkup', limit: 4)
  !status.success? && reply['ok'] == false && reply.dig('error', 'code') == 'busy'
rescue RuntimeError, JSON::ParserError
  false
end

def vm_diag_12_interrupt(observed)
  # The two signed CLI processes can reach the App in either order.
  # Retry setup when there is no overlap, before sending any quit request.
  [0.015, 0.030, 0.005].each_with_index do |registration_delay, index|
    observed[:overlap_attempts] = index + 1
    interrupted = vm_diag_12_try_interrupt(observed, registration_delay)
    return interrupted unless interrupted.nil?
  end
  raise VMFaults::Error.new('inject-failed', 'Could not observe a pending checkup before sending app quit')
end

def vm_diag_12_try_interrupt(observed, registration_delay)
  started = vm_proxy_now
  deadline = started + 15
  Open3.popen2(CLI, '--json', 'checkup', err: File::NULL) do |input, output, checker|
    input.close
    begin
      # ControlStatus emits busy only while an earlier CLI checkup is active.
      sleep registration_delay
      return nil unless vm_diag_checkup_pending?(output, checker) &&
                        vm_diag_12_busy? && vm_diag_checkup_pending?(output, checker)
      observed[:in_progress_marker] = 'busy'
      observed[:quit_requested] = true
      quit, status, = cli_case_observe('app', 'quit', limit: 15)
      observed[:quit_accepted] = status.success? && quit['ok'] == true && quit.dig('result', 'accepted') == true
      check(observed[:quit_accepted], 'The App did not accept app quit')

      remaining = deadline - vm_proxy_now
      unless remaining.positive? && checker.join(remaining)
        observed[:checkup_deadline_missed] = true
        return false
      end

      finished = vm_proxy_now
      observed[:checkup_elapsed_ms] = ((finished - started) * 1000).round
      observed[:checkup_exit] = checker.value.exitstatus
      reply = JSON.parse(output.read)
      observed[:checkup_error_code] = reply.dig('error', 'code')
      finished <= deadline && checker.value.exited? && !checker.value.success? && reply['ok'] == false
    ensure
      # A hung checker is only a test CLI child. The App quits via app quit.
      if checker.alive?
        cli_case_kill(checker.pid, 'TERM')
        checker.join
      end
    end
  end
end

public def case_diag_12(scratch)
  mode = lifecycle_status
  observed = { mode_before: mode, https_before: https_probe('--head').last.success? }
  # An active VPN, proxy or protection hold would be torn down by app quit.
  unless mode.values_at(:connection, :holding, :proxy_on, :proxy_running, :egress_on, :egress_active) ==
         ['disconnected', false, false, false, false, false] && observed[:https_before]
    raise VMFaults::Error.new('blocked', 'DIAG-12 requires a working direct guest network with VPN, proxy and exit protection idle')
  end
  network = vm_diag_12_network
  settings = cli_case_snapshot(scratch, 'before-quit')

  begin
    begin
      interrupted = vm_diag_12_interrupt(observed)
    ensure
      if observed[:quit_requested]
        wait_for_app_quit
        observed[:app_closed] = true
      end
    end
    observed[:network_unchanged_while_closed] = vm_diag_12_network == network
    observed[:https_while_closed] = https_probe('--head').last.success?
  ensure
    # The registered run rolls back settings after this child exits. Reopen
    # first so rollback can use the normal signed control channel.
    if observed[:quit_requested]
      command('/usr/bin/open', '-g', APP)
      wait_until(25, 'The guest App did not reopen') { Open3.capture3(CLI, 'version').last.success? }
    end
  end

  rows = smoke_checkup_rows
  observed[:reopened_checkup_ids] = rows.map { |row| row.fetch('id') }
  helper_version = rows.find { |row| row['id'] == 'helper.version' }
  observed[:reopened_checkup_ok] = vm_diag_checkup_idle_path?(rows) && helper_version&.fetch('passed') == true
  observed[:network_unchanged_after_reopen] = lifecycle_status == mode && vm_diag_12_network == network
  observed[:https_after_reopen] = https_probe('--head').last.success?
  observed.merge!(cli_case_snapshot_matches(settings, cli_case_snapshot(scratch, 'after-reopen'), bytes: true))

  check(interrupted, 'The interrupted checkup did not return a nonzero CLI reply within 15 seconds')
  check(observed[:network_unchanged_while_closed] && observed[:https_while_closed] &&
        observed[:network_unchanged_after_reopen] && observed[:https_after_reopen],
        'The direct network changed during quit or relaunch')
  check(observed[:reopened_checkup_ok], 'The reopened App did not return a valid idle checkup')
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed)
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end
