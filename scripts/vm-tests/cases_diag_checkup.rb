# Guest-only. The delayed DNS peer marks when checkup has captured the active
# proxy path. The CLI omits detail text, so compare the fixed path-row shape.

# Router reachability and the network's health are checked even with the tunnel and proxy idle.
VM_DIAG_CHECKUP_LOCAL_ROWS = %w[
  certificate.expiry connection.lan connection.neighbors connection.quality geodata.version helper.version router.reachable
].freeze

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



def vm_diag_12_network
  route = command('/sbin/route', '-n', 'get', 'default')
  gateway = route[/^\s*gateway:\s+(\S+)/, 1]
  interface = route[/^\s*interface:\s+(\S+)/, 1]
  check(gateway && interface && !interface.start_with?('utun'), 'Expected a physical IPv4 default route')
  [gateway, interface, command('/usr/sbin/scutil', '--dns')]
end

def vm_diag_12_interrupt(scratch, observed)
  name = 'example.com'
  before = vm_dns_events(scratch, name).size
  # Hold the checkup in its two real DoH peer budgets. An idle LAN check
  # can finish between a busy reply and the quit request reaching the App.
  %w[primary backup].each do |peer|
    vm_dns_control(scratch, peer, names: { name => { mode: 'delay', seconds: 6 } })
  end
  started = vm_proxy_now
  deadline = started + 15
  Open3.popen2(CLI, '--json', 'checkup', err: File::NULL) do |input, output, checker|
    input.close
    begin
      loop do
        unless vm_diag_checkup_pending?(output, checker) && vm_proxy_now < started + 4
          raise VMFaults::Error.new('inject-failed', 'No delayed DoH checkup was observed before app quit')
        end
        break if vm_dns_events(scratch, name).drop(before).any? do |event|
          event.values_at('peer', 'transport', 'type', 'delay_ms') == ['primary', 'doh', 1, 6000]
        end

        sleep 0.02
      end
      observed[:in_progress_marker] = 'delayed_doh_query'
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
