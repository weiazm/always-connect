# Guest-only. The delayed DNS peer marks when checkup has captured the active
# proxy path. The CLI omits detail text, so compare the fixed path-row shape.

VM_DIAG_05_LOCAL_ROWS = %w[certificate.expiry connection.lan connection.neighbors geodata.version helper.version].freeze
VM_DIAG_05_OLD_PATH = %w[connection.local dns.forwarder proxy.anchor dns.custom].freeze

def vm_diag_05_path_rows(rows)
  rows.reject { |row| VM_DIAG_05_LOCAL_ROWS.include?(row.fetch('id')) }
end

def vm_diag_05_no_active_path?(rows)
  path = vm_diag_05_path_rows(rows)
  path.size == 1 &&
    path.first.values_at('id', 'passed', 'informational', 'warning') == ['connection.tunnel', false, true, false]
end

def vm_diag_05_pending?(output, checker)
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
        unless vm_diag_05_pending?(output, checker) && vm_proxy_now < deadline
          raise VMFaults::Error.new('inject-failed', 'No delayed DNS query was observed while the first checkup was pending')
        end
        probe = vm_dns_events(scratch, name).drop(before).any? do |row|
          row.values_at('peer', 'transport', 'type', 'mode', 'delay_ms') == ['primary', 'socks-tcp', 1, 'delay', 2000]
        end
        break if probe

        sleep 0.02
      end
      observed[:delayed_probe_observed] = true
      unless vm_diag_05_pending?(output, checker)
        raise VMFaults::Error.new('inject-failed', 'The first checkup finished before the proxy toggle')
      end

      vm_proxy_off
      observed[:proxy_off_before_reply] = vm_diag_05_pending?(output, checker)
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
    observed[:baseline_path_ids] = VM_DIAG_05_OLD_PATH.select { |id| baseline.dig(id, 'passed') == true }
    unless observed[:baseline_path_ids] == VM_DIAG_05_OLD_PATH
      raise VMFaults::Error.new('blocked', 'Only-proxy checkup did not confirm the fixture routing and custom DNS path')
    end

    first = vm_diag_05_interrupted(scratch, observed)
    observed[:first_path_rows] = vm_diag_05_path_rows(first)
    if observed[:first_path_rows].any? { |row| row['id'] == 'checkup.service' }
      raise VMFaults::Error.new('blocked', 'The background service did not expose the interrupted checkup result')
    end
    first_cleared = vm_diag_05_no_active_path?(first)
    observed[:first_path_cleared] = first_cleared
    if !first_cleared && !observed[:proxy_off_before_reply]
      raise VMFaults::Error.new('inject-failed', 'The fixture did not prove that proxy shutdown completed before the first reply')
    end

    current = smoke_checkup_rows
    observed[:second_path_rows] = vm_diag_05_path_rows(current)
    status = cli_json('status')
    observed[:current_mode] = { connection: status.dig('connection', 'state'),
                                proxy: status.dig('split', 'proxy'), proxy_running: status.dig('split', 'proxy_running') }
    check(first_cleared, 'The interrupted checkup still reported a path from before the proxy toggle')
    check(observed[:current_mode].values == ['disconnected', false, false] && vm_diag_05_no_active_path?(current),
          'The second checkup did not reflect the disconnected proxy-off state')
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed)
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

public :case_diag_05
