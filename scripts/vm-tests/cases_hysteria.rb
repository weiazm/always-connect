# Guest-only cases. Use the ordinary Hysteria2 fixture and the existing
# guarded link-down worker.

def vm_hysteria_stopped(message, seconds: 10)
  started = vm_proxy_now
  wait_until(seconds, message) { vm_hysteria_client_pids.empty? }
  { client_pids: [], after_seconds: (vm_proxy_now - started).round(1) }
end

def vm_hysteria_running(scratch, address, port)
  https_exit = vm_proxy_https(scratch, HYSTERIA_TARGET, address, port: port)
  clients = vm_hysteria_client_pids
  check(clients.size == 1, 'Expected exactly one authenticated Hysteria2 client')
  { https_exit: https_exit, client_pids: clients }
end

def case_hy_04(scratch)
  observed = {}
  Dir.mktmpdir('without-hysteria-', scratch) do |control|
    vm_case_proxy_fixture(control) do
      vm_proxy_on
      # The engine starts with the first request that needs it, so an idle
      # proxy proves nothing: send traffic through the SOCKS5 route.
      vm_proxy_https(control, PROXY_HOST, address_after_rule_change(PROXY_HOST, synthetic: true))
      20.times do
        check(vm_hysteria_client_pids.empty?, 'The managed engine started for a SOCKS5 route')
        sleep 0.1
      end
      observed[:socks5_only] = { client_pids: [] }
    end
  end

  vm_with_hysteria_fixture(scratch) do |fixture, address, log|
    port = fixture.fetch('tls')
    observed[:enabled] = vm_hysteria_running(scratch, address, port)
    # Without traffic it leaves after 35 seconds (DESIGN §121.7), and the next
    # request brings it back.
    observed[:idle] = vm_hysteria_stopped('The idle managed engine did not exit', seconds: 55)
    check(observed[:idle].fetch(:after_seconds) >= 20, 'The managed engine exited while it could still be in use')
    observed[:used_again] = vm_hysteria_running(scratch, address, port)
    authenticated = vm_hysteria_connection_times(log).size
    vm_proxy_off
    observed[:after_proxy_off] = vm_hysteria_stopped('The managed engine survived split proxy off')

    vm_proxy_on
    restored = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
    observed[:before_quit] = vm_hysteria_running(scratch, restored, port)
    wait_until(10, 'The reenabled managed proxy engine did not authenticate before quit') do
      vm_hysteria_connection_times(log).size > authenticated
    end
    begin
      quit_app
      observed[:after_app_quit] = vm_hysteria_stopped('The managed engine survived app quit')
    ensure
      open_app
      wait_until(25, 'The guest App did not reopen') { Open3.capture3(CLI, 'version').last.success? }
    end
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed)
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

require 'time'

def vm_hysteria_connection_times(log)
  File.foreach(log).each_with_object([]) do |line, times|
    next unless line.end_with?("\n")

    if line.start_with?('{')
      event = JSON.parse(line)
      times << event.fetch('time') if event['msg'] == 'client connected'
    elsif line.include?('inbound/hysteria2[hy2-in]: inbound connection from ') ||
          line.include?('inbound/hysteria2[hy2-in]: inbound packet connection from ')
      if (match = line.match(/\A([+-]\d{4} \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\b/))
        times << (Time.strptime(match[1], '%z %Y-%m-%d %H:%M:%S').to_f * 1000)
      else
        times << (File.mtime(log).to_f * 1000)
      end
    end
  end
end

def vm_hysteria_link_recovery(scratch, address, port, restored_at, attempts)
  30.times do |second|
    tick = restored_at + second
    delay = tick - vm_proxy_now
    sleep delay if delay.positive?
    budget = tick + 1 - vm_proxy_now
    next if budget < 0.01

    body, _, status = proxy_curl(scratch, '--ipv4', '--resolve', "#{HYSTERIA_TARGET}:#{port}:#{address}",
                                 '--max-time', format('%.3f', [budget, 0.9].min), host: HYSTERIA_TARGET, port: port)
    sample = { elapsed_ms: ((vm_proxy_now - restored_at) * 1000).round, curl_exit: status.exitstatus,
               fixture_body: body.strip == PROXY_ORIGIN }
    attempts << sample
    return sample if status.success? && sample.fetch(:fixture_body)
  end
  nil
end

def case_hy_05(scratch)
  observed = {}
  vm_with_hysteria_fixture(scratch) do |fixture, address, log|
    port = fixture.fetch('tls')
    before = vm_hysteria_running(scratch, address, port)
    observed[:before] = before
    baseline_events = vm_hysteria_connection_times(log)
    check(baseline_events.any?, 'The fixture log did not confirm baseline authentication')
    before[:authenticated_sessions] = baseline_events.size
    fault = {}
    observed[:link_fault] = fault
    applied_at_ms = nil
    restored_at = VMFaults.with_fault('link-down', seconds: 10) do |lease|
      applied_at_ms = Time.now.to_f * 1000
      fault[:applied] = lease.applied
      check(fault[:applied].values_at('interface_up', 'physical_default_present') == [false, false],
            'The ten-second link-down was not observed')
      restored = lease.wait
      now = vm_proxy_now
      fault[:restored] = restored
      check(restored.values_at('trigger', 'interface_up', 'same_default_route', 'ipv4_present') ==
            ['deadline', true, true, true], 'The guest did not restore the same physical route')
      now
    end

    attempts = []
    observed[:probes] = attempts
    # Use the known synthetic address so a fallback DNS answer cannot count as recovery.
    reopened = vm_hysteria_link_recovery(scratch, address, port, restored_at, attempts)
    check(reopened && reopened.fetch(:elapsed_ms) <= 15_000,
          'Fixture HTTPS did not recover through Hysteria2 within 15 seconds')
    after = vm_hysteria_client_pids
    reauthenticated = vm_hysteria_connection_times(log).drop(baseline_events.size).count do |time|
      time >= applied_at_ms
    end
    observed[:after] = { client_pids: after, new_authenticated_sessions: reauthenticated,
                         https_elapsed_ms: reopened.fetch(:elapsed_ms) }
    check(after.size == 1 && after != before.fetch(:client_pids) && reauthenticated.positive?,
          'Fixture log and process state did not confirm an authenticated replacement Hysteria2 client')

    # Second phase: switch to gvproxy's second router so HY-05 proves recovery
    # across a different router (not just link bounce on the same gateway).
    router_attempts = []
    observed[:router_switch] = { probes: router_attempts }
    before_switch_sessions = vm_hysteria_connection_times(log).size
    VMFaults.with_fault('router-switch', seconds: 35) do |lease|
      observed[:router_switch][:applied] = lease.applied
      switched_at = vm_proxy_now
      recovered = vm_hysteria_link_recovery(scratch, address, port, switched_at, router_attempts)
      check(recovered && recovered.fetch(:elapsed_ms) <= 15_000,
            'Fixture HTTPS did not recover through Hysteria2 within 15 seconds after router switch')
      observed[:router_switch][:https_elapsed_ms] = recovered.fetch(:elapsed_ms)
      observed[:router_switch][:after_sessions] = vm_hysteria_connection_times(log).size
      check(observed[:router_switch][:after_sessions] >= before_switch_sessions,
            'Hysteria2 session count regressed after router switch')
      observed[:router_switch][:restored] = lease.restore
    end
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed)
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

public :case_hy_04, :case_hy_05
