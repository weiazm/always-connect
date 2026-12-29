# Guest-only. Exercise the HTTP and SOCKS5 fixtures under alwaysconnect run.

VM_PROXY_TIMEOUT_LABEL = '代理没有回应（超时）'.freeze
VM_PROXY_TIMEOUT_CONTROL = 'example.com'.freeze
VM_PROXY_TIMEOUT_NAMES = ['VM HTTP silent', 'VM SOCKS5 control'].freeze

def vm_proxy_timeout_row(status)
  Array(status['proxy_health']).find { |entry| entry['proxy_index'] == 1 }
end

def vm_proxy_timeout_status
  status = cli_case_result('split', 'status')
  markers = [PROXY_HOST, VM_PROXY_TIMEOUT_CONTROL, '127.0.0.1', *VM_PROXY_TIMEOUT_NAMES]
  text = JSON.generate(status)
  check(markers.none? { |marker| text.include?(marker) }, 'Split status exposed private fixture details')
  status
end

def vm_proxy_timeout_requests(scratch, before, expected)
  actual = vm_proxy_routing_new_requests(scratch, before)
  check(actual.map { |request| request.values_at('transport', 'host', 'port') } == expected,
        'The two requests did not reach their expected fixture listeners')
  actual
end

def case_prx_08(scratch)
  vm_case_proxy_fixture(scratch, kind: 'http') do |fixture|
    vm_proxy_settings(scratch) do |settings|
      routes = settings.fetch('proxyRoutes')
      routes.fetch(0)['name'] = VM_PROXY_TIMEOUT_NAMES.fetch(0)
      routes << { id: SecureRandom.uuid, name: VM_PROXY_TIMEOUT_NAMES.fetch(1), kind: 'socks5',
                  host: '127.0.0.1', port: fixture.fetch('proxy'), sites: ["full:#{VM_PROXY_TIMEOUT_CONTROL}"],
                  enabled: true }
      # Write the settings through the snapshot path without triggering a separate health CONNECT.
      settings['proxiesPaused'] = false
    end
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    affected = address_after_rule_change(PROXY_HOST, synthetic: true)
    control = address_after_rule_change(VM_PROXY_TIMEOUT_CONTROL, synthetic: true)
    check(affected != control && fixture.fetch('http_proxy') != fixture.fetch('proxy'),
          'Expected separate addresses and fixture listeners')
    expected = [['http', PROXY_HOST, 443], ['socks5', VM_PROXY_TIMEOUT_CONTROL, 443]]
    before = vm_proxy_routing_requests(scratch)
    vm_proxy_https(scratch, PROXY_HOST, affected)
    vm_proxy_https(scratch, VM_PROXY_TIMEOUT_CONTROL, control)
    vm_proxy_timeout_requests(scratch, before, expected)
    check(vm_proxy_timeout_row(vm_proxy_timeout_status) == { 'proxy_index' => 1, 'state' => 'ok' },
          'The HTTP proxy has no healthy traffic observation before the fault')

    File.write(File.join(scratch, 'http-proxy-silent'), '')
    before = vm_proxy_routing_requests(scratch)
    attempt = Thread.new do
      # Leave time for the backend's six-second handshake deadline to fire
      # (HANDSHAKE_TIMEOUT, DESIGN §129; ten seconds until 0.7.28).
      _, _, status = proxy_curl(scratch, '--ipv4', '--max-time', '16', '--resolve', "#{PROXY_HOST}:443:#{affected}")
      [status.exitstatus, vm_proxy_now]
    end
    begin
      stalled = wait_until(5, 'The HTTP fixture did not accept the stalled CONNECT') do
        row = vm_proxy_routing_new_requests(scratch, before).find { |request| request.key?('silent_since') }
        row if row && row.values_at('transport', 'host', 'port') == expected.first
      end
      control_started = vm_proxy_now
      control_exit = vm_proxy_https(scratch, VM_PROXY_TIMEOUT_CONTROL, control)
      control_finished = vm_proxy_now
      exit_code, finished = attempt.value
      vm_proxy_timeout_requests(scratch, before, expected)

      elapsed = finished - stalled.fetch('silent_since')
      check((5.0..9.0).cover?(elapsed) && [35, 52, 55, 56].include?(exit_code),
            "The stalled CONNECT did not fail at the backend deadline (curl #{exit_code}, #{(elapsed * 1000).round} ms)")
      check(control_finished < finished, 'The healthy SOCKS5 request did not finish while HTTP CONNECT was stalled')
      observed = { stalled_proxy: 'http', peer_accepted: true, curl_exit: exit_code, timeout_ms: (elapsed * 1000).round,
                   healthy_proxy: 'socks5', healthy_https_exit: control_exit,
                   healthy_https_ms: ((control_finished - control_started) * 1000).round,
                   healthy_finished_during_stall: true }

      status = vm_proxy_timeout_status
      expected_row = { 'proxy_index' => 1, 'state' => 'failing', 'failure_reason' => VM_PROXY_TIMEOUT_LABEL }
      unless status['proxy_running'] == true && vm_proxy_timeout_row(status) == expected_row
        raise VMFaults::Error.new('fail', 'split status --json did not report the fixed proxy handshake timeout', observed)
      end
      observed.merge(status_reason: VM_PROXY_TIMEOUT_LABEL)
    ensure
      attempt.join
    end
  end
end

public :case_prx_08
