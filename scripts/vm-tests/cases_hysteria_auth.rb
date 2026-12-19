# Guest-only. Use the normal Hysteria2 server and synthetic vault provisioned
# by the host. Keep only fixed per-proxy health values in case evidence.

VM_HY_03_PASSWORD_ROUTE = '358FC6D3-EA44-4465-97AA-B67FD65D7DFB'.freeze
VM_HY_03_PIN_ROUTE = '4EE62777-A9F6-4E29-A893-D19EE7EB3333'.freeze
VM_HY_03_REASONS = { wrong_password: '认证失败（密码或凭据不对）', wrong_pin: '证书对不上（服务端证书校验失败）' }.freeze

def vm_hy_03_health(observed, state, reason = nil)
  expected = { 'proxy_index' => 1, 'state' => state }
  expected['failure_reason'] = reason if reason
  wait_until(8, 'Split status did not report the expected per-proxy health') do
    status = cli_case_result('split', 'status')
    rows = status.fetch('proxy_health')
    check(status.values_at('proxy', 'proxy_running', 'proxy_count') == [true, true, 1] &&
          rows.size == 1 && rows.first['proxy_index'] == 1, 'Expected exactly one active fixture proxy')
    row = rows.first
    observed[:proxy_index] = 1
    observed[:state] = %w[ok failing unknown].include?(row['state']) ? row['state'] : nil
    observed[:failure_reason] = VM_HY_03_REASONS.value?(row['failure_reason']) ? row['failure_reason'] : nil
    row == expected
  end
end

def vm_hy_03_reject(scratch, fixture, log, connections, id, reason, evidence)
  authenticated = vm_hysteria_connection_times(log).size
  accepts = File.readlines(connections).size
  vm_proxy_auth_route(scratch, id) do
    address = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
    port = fixture.fetch('tls')
    body, _, status = proxy_curl(scratch, '--ipv4', '--resolve', "#{HYSTERIA_TARGET}:#{port}:#{address}",
                                 host: HYSTERIA_TARGET, port: port)
    evidence[:curl_exit] = status.exitstatus
    check([7, 35, 52, 55, 56].include?(status.exitstatus) && body.empty?, 'Expected HTTPS to fail without a response')
    vm_hy_03_health(evidence, 'failing', reason)
    evidence[:new_authenticated_sessions] = vm_hysteria_connection_times(log).size - authenticated
    evidence[:origin_accepts] = File.readlines(connections).size - accepts
    check(evidence.values_at(:new_authenticated_sessions, :origin_accepts) == [0, 0],
          'A rejected configuration authenticated or reached the origin')
  end
end

def case_hy_03(scratch)
  observed = {}
  phase = 'fixture setup'
  connections = File.join(scratch, 'origin-connections')
  File.write(connections, '')
  vm_hysteria_fixture(scratch) do |fixture, port|
    settings = JSON.parse(File.read(cli_case_snapshot(scratch, 'hysteria-auth'))).fetch('settings')
    control = settings.fetch('proxyRoutes').fetch(0)
    pin = control.fetch('pinSHA256')
    check(control.fetch('id').casecmp(HYSTERIA_TEST_ROUTE).zero? &&
          control.fetch('kind') == 'hysteria2' && pin.match?(/\A[0-9a-f]{64}\z/), 'Unexpected Hysteria2 fixture configuration')
    wrong_pin = pin.sub(/\A./) { |digit| digit == '0' ? '1' : '0' }
    control.merge!('passwordStamp' => 'vm-fixture', 'enabled' => false)
    settings['proxyRoutes'] = [control, control.merge('id' => VM_HY_03_PASSWORD_ROUTE),
                               control.merge('id' => VM_HY_03_PIN_ROUTE, 'pinSHA256' => wrong_pin)]

    cli_case_with_preferences(settings) do
      vm_hysteria_server(scratch, port, fixture) do |log|
        phase = 'healthy control'
        control_evidence = observed[:healthy] = {}
        vm_proxy_auth_route(scratch, HYSTERIA_TEST_ROUTE) do
          address = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
          control_evidence[:https_exit] = vm_proxy_https(scratch, HYSTERIA_TARGET, address, port: fixture.fetch('tls'))
          wait_until(10, 'The valid configuration did not authenticate') { vm_hysteria_connection_times(log).any? }
          vm_hy_03_health(control_evidence, 'ok')
          check(File.readlines(connections).size.positive?, 'The control did not reach the fixture origin')
        end

        phase = 'wrong password'
        vm_hy_03_reject(scratch, fixture, log, connections, VM_HY_03_PASSWORD_ROUTE,
                        VM_HY_03_REASONS.fetch(:wrong_password), observed[:wrong_password] = {})
        phase = 'wrong pin'
        vm_hy_03_reject(scratch, fixture, log, connections, VM_HY_03_PIN_ROUTE,
                        VM_HY_03_REASONS.fetch(:wrong_pin), observed[:wrong_pin] = {})
        phase = 'fixture cleanup'
      end
    end
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, "HY-03 did not complete the #{phase} phase", observed)
rescue StandardError
  raise VMFaults::Error.new('fail', "HY-03 did not complete the #{phase} phase", observed)
end

public :case_hy_03
