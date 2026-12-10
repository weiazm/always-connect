# These cases run only through the signed-candidate guest harness.

public def case_own_02(scratch)
  id = 'OWN-02'
  lifecycle_require_host(id)
  directory = own_tun_dir(id)
  evidence = {}
  own_tun_gateway(directory) do |endpoint, options, _probes|
    own_tun_configure(scratch, endpoint)
    check(protection_https(options.fetch('public_probe'), seconds: 5).zero?, 'The normal HTTPS control failed')
    cli('drop-protection', 'on')
    baseline = own_helper_log
    cli('connect')
    wait_until(25, 'Rejected components did not leave the guest disconnected with protection active') do
      status = lifecycle_status
      status[:connection] == 'disconnected' && status[:holding]
    end
    blocked = protection_https(options.fetch('public_probe'), seconds: 3)
    check(protection_curl_is_blocked(blocked) && proxy_checkup.dig('protection.rules', 'passed') == true,
          'Rejected components released the guest firewall hold')
    check(own_attempts(own_new_log(baseline)).empty? && own_tun_events(directory, 'login-username-form').empty?,
          'A connection process was launched after the component was rejected')
    evidence.merge!(protection_held: true, https_blocked: true, component_stayed_unlaunched: true,
                    status_included_a_terminal_error: !cli_json('status')['last_error'].nil?)
    lifecycle_mark(id, 'component-rejected')
    lifecycle_wait(id, 'rejection-observed', 18)
    check(own_attempts(own_new_log(baseline)).empty? && own_tun_events(directory, 'login-username-form').empty?,
          'A connection process was launched after the component was rejected')

    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '12')
    check(protection_https(options.fetch('public_probe'), seconds: 5).zero?, 'Manual recovery did not restore HTTPS')
    evidence[:manual_recovery_restored_https] = true
    lifecycle_mark(id, 'direct-network')
    lifecycle_wait(id, 'component-reinstalled', 80)

    cli('connect')
    own_tun_connected(directory)
    evidence[:reinstalled_component_connected] = true
    drop = File.join(directory, 'drop-tunnel')
    reject = File.join(directory, 'reject-connect')
    FileUtils.touch(reject)
    FileUtils.touch(drop)
    wait_until(10, 'The isolated gateway did not drop the first tunnel') do
      own_tun_events(directory, 'tunnel-dropped').any?
    end
    FileUtils.rm_f(drop)
    wait_until(18, 'The gateway did not observe a reconnect attempt') do
      own_tun_events(directory, 'connect-rejected').any?
    end
    FileUtils.rm_f(reject)
    wait_until(35, 'The guest did not report an active OpenConnect session after the new gateway connection') do
      own_tun_events(directory, 'connected').size >= 2 && own_tun_state == %w[own connected]
    end
    own_tun_connected(directory, connects: 2)
    own_tun_dns(directory, options)
    evidence[:reconnect_connected] = true
  ensure
    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
  end
  evidence
rescue StandardError => error
  status = error.is_a?(VMFaults::Error) ? error.status : 'fail'
  raise VMFaults::Error.new(status, safe_error(error.message), evidence || {})
end

public def case_sec_02(_scratch)
  Open3.popen3(APP_EXECUTABLE, '--admin-script') do |input, output, error, child|
    # Keep stdin open and empty. A child that reads the script before checking
    # its parent will wait for EOF and cannot satisfy this assertion.
    begin
      status = Timeout.timeout(5) { child.value }
      check(status.exitstatus == 77 && output.read.empty? && error.read.include?('已拒绝非 App 父进程'),
            'The signed App did not reject an external administrator-script parent before reading stdin')
    ensure
      input.close
      Process.kill('TERM', child.pid) if child.alive?
    end
  end
  { rejected_exit: 77, exited_before_stdin_closed: true, no_script_reply: true }
end


public def case_sec_06(scratch)
  login = Dir.mktmpdir('login-redaction-', scratch) do |directory|
    own_tun_exercise('SEC-06', directory, proxy: false)
  end

  user = 'vm-redaction-fixture-user'
  password = 'vm-redaction-fixture-proxy-password'
  route_id = '02E935D0-AEEE-4915-A62C-D39C76132637'
  File.write(File.join(scratch, 'proxy-auth.json'), JSON.generate(username: user, valid_password: password,
                                                                 wrong_password: 'vm-unused-alternate-password'))
  with_proxy_fixture(scratch) do
    settings = JSON.parse(File.read(cli_case_snapshot(scratch, 'proxy-redaction'))).fetch('settings')
    route = settings.fetch('proxyRoutes').first
    route.merge!('id' => route_id, 'username' => user, 'passwordStamp' => SecureRandom.uuid)
    cli_case_with_preferences(settings) do
      https = vm_proxy_auth_route(scratch, route_id) do
        address = address_after_rule_change(PROXY_HOST, synthetic: true)
        vm_proxy_https(scratch, PROXY_HOST, address)
      end
      check(https.zero? && vm_proxy_auth_events(scratch).any? { |row| row['outcome'] == 'accepted' },
            'The authenticated proxy did not receive the credential control')
    end
  end

  report = cli_case_export_diagnostics(File.join(scratch, 'redaction-diagnostics.txt'))
  check([user, password, 'synthetic-cstp-fixture'].none? { |secret| report.include?(secret) },
        'The diagnostic export contains a fixture credential')
  { vpn_authenticated: login.fetch(:client_certificate), proxy_authenticated: true,
    diagnostics_plaintext_hits: 0 }
end
