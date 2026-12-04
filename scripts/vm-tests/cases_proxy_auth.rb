# Guest-only. Load through guest.rb in the registered child's network guard.

VM_PROXY_AUTH_REJECTION = '拒绝了用户名或密码'.freeze
VM_PROXY_AUTH_SERVICE = 'com.alwaysconnect.app'.freeze

def vm_proxy_auth_rejection?(value)
  case value
  when Hash then value.values.any? { |entry| vm_proxy_auth_rejection?(entry) }
  when Array then value.any? { |entry| vm_proxy_auth_rejection?(entry) }
  when String then value.include?(VM_PROXY_AUTH_REJECTION)
  else false
  end
end

def vm_proxy_auth_status_reason
  deadline = vm_proxy_now + 8
  loop do
    split = cli_case_result('split', 'status')
    return VM_PROXY_AUTH_REJECTION if vm_proxy_auth_rejection?(split)
    return nil if vm_proxy_now >= deadline

    sleep 0.2
  end
end

def vm_proxy_auth_events(scratch)
  path = File.join(scratch, 'proxy-auth-events.jsonl')
  return [] unless File.file?(path)

  File.readlines(path).select { |line| line.end_with?("\n") }.map { |line| JSON.parse(line) }
end

def vm_proxy_auth_route(scratch, id)
  vm_proxy_settings(scratch) do |settings|
    settings.fetch('proxyRoutes').each { |route| route['enabled'] = route.fetch('id').casecmp(id).zero? }
    # Apply the saved route without kicking off the switch's explicit health probe.
    settings['proxiesPaused'] = false
  end
  wait_until(12, 'Only-proxy mode did not start with the saved credential fixture') { proxy_running? }
  yield
ensure
  vm_proxy_off
end

def vm_proxy_auth_trial(scratch, transport, valid_id, wrong_id)
  good = vm_proxy_auth_route(scratch, valid_id) do
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    before = vm_proxy_auth_events(scratch).size
    https_exit = vm_proxy_https(scratch, PROXY_HOST, address)
    accepted = vm_proxy_auth_events(scratch).drop(before).count do |row|
      row.values_at('transport', 'outcome') == [transport, 'accepted']
    end
    check(accepted.positive?, "The #{transport} peer did not authenticate the valid control")
    check(!vm_proxy_auth_rejection?(cli_case_result('split', 'status')), 'Split status already reported a stale credential rejection')
    https_exit
  end

  vm_proxy_auth_route(scratch, wrong_id) do
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    before = vm_proxy_auth_events(scratch).size
    requests = vm_proxy_routing_requests(scratch)
    failure = vm_proxy_denied(scratch, PROXY_HOST, address)
    rejected = vm_proxy_auth_events(scratch).drop(before).count do |row|
      row.values_at('transport', 'outcome') == [transport, 'wrong-password']
    end
    check(rejected.positive?, "The #{transport} peer did not receive and reject the configured wrong password")
    check(vm_proxy_routing_new_requests(scratch, requests).empty?, "The #{transport} peer accepted a CONNECT with a wrong password")
    failure.merge(valid_https_exit: good, fixture_rejections: rejected, status_reason: vm_proxy_auth_status_reason)
  end
end

def vm_proxy_auth_vault(vault)
  # This creates an item in the disposable guest's login keychain. Without
  # -U, a pre-existing vault is refused and stays outside the case's cleanup.
  command('/usr/bin/security', 'add-generic-password', '-s', VM_PROXY_AUTH_SERVICE, '-a', 'vault',
          '-w', JSON.generate(vault), '-T', APP_EXECUTABLE)
  begin
    yield
  ensure
    command('/usr/bin/security', 'delete-generic-password', '-s', VM_PROXY_AUTH_SERVICE, '-a', 'vault')
  end
end

def case_prx_07(scratch)
  auth = { 'username' => "vm-#{SecureRandom.hex(8)}", 'valid_password' => SecureRandom.hex(16),
           'wrong_password' => SecureRandom.hex(16) }
  path = File.join(scratch, 'proxy-auth.json')
  File.open(path, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.write(JSON.generate(auth)) }

  vm_case_proxy_fixture(scratch) do |fixture|
    settings = JSON.parse(File.read(cli_case_snapshot(scratch, 'auth-fixture'))).fetch('settings')
    routes = { 'socks5' => fixture.fetch('proxy'), 'http' => fixture.fetch('http_proxy') }
    vault = {}
    trials = {}
    settings['proxyRoutes'] = routes.flat_map do |transport, port|
      trials[transport] = []
      %w[valid wrong].map do |credential|
        id = SecureRandom.uuid.upcase
        trials.fetch(transport) << id
        vault["proxy@proxy-#{id}"] = auth.fetch("#{credential}_password")
        { id: id, name: "VM #{transport} #{credential}", kind: transport, host: '127.0.0.1',
          port: port, sites: [PROXY_RULE], username: auth.fetch('username'), passwordStamp: SecureRandom.uuid,
          enabled: false }
      end
    end
    observed = vm_proxy_auth_vault(vault) do
      cli_case_with_preferences(settings) do
        trials.to_h { |transport, (valid, wrong)| [transport, vm_proxy_auth_trial(scratch, transport, valid, wrong)] }
      end
    end
    missing = observed.select { |_, row| row.fetch(:status_reason).nil? }.keys
    unless missing.empty?
      trials_summary = observed.map do |transport, row|
        "#{transport} curl=#{row.fetch(:curl_exit)} peer_rejections=#{row.fetch(:fixture_rejections)}"
      end
      raise "split status --json omitted the credential rejection for #{missing.join(' and ')} (#{trials_summary.join(', ')})"
    end
    observed
  end
end

public :case_prx_07
