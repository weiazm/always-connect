# Guest-only. A proxy that cannot be reached hands its sites to its backup
# (DESIGN §117.3) or to the next proxy whose rules match them (§122.2), never
# straight to the site. The fixtures log each connection they serve or, while
# stopped, refuse, so their logs show which proxies one request went through.

VM_FAILOVER_SKIP = 60 # seconds (FALLBACK_FOR in core/src/split_proxy.rs)
VM_FAILOVER_OTHER_SITE = 'example.com'.freeze

def vm_failover_proxy(name, port, sites, **options)
  { id: SecureRandom.uuid, name: name, kind: 'socks5', host: '127.0.0.1', port: port,
    sites: sites, enabled: true }.merge(options)
end

def vm_failover_start(scratch, *proxies)
  vm_proxy_settings(scratch) do |settings|
    settings['proxyRoutes'] = proxies
    # Applying the snapshot avoids the switch's separate health CONNECT.
    settings['proxiesPaused'] = false
  end
  wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
  address_after_rule_change(PROXY_HOST, synthetic: true)
end

# [time, what happened] for all fixtures so far, in the order it happened.
def vm_failover_log(scratch)
  second = File.join(scratch, 'second-socks')
  served = [['first', scratch, 'socks5'], ['second', second, 'socks5'], ['unmatched', scratch, 'http']]
  events = served.flat_map do |proxy, directory, transport|
    vm_proxy_routing_requests(directory).select { |row| row['transport'] == transport }
                                        .map { |row| [row.fetch('at'), "#{proxy} served #{row.fetch('host')}"] }
  end
  { 'first' => scratch, 'second' => second }.each do |proxy, directory|
    path = File.join(directory, 'proxy-refusals.jsonl')
    next unless File.file?(path)

    events.concat(File.readlines(path).map { |line| [JSON.parse(line).fetch('at'), "#{proxy} refused"] })
  end
  events.sort
end

# One request, which has to go through exactly these proxies in this order.
# Returns the times the fixtures gave them.
def vm_failover_request(scratch, address, path, host: PROXY_HOST, denied: false)
  before = vm_failover_log(scratch).size
  denied ? vm_proxy_denied(scratch, host, address) : vm_proxy_https(scratch, host, address)
  times, seen = vm_failover_log(scratch).drop(before).transpose
  check(seen == path, "The request went through [#{Array(seen).join(', ')}] instead of [#{path.join(', ')}]")
  times
end

# The first proxy runs again. The product skips it until its minute is over,
# then triggers a single-flight non-blocking reprobe while serving the live
# request on the backup, and returns subsequent requests to the first proxy
# once the reprobe succeeds (DESIGN §129.2).
def vm_failover_window(scratch, address, refused_at)
  back = "first served #{PROXY_HOST}"
  backup = "second served #{PROXY_HOST}"
  skipped = []
  reprobed_at = nil
  loop do
    sleep 3
    before = vm_failover_log(scratch).size
    vm_proxy_https(scratch, PROXY_HOST, address)
    # Give a just-spawned local background reprobe a moment to log.
    sleep 0.2 if reprobed_at.nil? && (vm_proxy_now - refused_at) >= VM_FAILOVER_SKIP - 1
    events = vm_failover_log(scratch).drop(before)
    seen = events.map(&:last)
    seconds = (events.first.first - refused_at).round(2)
    if seen == [back]
      check(seconds >= VM_FAILOVER_SKIP - 0.5, "The first proxy was asked again after #{seconds} s")
      return { requests_at_backup: skipped.size, last_at_backup_s: skipped.last,
               reprobed_s: reprobed_at, first_back_s: seconds }
    end
    if seen.sort == [back, backup].sort
      check(seconds >= VM_FAILOVER_SKIP - 0.5, "Non-blocking reprobe ran early at #{seconds} s")
      check(reprobed_at.nil?, 'Expected at most one non-blocking reprobe transition')
      reprobed_at = seconds
      next
    end
    check(seen == [backup] && seconds <= VM_FAILOVER_SKIP + 6,
          "#{seconds} s after its refusal the request saw [#{seen.join(', ')}], not the expected failover")
    skipped << seconds
  end
end

def vm_failover_case(scratch, id)
  observed = {}
  second = File.join(scratch, 'second-socks')
  Dir.mkdir(second)
  stops = [scratch, second].map { |directory| File.join(directory, 'proxy-down') }
  vm_case_proxy_fixture(scratch) do |fixture|
    count = direct_control(scratch, id)
    yield fixture, stops, observed
    check(direct_connections(id) == count, 'A request went straight to the real address of the site')
    observed[:direct_connections] = 0
    # The listener was there the whole time.
    direct_control(scratch, id)
  end
  observed
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, safe_error(error.message), observed.merge(error.observed))
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end

def case_prx_22(scratch)
  first, second = %w[first second].map { |proxy| "#{proxy} served #{PROXY_HOST}" }
  vm_failover_case(scratch, 'PRX-22') do |fixture, (first_stop, second_stop), observed|
    # A proxy without sites of its own only stands in for another one.
    backup = vm_failover_proxy('VM backup SOCKS5', fixture.fetch('second_proxy'), [])
    address = vm_failover_start(
      scratch, vm_failover_proxy(PROXY_NAME, fixture.fetch('proxy'), [PROXY_RULE], fallbackID: backup.fetch(:id)), backup
    )
    vm_failover_request(scratch, address, [first])

    File.write(first_stop, '')
    refused_at, = vm_failover_request(scratch, address, ['first refused', second])
    vm_failover_request(scratch, address, [second])
    observed.merge!(same_request_used_backup: true, next_request_skipped_first: true)

    File.unlink(first_stop)
    observed[:window] = vm_failover_window(scratch, address, refused_at)
    vm_failover_request(scratch, address, [first])

    [first_stop, second_stop].each { |stop| File.write(stop, '') }
    vm_failover_request(scratch, address, ['first refused', 'second refused'], denied: true)
    observed[:both_down] = 'refused'
  end
end

def case_prx_23(scratch)
  vm_failover_case(scratch, 'PRX-23') do |fixture, (first_stop, second_stop), observed|
    # The proxy whose rules do not match sits between the two whose rules do.
    address = vm_failover_start(
      scratch, vm_failover_proxy(PROXY_NAME, fixture.fetch('proxy'), [PROXY_RULE]),
      vm_failover_proxy('VM unmatched HTTP', fixture.fetch('http_proxy'), ["full:#{VM_FAILOVER_OTHER_SITE}"], kind: 'http'),
      vm_failover_proxy('VM second SOCKS5', fixture.fetch('second_proxy'), [PROXY_RULE])
    )
    other = address_after_rule_change(VM_FAILOVER_OTHER_SITE, synthetic: true)
    unmatched_works = lambda do
      vm_failover_request(scratch, other, ["unmatched served #{VM_FAILOVER_OTHER_SITE}"], host: VM_FAILOVER_OTHER_SITE)
    end
    vm_failover_request(scratch, address, ["first served #{PROXY_HOST}"])
    unmatched_works.call

    File.write(first_stop, '')
    vm_failover_request(scratch, address, ['first refused', "second served #{PROXY_HOST}"])
    observed[:first_down] = 'second served'

    # The first proxy is still skipped, so only the second one is asked.
    File.write(second_stop, '')
    vm_failover_request(scratch, address, ['second refused'], denied: true)
    unmatched_works.call
    observed.merge!(both_down: 'refused', unmatched_proxy: 'up and only used for its own site')
  end
end

# DESIGN §129: disabled backup is skipped, failed non-blocking reprobe escalates
# cooldown without stalling live requests, and config share preserves cisco=true
# only on TCP-based protocols.
def case_prx_24(scratch)
  second_served = "second served #{PROXY_HOST}"
  vm_failover_case(scratch, 'PRX-24') do |fixture, (first_stop, _second_stop), observed|
    disabled_backup = vm_failover_proxy('VM disabled backup', fixture.fetch('http_proxy'), [],
                                        kind: 'http', enabled: false, viaCisco: true)
    first = vm_failover_proxy(PROXY_NAME, fixture.fetch('proxy'), [PROXY_RULE], fallbackID: disabled_backup.fetch(:id))
    second = vm_failover_proxy('VM second SOCKS5', fixture.fetch('second_proxy'), [PROXY_RULE], viaCisco: true)
    address = vm_failover_start(scratch, first, disabled_backup, second)
    vm_failover_request(scratch, address, ["first served #{PROXY_HOST}"])

    # Stop proxy 1: disabled backup must be skipped; same request lands on proxy 3.
    File.write(first_stop, '')
    refused_at, = vm_failover_request(scratch, address, ['first refused', second_served])
    vm_failover_request(scratch, address, [second_served])
    observed[:disabled_backup_skipped] = true

    # Keep proxy 1 down across its 60s cooldown expiry: live request must still
    # succeed immediately on proxy 3 while triggering one async reprobe to proxy 1.
    reprobe_seen_at = nil
    loop do
      sleep 3
      before = vm_failover_log(scratch).size
      vm_proxy_https(scratch, PROXY_HOST, address)
      sleep 0.3 if (vm_proxy_now - refused_at) >= VM_FAILOVER_SKIP - 1
      events = vm_failover_log(scratch).drop(before)
      seen = events.map(&:last)
      elapsed = (events.first.first - refused_at).round(2)
      if seen.include?('first refused')
        check(seen.include?(second_served), "Expected live request on second during failed reprobe: #{seen}")
        check(elapsed >= VM_FAILOVER_SKIP - 0.5, "Reprobe fired early at #{elapsed} s")
        reprobe_seen_at = elapsed
        break
      end
      check(seen == [second_served] && elapsed <= VM_FAILOVER_SKIP + 10,
            "Unexpected events before reprobe at #{elapsed} s: #{seen}")
    end
    observed[:failed_reprobe_at_s] = reprobe_seen_at

    # After the failed reprobe, backoff escalated (120s): further requests must
    # stay on proxy 3 without hammering proxy 1 again.
    3.times do
      sleep 2
      vm_failover_request(scratch, address, [second_served])
    end
    observed[:escalated_backoff_quiet] = true

    # Verify real App config export writes cisco = true for TCP protocols
    # (SOCKS5, HTTP, VLESS-Reality, SS2022) and omits it for QUIC (Hysteria2).
    vm_proxy_settings(scratch) do |settings|
      settings['proxyRoutes'] += [
        { id: SecureRandom.uuid, name: 'Export VLESS Cisco', kind: 'socks5', host: '', port: 0,
          managedKind: 'vless', managedHost: '203.0.113.10', managedPort: 8443,
          sni: 'www.example.com', publicKey: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
          fingerprint: 'chrome', viaCisco: true, sites: ['full:share-vless.example'], enabled: false },
        { id: SecureRandom.uuid, name: 'Export SS2022 Cisco', kind: 'socks5', host: '', port: 0,
          managedKind: 'ss2022', managedHost: '203.0.113.10', managedPort: 8388,
          method: '2022-blake3-aes-128-gcm', viaCisco: true, sites: ['full:share-ss.example'], enabled: false },
        { id: SecureRandom.uuid, name: 'Export HY2 NoCisco', kind: 'hysteria2',
          host: 'hy2.example', port: 443, sni: 'hy2.example',
          viaCisco: true, sites: ['full:share-hy2.example'], enabled: false },
      ]
    end
    exported = File.join(scratch, 'via-cisco-export.toml')
    cli('config', 'export', exported)
    blocks = File.read(exported).split('[[proxy]]').drop(1)
    by_name = blocks.each_with_object({}) do |block, h|
      name = block[/^name = "([^"]+)"/, 1]
      h[name] = block if name
    end
    check(by_name['VM second SOCKS5']&.include?('cisco = true'), 'SOCKS5 export did not write cisco = true')
    check(by_name['VM disabled backup']&.include?('cisco = true'), 'HTTP export did not write cisco = true')
    check(by_name['Export VLESS Cisco']&.include?('cisco = true'), 'VLESS export did not write cisco = true')
    check(by_name['Export SS2022 Cisco']&.include?('cisco = true'), 'SS2022 export did not write cisco = true')
    check(by_name['Export HY2 NoCisco'] && !by_name['Export HY2 NoCisco'].include?('cisco = true'),
          'Hysteria2 export must not write cisco = true')
    observed[:share_via_cisco_verified] = true
  end
end

# Managed TCP proxy (AnyTLS with viaCisco: true) takes over when primary proxy fails,
# running through the real signed alwaysconnect-proxy (nobody) and proxy utun.
def vm_anytls_server(scratch, port, fixture)
  certificate = File.expand_path('../../fixture-cert.pem', __dir__)
  key = File.expand_path('../../fixture-key.pem', __dir__)
  check(File.file?(certificate) && File.file?(key), 'The staged guest fixture TLS files are missing')
  config = File.join(scratch, 'anytls-server.json')
  settings = {
    log: { level: 'info', timestamp: true },
    inbounds: [{
      type: 'anytls', tag: 'anytls-in', listen: '127.0.0.1', listen_port: port,
      users: [{ password: 'vm-fixture-auth' }],
      tls: { enabled: true, certificate_path: certificate, key_path: key }
    }],
    outbounds: [{ type: 'direct', tag: 'direct' }, { type: 'block', tag: 'block' }],
    route: {
      rules: [{
        domain_suffix: [PROXY_HOST], port: [fixture.fetch('tls')], action: 'route',
        outbound: 'direct', override_address: '127.0.0.1'
      }],
      final: 'block'
    }
  }
  File.open(config, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |f| f.write(JSON.generate(settings)) }
  log = File.join(scratch, 'anytls-server.log')
  binary = ENV['ALWAYSCONNECT_VM_PROXY_TEST_SERVER']
  binary = File.expand_path('../../sing-box-test-server', __dir__) if binary.nil? || binary.empty?
  check(File.executable?(binary), 'The staged test-only sing-box server binary is missing')
  pid = Process.spawn(binary, 'run', '-c', config, out: log, err: [:child, :out])
  wait_until(8, 'The local AnyTLS server did not start') do
    if Process.waitpid(pid, Process::WNOHANG)
      pid = nil
      raise "The local AnyTLS server exited during startup: #{safe_error(File.read(log))}"
    end
    File.read(log).include?('sing-box started')
  end
  yield log, pid
ensure
  if pid
    begin
      Process.kill('TERM', pid)
      Timeout.timeout(2) { Process.wait(pid) }
    rescue Timeout::Error, Errno::ESRCH
      Process.kill('KILL', pid) rescue nil
      Process.wait(pid) rescue nil
    end
  end
  File.unlink(config) if config && File.exist?(config)
end

def case_prx_25(scratch)
  vm_failover_case(scratch, 'PRX-25') do |fixture, (first_stop, _second_stop), obs|
    obs[:stage] = 'seed'
    anytls_port = TCPServer.open('127.0.0.1', 0) { |s| s.addr[1] }
    cert_path = File.expand_path('../../fixture-cert.pem', __dir__)
    cert = OpenSSL::X509::Certificate.new(File.read(cert_path))
    pin = Digest::SHA256.hexdigest(cert.to_der)
    tls_port = fixture.fetch('tls')
    primary = vm_failover_proxy(PROXY_NAME, fixture.fetch('proxy'), [PROXY_RULE])
    managed_tcp = {
      id: HYSTERIA_TEST_ROUTE, name: 'VM AnyTLS TCP', kind: 'socks5', host: '', port: 0,
      managedKind: 'anytls', managedHost: '127.0.0.1', managedPort: anytls_port,
      managedPasswordStamp: 'vm-fixture', sni: PROXY_HOST, pinSHA256: pin,
      viaCisco: true, sites: [PROXY_RULE], enabled: false
    }
    snap_path = File.join(scratch, 'prx-25-seed.json')
    cli('config', 'export', snap_path, '--snapshot')
    seeded = JSON.parse(File.read(snap_path)).fetch('settings')
    seeded['proxyRoutes'] = [primary, managed_tcp]
    seeded['proxiesPaused'] = true

    obs[:stage] = 'start-server'
    vm_anytls_server(scratch, anytls_port, fixture) do |log, srv_pid|
      obs[:stage] = 'seed-preferences'
      cli_case_with_preferences(seeded) do
        begin
          obs[:stage] = 'enable-proxies'
          vm_proxy_settings(scratch) do |settings|
            settings.fetch('proxyRoutes').each { |r| r['enabled'] = true }
            settings['proxiesPaused'] = false
          end
          wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
          address = address_after_rule_change(PROXY_HOST, synthetic: true)

          obs[:stage] = 'primary-healthy'
          vm_failover_request(scratch, address, ["first served #{PROXY_HOST}"])

          # Stop primary SOCKS5: same HTTPS request must fail over to managed AnyTLS (viaCisco=true).
          obs[:stage] = 'failover-to-anytls'
          File.write(first_stop, '')
          before_refusals = vm_failover_log(scratch).size
          vm_proxy_https(scratch, PROXY_HOST, address, port: tls_port)
          seen = vm_failover_log(scratch).drop(before_refusals).map(&:last)
          check(seen == ['first refused'], "Expected primary refusal before AnyTLS failover: #{seen}")
          check(vm_hysteria_client_pids.size == 1, 'Expected one shared alwaysconnect-proxy process')
          wait_until(6, 'AnyTLS server log did not record inbound connection') do
            File.read(log).include?('anytls-in')
          end
          status = cli_case_result('split', 'status')
          rows = Array(status['proxy_health'])
          check(status['proxy_count'] == 2 && rows.any? { |r| r['proxy_index'] == 2 && r['state'] == 'ok' },
                "Split status did not show managed AnyTLS healthy: #{rows}")
          obs.merge!(failover_to_managed_anytls: true, engine_pids: vm_hysteria_client_pids.size)

          # Stop AnyTLS server too: both down -> must fail closed with zero direct leak.
          obs[:stage] = 'both-down'
          Process.kill('TERM', srv_pid) rescue nil
          wait_until(5, 'AnyTLS server did not stop') do
            Process.waitpid(srv_pid, Process::WNOHANG)
          rescue Errno::ECHILD
            true
          end
          _, _, denied = proxy_curl(scratch, '--ipv4', '--resolve', "#{PROXY_HOST}:#{tls_port}:#{address}",
                                    host: PROXY_HOST, port: tls_port)
          check([7, 35, 52, 55, 56].include?(denied.exitstatus),
                "Expected fail-closed refusal when both proxies are down (curl #{denied.exitstatus})")
          obs[:both_down] = 'refused'
          obs[:stage] = 'done'
        ensure
          vm_proxy_off
        end
      end
    end
  end
end

# DESIGN §130: CLI config import accepts 0600 full-link proxy share files (refuses 0644),
# writes credentials into Keychain, configures viaCisco/fallback/order via CLI, and serves
# real HTTPS traffic through the CLI-imported managed AnyTLS proxy with zero direct leak.
def case_cfg_13(scratch)
  vm_failover_case(scratch, 'CFG-13') do |fixture, (_first_stop, _second_stop), obs|
    obs[:stage] = 'start-server'
    anytls_port = TCPServer.open('127.0.0.1', 0) { |s| s.addr[1] }
    cert_path = File.expand_path('../../fixture-cert.pem', __dir__)
    cert = OpenSSL::X509::Certificate.new(File.read(cert_path))
    pin = Digest::SHA256.hexdigest(cert.to_der)
    tls_port = fixture.fetch('tls')

    vm_anytls_server(scratch, anytls_port, fixture) do |log, _srv_pid|
      share = File.join(scratch, 'cli-full-anytls.toml')
      link = "anytls://vm-fixture-auth@127.0.0.1:#{anytls_port}?sni=#{PROXY_HOST}&pinSHA256=#{pin}"
      File.write(share, <<~TOML)
        [file]
        kind = "alwaysconnect-share"
        format = 2
        contains_secrets = true

        [[proxy]]
        name = "CLI Imported AnyTLS"
        link = "#{link}"
        cisco = true
        rules = ["#{PROXY_RULE}"]
      TOML

      obs[:stage] = 'reject-0644'
      File.chmod(0o644, share)
      rejected = cli_json('config', 'import', share, expect: 1)
      check(rejected.dig('error', 'code') == 'failed', "Expected 0644 full-link import to fail: #{rejected}")
      obs[:rejected_0644] = true

      obs[:stage] = 'import-0600'
      File.chmod(0o600, share)
      imported = cli_case_result('config', 'import', share)
      check(imported['message'].to_s.include?('代理'), "Unexpected import summary: #{imported}")

      obs[:stage] = 'cli-configure'
      # Verify config get/set on the newly imported proxy (cisco, fallback, order).
      check(cli_case_result('config', 'get', 'proxy.1.cisco').fetch('value') == true,
            'CLI-imported AnyTLS did not retain viaCisco = true')
      cli_case_set('proxy.fallback', { 'name' => PROXY_NAME, 'value' => 'CLI Imported AnyTLS' })
      check(cli_case_result('config', 'get', 'proxy.0.fallback').fetch('value') == 'CLI Imported AnyTLS',
            'config set proxy.fallback did not stick')
      cli_case_set('local.proxy_order', ['CLI Imported AnyTLS', PROXY_NAME])
      check(cli_case_result('config', 'get', 'proxy.0.name').fetch('value') == 'CLI Imported AnyTLS',
            'config set local.proxy_order did not move imported proxy first')

      obs[:stage] = 'traffic'
      begin
        vm_proxy_on
        address = address_after_rule_change(PROXY_HOST, synthetic: true)
        vm_proxy_https(scratch, PROXY_HOST, address, port: tls_port)
        check(vm_hysteria_client_pids.size == 1, 'Expected one shared alwaysconnect-proxy process')
        wait_until(6, 'AnyTLS server log did not record inbound connection from CLI-imported proxy') do
          File.read(log).include?('anytls-in')
        end
        obs.merge!(cli_imported_https: true, engine_pids: 1)
      ensure
        vm_proxy_off
      end
      obs[:stage] = 'done'
    end
  end
end

public :case_prx_22, :case_prx_23, :case_prx_24, :case_prx_25, :case_cfg_13
