# Exercise the live share contract with the signed UI and synthetic tunnel.

CFG_SHARE_FILE = 'guestshare.toml'.freeze
CFG_SHARE_PROXY = 'VM imported proxy'.freeze
CFG_SHARE_EXIT = 'VM imported exit rule'.freeze
CFG_SHARE_CONTROL = 'example.com'.freeze

def cfg_share_fixture(port)
  <<~TOML
    [file]
    kind = "alwaysconnect-share"
    format = 2

    [[proxy]]
    name = "#{CFG_SHARE_PROXY}"
    link = "socks5://127.0.0.1:#{port}"
    rules = ["full:#{EGRESS_OTHER_HOST}"]

    [[egress.rule]]
    name = "#{CFG_SHARE_EXIT}"
    rules = ["#{PROXY_RULE}"]
    countries = ["US"]
    when_unverified = "block"

    [tunnel_dns]
    dns = { primary = "198.18.200.3", doh = false }
    rules = []
  TOML
end

def cfg_share_dns_addresses(host)
  Timeout.timeout(3) { system_ipv4(host) }.map(&:to_s)
rescue GuestCommandFailed, Timeout::Error
  []
end

def cfg_share_expect_tunnel_dns(directory, alternate:)
  expected = alternate ? '198.18.200.21' : OWN_TUN_ANSWER
  wait_until(4, 'System DNS did not adopt the expected tunnel DNS endpoint') do
    latest = own_tun_events(directory, 'dns').reverse.find { |row| row['name'] == OWN_TUN_NAME }
    cfg_share_dns_addresses(OWN_TUN_NAME) == [expected] && latest&.fetch('alternate') == alternate
  end
  expected
end

def cfg_share_expect_proxy(scratch, second)
  address = address_after_rule_change(EGRESS_OTHER_HOST, synthetic: true)
  prior = vm_proxy_routing_requests(second)
  vm_proxy_https(scratch, EGRESS_OTHER_HOST, address)
  calls = vm_proxy_routing_new_requests(second, prior)
  check(calls.any? { |row| row.values_at('transport', 'host', 'port') == ['socks5', EGRESS_OTHER_HOST, 443] },
        'The imported proxy listener did not receive the synthetic HTTPS request')
end

public def case_cfg_12(scratch)
  id = 'CFG-12'
  observed = {}
  lifecycle_require_host(id)
  directory = own_tun_dir(id)
  second = File.join(scratch, 'second-socks')
  Dir.mkdir(second)
  own_tun_gateway(directory) do |endpoint, _options, _probes|
    own_tun_configure(scratch, endpoint)
    FileUtils.touch(File.join(directory, 'cache-dns'))
    cli_case_set('tunnel_dns', { dns: { primary: '198.18.200.1', doh: false }, rules: [] })
    with_proxy_fixture(scratch, sites: [PROXY_RULE, "full:#{CFG_SHARE_CONTROL}"]) do |fixture|
      vm_proxy_on
      vm_egress_enable(vm_egress_fixture_rule('VM unrelated exit rule', ['full:vm-unmatched.example']))
      shares = []
      port = fixture.fetch('second_proxy')
      # The native picker can reopen on any of these standard guest folders.
      [Dir.home, File.join(Dir.home, 'Downloads'), File.join(Dir.home, 'Documents')].each do |folder|
        FileUtils.mkdir_p(folder)
        share = File.join(folder, CFG_SHARE_FILE)
        File.open(share, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |file|
          shares << share
          file.write(cfg_share_fixture(port))
        end
      end
      # Prepare the native sheet before connecting to the isolated tunnel.
      lifecycle_mark(id, 'preview-ready', { filename: CFG_SHARE_FILE })
      lifecycle_wait(id, 'preview-selected', 110)
      cli('connect')
      own_tun_connected(directory)
      observed[:dns_before] = cfg_share_expect_tunnel_dns(directory, alternate: false)
      affected = fixture_stream(scratch, PROXY_HOST, address_after_rule_change(PROXY_HOST, synthetic: true))
      unchanged = fixture_stream(scratch, CFG_SHARE_CONTROL, address_after_rule_change(CFG_SHARE_CONTROL, synthetic: true))
      vm_proxy_request(affected, PROXY_HOST)
      vm_proxy_request(unchanged, CFG_SHARE_CONTROL)
      baseline = cli_case_snapshot(scratch, 'before-live-import')
      original = JSON.parse(File.read(baseline)).fetch('settings')
      lifecycle_mark(id, 'tunnel-ready')
      lifecycle_wait(id, 'imported', 12)

      saved = JSON.parse(File.read(cli_case_snapshot(scratch, 'after-live-import'))).fetch('settings')
      proxy = saved.fetch('proxyRoutes').find { |entry| entry['name'] == CFG_SHARE_PROXY }
      egress = saved.fetch('egressProtection').fetch('groups').find { |entry| entry['name'] == CFG_SHARE_EXIT }
      check(proxy&.values_at('enabled', 'host', 'port') == [true, '127.0.0.1', port],
            'The proxy with a complete link was not enabled by import')
      check(egress&.fetch('enabled', nil) == false, 'The newly imported exit rule did not start paused')
      check(saved.fetch('proxyRoutes').reject { |entry| entry == proxy } == original.fetch('proxyRoutes') &&
            saved.fetch('egressProtection').fetch('groups').reject { |entry| entry == egress } ==
              original.fetch('egressProtection').fetch('groups'), 'Import changed existing proxy or exit rules')
      observed[:exit_rule_imported_paused] = true
      observed[:dns_after_import] = cfg_share_expect_tunnel_dns(directory, alternate: true)
      cfg_share_expect_proxy(scratch, second)
      observed[:imported_proxy_received_https] = true
      vm_proxy_request(affected, PROXY_HOST)
      vm_proxy_request(unchanged, CFG_SHARE_CONTROL)

      rule = egress.fetch('id')
      cli('egress', 'rule', 'set', rule.to_s, 'on')
      check(stream_ended?(affected), 'Enabling the exit rule did not end the old protected connection')
      address = address_after_rule_change(PROXY_HOST, synthetic: true)
      vm_proxy_denied(scratch, PROXY_HOST, address)
      check(vm_egress_level('partial').fetch('alerts').any? { |alert| alert['rule'] == rule },
            'The enabled exit rule did not record the new block')
      observed[:exit_rule_blocked_on_enable] = true
      vm_proxy_request(unchanged, CFG_SHARE_CONTROL)
      lifecycle_mark(id, 'rollback-ready')
      lifecycle_wait(id, 'rolled-back', 12)

      attempt = 0
      wait_until(5, 'Undo did not restore the configuration snapshot') do
        after = cli_case_snapshot(scratch, "after-live-rollback-#{attempt += 1}")
        JSON.parse(File.read(after)) == JSON.parse(File.read(baseline))
      end
      observed[:undo_restored_snapshot] = true
      observed[:dns_after_undo] = cfg_share_expect_tunnel_dns(directory, alternate: false)
      wait_until(3, 'The system resolver kept the imported proxy route after Undo') do
        cfg_share_dns_addresses(EGRESS_OTHER_HOST).none? { |ip| SYNTHETIC.include?(IPAddr.new(ip)) }
      end
      check(vm_dns_dig(EGRESS_OTHER_HOST)[:rcode] == 'NXDOMAIN', 'The restored tunnel resolver did not answer directly')
      observed[:undo_removed_imported_proxy] = true
      address = address_after_rule_change(PROXY_HOST, synthetic: true)
      proxy_calls = vm_proxy_routing_requests(scratch)
      observed[:https_exits_after_undo] = []
      wait_until(2, 'HTTPS did not recover within the reroute window after Undo') do
        body, _, status = proxy_curl(scratch, '--ipv4', '--resolve', "#{PROXY_HOST}:443:#{address}", '--max-time', '2')
        observed[:https_exits_after_undo] << status.exitstatus
        observed[:connections_seen_by_original_proxy] = vm_proxy_routing_new_requests(scratch, proxy_calls).count do |row|
          row.values_at('transport', 'host', 'port') == ['socks5', PROXY_HOST, 443]
        end
        observed[:imported_rule_still_blocks] = vm_egress_status.fetch('paths').any? do |path|
          path.values_at('rule', 'state') == [rule, 'blocked']
        end
        status.success? && body.strip == PROXY_ORIGIN && !observed[:imported_rule_still_blocks]
      end
      vm_proxy_request(unchanged, CFG_SHARE_CONTROL)
      observed.merge!(unchanged_stream_requests: 4, https_after_undo: true)
    ensure
      affected&.close
      unchanged&.close
      FileUtils.rm_f(shares) if shares
      cli('egress', 'set', 'off') if vm_egress_status['on']
      cli('split', 'proxy', 'off')
      cli('disconnect')
      cli('wait', '--until', 'direct', '--timeout', '20')
    end
  end
  observed
rescue StandardError => error
  status = error.is_a?(VMFaults::Error) ? error.status : 'fail'
  raise VMFaults::Error.new(status, safe_error(error.message), observed.merge(error.respond_to?(:observed) ? error.observed || {} : {}))
end
