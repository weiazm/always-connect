# Exit protection rules with their own DoH servers, inside a live VPN. Three
# real faults (DESIGN §94.6, §94.7, §94.11) that needed a real Mac until the
# staged gateway could serve both DoH servers through its tunnel.

DNS_TUNNEL_ANSWER = '198.18.200.20'.freeze
DNS_TUNNEL_FRESH = 'vm-fresh.example'.freeze

# Connects first and turns protection on afterwards, the order that failed.
def dns_tunnel_case(scratch, id)
  gateway = own_tun_dir(id)
  observed = {}
  FileUtils.touch(File.join(gateway, 'serve-doh'))
  own_tun_gateway(gateway) do |endpoint, options, _probes|
    own_tun_configure(scratch, endpoint, placeholder: true)
    own_tun_protect_and_wait_for_lookup(gateway)
    cli('connect')
    own_tun_connected(gateway)
    rule = vm_egress_fixture_rule('VM tunnel DNS', [PROXY_RULE, "full:#{DNS_TUNNEL_FRESH}"]).merge(dns: VM_DNS_HTTPS)
    vm_egress_set_rules(rule)
    cli('egress', 'set', 'on')
    # That starts the login over. The status said active before it had begun,
    # for two seconds in which nothing was answered (DESIGN §125.11).
    wait_until(15, 'Exit protection did not activate inside the tunnel') { vm_egress_status['active'] == true }
    started = vm_dns_clock
    first = vm_dns_a(vm_dns_dig(PROXY_HOST, options: ['+time=5']))
    observed[:first_answer] = (vm_dns_clock - started).round(2)
    check(first == [DNS_TUNNEL_ANSWER], 'Exit protection called itself active before it answered a query')
    check(!dns_tunnel_doh(gateway).empty?, 'The first answer did not come from the DNS of the rule')
    observed.merge!(yield(gateway, options, rule))
  ensure
    pending = $!
    begin
      cli('disconnect')
      cli('wait', '--until', 'direct', '--timeout', '20')
    rescue StandardError => cleanup
      raise cleanup unless pending
      observed[:cleanup_error] = safe_error(cleanup.message)
    end
  end
  observed
rescue StandardError => error
  status = error.is_a?(VMFaults::Error) ? error.status : 'fail'
  extra = error.is_a?(VMFaults::Error) && error.observed.is_a?(Hash) ? error.observed : {}
  raise VMFaults::Error.new(status, safe_error(error.message), (observed || {}).merge(extra))
end

def dns_tunnel_doh(gateway, name = PROXY_HOST)
  own_tun_events(gateway, 'doh').select { |row| row['name'] == name }
end

# The protected name resolves through the rule's DoH again, by a new request.
def dns_tunnel_answered(gateway, step, seconds: 30)
  asked = dns_tunnel_doh(gateway).size
  started = vm_dns_clock
  wait_until(seconds, "The protected name did not resolve within #{seconds} seconds after #{step}") do
    vm_dns_a(vm_dns_dig(PROXY_HOST, options: ['+time=2', '+tries=1'])) == [DNS_TUNNEL_ANSWER] &&
      dns_tunnel_doh(gateway).size > asked
  end
  (vm_dns_clock - started).round(2)
end

def dns_tunnel_servers(gateway, up)
  %w[primary-doh-down backup-doh-down].each do |flag|
    path = File.join(gateway, flag)
    up ? FileUtils.rm_f(path) : FileUtils.touch(path)
  end
end

# Both DoH servers fail: the name stays without an answer and is asked nowhere else.
public def case_dns_07(scratch)
  dns_tunnel_case(scratch, 'DNS-07') do |gateway, options, _rule|
    dns_tunnel_servers(gateway, false)
    reply = vm_dns_dig(DNS_TUNNEL_FRESH, options: ['+time=3', '+tries=2'])
    check(vm_dns_a(reply).empty?, 'A protected name was answered with both of its servers down')
    check(system_ipv4(DNS_TUNNEL_FRESH).empty?, 'The system resolver found an address for the protected name')
    asked = dns_tunnel_doh(gateway, DNS_TUNNEL_FRESH).map { |row| row['peer'] }.uniq.sort
    check(asked == %w[backup primary], "Only #{asked.join(', ')} of the two DoH servers saw the query")
    physical = vm_dns_events(options.fetch('physical_dns'), DNS_TUNNEL_FRESH).size
    company = own_tun_events(gateway, 'dns').count { |row| row['name'] == DNS_TUNNEL_FRESH }
    check(physical.zero? && company.zero?,
          "The protected name was also asked #{physical} times locally and #{company} times at the VPN's DNS")
    { doh_servers_asked: asked, local_dns_queries: physical, vpn_dns_queries: company }
  end
end

# Every kind of settings change, and a new background service, leaves the
# rule's DoH working and the exit check finishing.
public def case_dns_08(scratch)
  id = 'DNS-08'
  protection_message(id, 'observer')
  dns_tunnel_case(scratch, id) do |gateway, _options, rule|
    changes = {
      'adding a proxy' => lambda do
        vm_proxy_settings(scratch) do |settings|
          settings['proxyRoutes'] = [{ id: SecureRandom.uuid, name: PROXY_NAME, kind: 'socks5', host: '127.0.0.1',
                                       port: 9, sites: ['full:vm-unmatched.example'], enabled: true }]
        end
        cli('split', 'proxy', 'on')
      end,
      'changing the rule' => -> { vm_egress_set_rules(rule.merge(rules: rule.fetch(:rules) + ['full:vm-added.example'])) },
      'swapping its DNS servers' => lambda do
        servers = VM_DNS_HTTPS.merge(primary: VM_DNS_HTTPS.fetch(:backup), backup: VM_DNS_HTTPS.fetch(:primary))
        vm_egress_set_rules(rule.merge(dns: servers))
      end,
      'switching protection off and on' => lambda do
        cli('egress', 'set', 'off')
        cli('egress', 'set', 'on')
      end,
      'restarting the background service' => lambda do
        before = own_tun_events(gateway, 'connected').size
        protection_request(id, 'restart-helper', seconds: 34)
        wait_until(60, 'The VPN did not come back after the service restarted') do
          own_tun_events(gateway, 'connected').size > before && connected_state == 'connected'
        end
      end
    }
    seconds = changes.to_h do |step, change|
      change.call
      wait_until(20, "Exit protection was not active after #{step}") { vm_egress_status['active'] == true }
      answered = dns_tunnel_answered(gateway, step)
      business = own_tun_events(gateway, 'exit-business').size
      _, err, https = Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--ipv4', '--silent', '--show-error',
                                     '--fail', '--max-time', '7', '--cacert', File.join(gateway, 'ca.pem'),
                                     '--resolve', "#{PROXY_HOST}:443:#{DNS_TUNNEL_ANSWER}", "https://#{PROXY_HOST}/")
      delta = own_tun_events(gateway, 'exit-business').size - business
      egress_level = (vm_egress_status['level'] rescue nil)
      unless https.success? && delta.positive? && egress_level == 'ok'
        last_curl = { exit: https.exitstatus, business_delta: delta, stderr: err.to_s.strip[0, 200] }
        extra = (own_tun_egress_failure_evidence(gateway, last_curl: last_curl) rescue {})
        extra[:failed_step] = step
        extra[:service_log] = (own_helper_log.last(50).map { |line| line[0, 240] } rescue [])
        raise VMFaults::Error.new('fail', "The protected site did not pass its exit check after #{step}", extra)
      end
      [step, answered]
    end
    { seconds_to_answer: seconds }
  end
end

# The first answer after a failure clears what the system cached meanwhile,
# at most once in 30 seconds.
public def case_dns_09(scratch)
  dns_tunnel_case(scratch, 'DNS-09') do |gateway, _options, _rule|
    refreshes = lambda do
      own_helper_log.select { |line| line.include?('reroute:') && line.include?('DNS 恢复') && line.include?(' dns=true ') }
    end
    # Turning protection on can be a recovery itself. Start outside its interval.
    if (last = refreshes.call.last)
      pause = 32 - (Time.now - Time.iso8601(last[/\A\S+/]))
      sleep(pause) if pause.positive?
    end
    since = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%SZ')
    refreshed = -> { refreshes.call.select { |line| line[/\A\S+/] >= since } }
    outage = lambda do
      dns_tunnel_servers(gateway, false)
      check(system_ipv4(PROXY_HOST).empty?, 'The system still found the protected name with both servers down')
      dns_tunnel_servers(gateway, true)
      answered = dns_tunnel_answered(gateway, 'both servers came back', seconds: 45)
      started = vm_dns_clock
      wait_until(2, 'The system kept the failed lookup after DNS was back') do
        system_ipv4(PROXY_HOST).map(&:to_s) == [DNS_TUNNEL_ANSWER]
      end
      { answered_after: answered, system_answer_after: (vm_dns_clock - started).round(2) }
    end
    # When each step ended, on the clock the service log uses.
    steps = { start: since }
    evidence = lambda do |message|
      raise VMFaults::Error.new('fail', message, steps.merge(refreshes: refreshed.call.map { |line| line[0, 150] }))
    end
    done = ->(step) { steps[step] = Time.now.utc.strftime('%H:%M:%S.%L') }
    began = vm_dns_clock
    first = outage.call
    flushed_at = vm_dns_clock
    done.call(:first_outage_over)
    wait_until(5, 'The service did not refresh the system DNS cache once') { refreshed.call.any? }
    check(vm_dns_a(vm_dns_dig(PROXY_HOST)) == [DNS_TUNNEL_ANSWER], 'The protected name stopped resolving')
    dns_tunnel_servers(gateway, false)
    vm_dns_dig(PROXY_HOST, options: ['+time=2', '+tries=1'])
    dns_tunnel_servers(gateway, true)
    vm_dns_dig(PROXY_HOST, options: ['+time=2', '+tries=1'])
    done.call(:second_outage_over)
    soon = refreshed.call.size
    check(vm_dns_clock - flushed_at < 25, 'The second outage did not fit into 30 seconds')
    evidence.call("The system DNS cache was refreshed #{soon} times within 30 seconds") unless soon == 1
    # The refresh the second outage still needs comes late, not never.
    wait_until(45, 'The refresh for the second outage never came') do
      vm_dns_dig(PROXY_HOST, options: ['+time=2', '+tries=1'])
      refreshed.call.size > 1
    end
    times = refreshed.call.first(2).map { |line| Time.iso8601(line[/\A\S+/]) }
    apart = (times.last - times.first).round
    evidence.call("Two system DNS refreshes were only #{apart} seconds apart") unless apart >= 29
    first.merge(refreshes_apart: apart, seconds: (vm_dns_clock - began).round(1))
  end
end
