# The production DNS listener is queried only from the disposable guest.

def vm_dns_expect_rejected_packet(host)
  query = Resolv::DNS::Message.new(0x3952)
  query.rd = 1
  query.add_question(host, Resolv::DNS::Resource::IN::A)
  socket = UDPSocket.new
  socket.connect('127.0.0.1', 53)
  socket.send(query.encode, 0)
  return 'timeout' unless IO.select([socket], nil, nil, 6)

  id, flags, _, answers = socket.recv(4096).unpack('n4')
  check(id == query.id && flags && (flags & 0x800f) == 0x8002 && answers == 0,
        'The forwarder sent an invalid packet or an answer from the malformed response')
  'SERVFAIL'
ensure
  socket&.close
end

public def case_dns_14(scratch)
  directory, = vm_dns_system_peer
  control = File.join(directory, 'dns-system.json')
  with_proxy_fixture(scratch) do
    vm_dns_start
    pid = vm_dns_helper_pid
    host = 'vm-records.example'
    outcomes = %w[bad-packet short-header wrong-id cyclic-name].to_h do |mode|
      vm_dns_control(directory, 'system', names: { host => { mode: mode } })
      before = vm_dns_events(directory, host).size
      failure = vm_dns_expect_rejected_packet(host)
      replies = vm_dns_events(directory, host).drop(before)
      check(replies.any? && replies.all? { |row| row['mode'] == mode && row['reply_bytes'].positive? },
            'The malformed response was not received from the controlled upstream')
      check(vm_dns_helper_pid == pid, 'The background service restarted after malformed DNS')
      [mode, failure]
    end

    vm_dns_control(directory, 'system', mode: 'normal')
    before = vm_dns_events(directory, host).size
    check(vm_dns_a(vm_dns_dig(host)) == ['203.0.113.33'] &&
          vm_dns_events(directory, host).drop(before).any? { |row| row['mode'] == 'normal' },
          'A fresh valid answer did not supersede the malformed replies')
    check(vm_dns_a(vm_dns_dig(VM_DNS_LOCAL)) == [VM_DNS_LOCAL_IP] && vm_dns_helper_pid == pid,
          'The unchanged resolver did not answer the independent control')
    { malformed_replies: outcomes, same_service_process: true, fresh_answers: 2 }
  end
ensure
  FileUtils.rm_f(control) if control
end

public def case_dns_21(scratch)
  gateway = own_tun_dir('DNS-21')
  observed = {}
  FileUtils.touch(File.join(gateway, 'serve-doh'))
  FileUtils.touch(File.join(gateway, 'primary-doh-down'))
  own_tun_gateway(gateway) do |endpoint, _options, _probes|
    own_tun_configure(scratch, endpoint)
    rule = vm_egress_fixture_rule('VM DNS failover', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS)
    cli('drop-protection', 'on')
    vm_egress_set_rules(rule)
    cli('egress', 'set', 'on')
    cli('connect')
    own_tun_connected(gateway)
    wait_until(12, 'Exit protection did not activate inside the tunnel') { vm_egress_status['active'] == true }
    address = '198.18.200.20'
    answer = vm_dns_dig(PROXY_HOST)
    attempts = own_tun_events(gateway, 'doh').select { |row| row['name'] == PROXY_HOST }.map { |row| row['peer'] }
    bootstrap = %w[vm-dns-primary.example vm-dns-backup.example]
    report = cli_case_export_diagnostics(File.join(scratch, 'dns-failover.txt'))
    row = report.lines.find { |line| line.start_with?('- 出口保护规则 1：自定义DoH') }
    observed.merge!(dns_rcode: answer[:rcode], answer_count: vm_dns_a(answer).size, doh_peers: attempts,
                    bootstrap_queries: own_tun_events(gateway, 'dns').count { |event| bootstrap.include?(event['name']) },
                    diagnostics_rule_present: !row.nil?,
                    diagnostic_using: row&.match(/当前：(首选|备用)/)&.[](1),
                    diagnostic_error: row&.match(/最近错误：([^，]+)/)&.[](1))
    check(vm_dns_a(answer) == [address], 'The protected rule did not return the tunnel origin')
    check(attempts.first == 'primary' && attempts.drop(1).include?('backup'),
          'The gateway did not observe a backup DoH request after primary failure')

    body, _, https = Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--ipv4', '--silent', '--fail',
                                    '--max-time', '7', '--cacert', File.join(gateway, 'ca.pem'),
                                    '--resolve', "#{PROXY_HOST}:443:#{address}", "https://#{PROXY_HOST}/")
    observed.merge!(https_exit: https.exitstatus, trace_requests: own_tun_events(gateway, 'exit-trace').size,
                    business_requests: own_tun_events(gateway, 'exit-business').size)
    check(https.success? && body.strip == 'alwaysconnect-cstp-origin' &&
          observed[:trace_requests].positive? && observed[:business_requests].positive?,
          'Backup DNS did not lead to a verified, allowed HTTPS request')

    check(row&.include?('当前：备用') && row.include?('近期全失败：否') &&
          vm_egress_status.fetch('level') == 'ok', 'Diagnostics and exit status did not agree on recovery')
    observed.merge(primary_doh_failed: true, backup_doh_answered: true)
  ensure
    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
  end
rescue StandardError => error
  status = error.is_a?(VMFaults::Error) ? error.status : 'fail'
  raise VMFaults::Error.new(status, safe_error(error.message), observed)
end

# The host operates Settings through the clone console; this side checks the
# actual tunnel requests, persistence and the quiet interval after leaving.
public def case_dns_23(scratch)
  id = 'DNS-23'
  lifecycle_require_host(id)
  directory = own_tun_dir(id)
  %w[serve-doh picker-dns primary-doh-down].each { |flag| FileUtils.touch(File.join(directory, flag)) }
  counts = lambda do
    own_tun_events(directory, 'doh').select { |row| row['name'] == 'example.com' }
                                    .group_by { |row| row.fetch('peer') }.transform_values(&:size)
  end
  own_tun_gateway(directory) do |endpoint, _options, _probes|
    own_tun_configure(scratch, endpoint)
    # The isolated CSTP fixture serves only its test origins. Its physical DNS
    # already supplies the real HTTPS connectivity probe for the guest. Keep
    # that single check reachable for the full observation window.
    cli_case_set('split.direct.rules', ['full:www.apple.com'])
    cli('split', 'direct', 'on')
    fallback = { target: 'routeDefault' }
    cli_case_set('tunnel_dns', { dns: VM_DNS_HTTPS.merge(fallback: fallback), rules: [] })
    lifecycle_mark(id, 'picker-configured')
    lifecycle_wait(id, 'picker-open', 70)
    cli('connect')
    own_tun_connected(directory)
    lifecycle_mark(id, 'tunnel-ready')
    lifecycle_wait(id, 'picker-hidden', 130)
    # Drain the last in-flight two-second lookup. Keep the same tunnel up for
    # longer than the ten-second polling period plus its one-second tolerance.
    sleep 3
    before = counts.call
    check(%w[primary backup].all? { |peer| before.fetch(peer, 0) >= 2 },
          'Both fixture endpoints must receive repeated picker queries on the active tunnel')
    sleep 14
    check(counts.call == before && own_tun_state == %w[own connected],
          'Picker traffic continued while Settings showed another tab, or the tunnel went away')
    lifecycle_mark(id, 'quiet-confirmed')
    wait_until(45, 'Candidate probes did not resume on reopening the picker') do
      now = counts.call
      %w[primary backup].all? { |peer| now.fetch(peer, 0) > before.fetch(peer) }
    end
    lifecycle_mark(id, 'resumed')
    lifecycle_wait(id, 'pair-applied', 90)
    expected = ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query', true, { 'target' => 'routeDefault' }]
    wait_until(12, 'The saved DNS pair or fallback differed from the UI selections') do
      cli_case_result('config', 'get', 'tunnel_dns.dns').fetch('value').values_at('primary', 'backup', 'doh', 'fallback') == expected
    end
    { repeated_tunnel_probes: before, hidden_seconds: 14, resumed: true, mixed_pair_saved: true, fallback_preserved: true }
  ensure
    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
  end
end
