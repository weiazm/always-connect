# Guest-only protection cases. Privileged evidence comes from the host observer.

def own_helper_log
  cli_json('logs', '--source', 'helper', '--since', '5m').fetch('result').fetch('lines')
end

def own_new_log(baseline)
  lines = own_helper_log
  check(lines.take(baseline.size) == baseline, 'The background service log window changed during sampling')
  lines.drop(baseline.size)
end

def own_attempts(lines)
  lines.map { |line| line[/spawning openconnect \(attempt ([1-9][0-9]*),/, 1] }.compact.map(&:to_i)
end

def own_failed_attempt?(status, lines)
  reason = status.fetch('last_error')
  reason.is_a?(String) && !reason.empty? && reason != '状态未知' && own_attempts(lines).any?
end

def own_unreachable_gateway
  # macOS can silently drop SYNs to a bound socket that has not called
  # listen. Release the ephemeral listener and prove the intended refusal.
  host = '127.0.0.1'
  port = TCPServer.open(host, 0) { |server| server.addr.fetch(1) }
  refused = begin
    Socket.tcp(host, port, connect_timeout: 1) { false }
  rescue Errno::ECONNREFUSED
    true
  end
  check(refused, 'The guest fixture endpoint did not refuse TCP')
  yield "#{host}:#{port}"
end

def own_set_gateway(target)
  cli('drop-protection', 'off')
  cli('config', 'set', 'cisco.server', JSON.generate([{ name: 'VPN-A', address: target }]))
  cli('server', 'select', 'VPN-A')
  check(cli_json('status').fetch('drop_protection') == { 'on' => false, 'holding' => false },
        'The own connection was not set up with drop protection off')
end

def own_disconnect_cleanly(id)
  protection_disconnect(id, 15)
  check(cli_json('status').dig('connection', 'state') == 'disconnected', 'The own connection did not disconnect')
  clean = protection_request(id, 'own-clean')
  check(clean.values_at('openconnect_processes', 'direct_routes_absent') == [0, true],
        'An OpenConnect process or the direct route journal survived disconnect')
  clean
end

def case_drop_10(scratch)
  id = 'DROP-10'
  protection_guard(scratch, id) do
    rule = '203.0.113.0/24'
    key = 'split.direct.rules'
    cli('split', 'direct', 'on')
    cli('config', 'set', key, '[]')
    protection_hold
    before = cli_json('status').fetch('connection')
    baseline = own_helper_log
    check(!protection_block_rules(id, 'held-0').fetch('fixture_network_allowed'), 'The test network was already allowed')

    observations = [[rule], []].each_with_index.map do |rules, index|
      cli('config', 'set', key, JSON.generate(rules))
      check(setting(key) == rules, 'The CLI did not persist the requested allowed networks')
      sleep 5
      anchor = protection_block_rules(id, "held-#{index + 1}")
      status = cli_json('status')
      check(status.fetch('connection') == before && status.dig('drop_protection', 'holding'),
            'The connection state changed or protection released while editing the allowed network')
      anchor.fetch('fixture_network_allowed')
    end
    # status carries the connection state; the service logs each real attempt.
    reconnects = own_new_log(baseline).grep(/spawning openconnect|\[engine\] start|protected login (?:paused|verified)/)
    check(reconnects.empty?, 'The connection restarted while editing the allowed network')
    unless observations == [true, false]
      raise VMFaults::Error.new('fail', 'The active anchor did not apply the network edits',
                                network_allowed_after_add_and_remove: observations, new_connection_attempts: reconnects.size)
    end
    { network_allowed_after_add_and_remove: observations, new_connection_attempts: reconnects.size }
  end
end

def case_drop_11(scratch)
  id = 'DROP-11'
  protection_guard(scratch, id) do |address|
    own_unreachable_gateway do |target|
      own_set_gateway(target)
      baseline = own_helper_log
      check(protection_anchor(id, 'sample-0').fetch('rules').zero?, 'A protection anchor was already loaded')
      check(protection_https(address).zero?, 'Public HTTPS was unavailable before connect')
      cli('connect')
      failed = false
      samples = 0
      deadline = lifecycle_now + 30
      loop do
        samples += 1
        https_exit = protection_https(address)
        rules = protection_anchor(id, "sample-#{samples}").fetch('rules')
        status = cli_json('status')
        unless https_exit.zero?
          raise VMFaults::Error.new('fail', 'Public HTTPS stopped during the failed connection',
                                    sample: samples, https_exit: https_exit, anchor_rules: rules,
                                    holding: status.dig('drop_protection', 'holding'),
                                    connection_state: status.dig('connection', 'state'))
        end
        check(rules.zero?, 'The project loaded an anchor with drop protection off')
        check(!status.dig('drop_protection', 'holding'), 'Drop protection held the guest while disabled')
        failed ||= own_failed_attempt?(status, own_new_log(baseline))
        break if failed && samples >= 3
        if lifecycle_now >= deadline
          raise VMFaults::Error.new('fail', 'The unreachable endpoint did not produce an OpenConnect failure',
                                    observed_attempts: own_attempts(own_new_log(baseline)).size,
                                    waiting_for_keychain: status['waiting'] == 'keychain',
                                    connection_state: status.dig('connection', 'state'), https_samples: samples + 1)
        end
        sleep 0.1
      end
      { https_samples: samples + 1, maximum_anchor_rules: 0, openconnect_failure: failed }
    end
  end
end

def case_own_01(scratch)
  id = 'OWN-01'
  protection_guard(scratch, id) do
    own_unreachable_gateway do |target|
      own_set_gateway(target)
      check(cli_json('status').fetch('last_error').nil?, 'A previous connection failure was already present')
      baseline = own_helper_log
      cli('connect')
      deadline = lifecycle_now + 28
      loop do
        status = cli_json('status')
        break if own_failed_attempt?(status, own_new_log(baseline))
        if lifecycle_now >= deadline
          raise VMFaults::Error.new('fail', 'The failed connection did not expose a reason in status.last_error',
                                    login: obs_login_progress, observed_attempts: own_attempts(own_new_log(baseline)).size)
        end
        sleep 0.1
      end
      own_disconnect_cleanly(id).merge(failure_reason_reported: true)
    end
  end
end

def own_fixture_accept(server, seconds)
  check(IO.select([server], nil, nil, seconds), 'OpenConnect did not reach the guest endpoint')
  server.accept
end

def case_own_03(scratch)
  id = 'OWN-03'
  protection_guard(scratch, id, seconds: 150) do
    TCPServer.open('127.0.0.1', 0) do |server|
      own_set_gateway("127.0.0.1:#{server.addr[1]}")
      baseline = own_helper_log
      cli('connect')
      client = own_fixture_accept(server, 12)
      first_attempt = lifecycle_now
      backoffs = []
      killed_pids = []
      [1, 2, 5].each_with_index do |base, index|
        # Keep the TLS negotiation pending so the observer kills the actual child.
        killed = protection_request(id, "kill-openconnect-#{index + 1}")
        check(killed.fetch('signal') == 9, 'The child was not killed with SIGKILL')
        killed_pids << killed.fetch('pid')
        client.close
        client = own_fixture_accept(server, base * 1.2 + 3)
        delay = lifecycle_now - killed.fetch('killed_at')
        check(delay >= base * 0.8 - 0.05, 'The next attempt started before the designed backoff')
        backoffs << delay.round(3)
      end
      check(killed_pids.uniq.size == 3, 'The three kills did not target separate attempts')
      # Fail subsequent connections immediately to exercise the upper rate bound.
      client.close
      while (remaining = first_attempt + 60 - lifecycle_now).positive?
        server.accept.close if IO.select([server], nil, nil, remaining)
      end
      attempts = own_attempts(own_new_log(baseline))
      check(attempts == (1..attempts.size).to_a && attempts.size.between?(4, 6),
            'The one-minute log lacked the retries or exceeded the jittered backoff limit')
      own_disconnect_cleanly(id).merge(kills: killed_pids.size, backoff_seconds: backoffs,
                                       attempts_in_sixty_seconds: attempts.size)
    ensure
      client.close if client && !client.closed?
    end
  end
end

def case_diag_06(scratch)
  id = 'DIAG-06'
  protection_guard(scratch, id) do
    protection_hold
    before = protection_request(id, 'anchor-0')
    check(before.fetch('block_rules').positive?, 'The test began without an active block rule')
    settings = cli_case_snapshot(scratch, 'held-before')
    rows = cli_json('checkup').fetch('result').fetch('items')
    protection = rows.select { |row| row['id'] == 'protection.rules' }
    check(protection_request(id, 'anchor-1') == before && lifecycle_status.fetch(:holding),
          'The anchor or holding state changed during checkup')
    observed = cli_case_snapshot_matches(settings, cli_case_snapshot(scratch, 'held-after'), bytes: true)
    observed = observed.merge(anchor_unchanged: true, protection_rows: protection)
    unless protection.size == 1 && protection.first.values_at('passed', 'informational', 'warning') == [true, false, false]
      raise VMFaults::Error.new('fail', 'The checkup did not confirm the active protection rules', observed)
    end
    observed
  end
end
