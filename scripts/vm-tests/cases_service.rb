# Guest-only. The signed uninstaller removes the active test lease along
# with the App. The detached runner outlives the uninstalled CLI.

public def case_uni_02(scratch)
  id = 'UNI-02'
  lifecycle_require_host(id)
  vm_fault_run(scratch, seconds: 300, offline: 35) do
    port = UDPSocket.open do |socket|
      socket.bind('127.0.0.1', 0)
      socket.addr[1]
    end
    # Uninstall removes these settings. On any error before uninstall the
    # enclosing run can still restore its saved snapshot.
    with_proxy_fixture(scratch, sites: ["full:#{HYSTERIA_TARGET}"], hysteria_port: port) do |fixture|
      vm_hysteria_server(scratch, port, fixture) do |log|
        vm_proxy_on
        vm_egress_enable(vm_egress_rule)
        address = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
        running = vm_hysteria_running(scratch, address, fixture.fetch('tls'))
        wait_until(10, 'The managed proxy engine did not authenticate before uninstall') do
          !vm_hysteria_connection_times(log).empty?
        end
        state = lifecycle_status
        check(state.values_at(:connection, :holding, :proxy_on, :proxy_running, :egress_on, :egress_active) ==
              ['disconnected', false, true, true, true, true], 'Proxy and exit protection were not both active')
        lifecycle_mark(id, 'ready')
        lifecycle_wait(id, 'uninstall-complete', 205)
        check(!File.exist?(APP), 'The signed uninstaller did not remove the guest App')
        # The signed uninstaller removes the App and the guard artifacts.
        # The host verifies both removals before accepting the case.
        { only_proxy_running: true, egress_on: true, egress_running: true,
          authenticated_hysteria_clients: running.fetch(:client_pids).size,
          fixture_https_exit: running.fetch(:https_exit) }
      end
    end
  end
end

def case_svc_07(scratch)
  id = 'SVC-07'
  lifecycle_require_host(id)
  vm_with_hysteria_fixture(scratch) do |fixture, address, log|
    rule = { name: 'VM service upgrade', rules: ['full:example.org'], countries: ['AQ'],
             enabled: true, when_unverified: 'block' }
    vm_egress_enable(rule)
    before = vm_hysteria_running(scratch, address, fixture.fetch('tls'))
    authenticated = vm_hysteria_connection_times(log).size
    check(lifecycle_status.values_at(:connection, :holding, :proxy_running, :egress_on, :egress_active) ==
          ['disconnected', false, true, true, true], 'Proxy and exit protection were not active before the upgrade')
    before[:protected_https] = lifecycle_assert_denied(scratch, PROBE_HOST)
    lifecycle_mark(id, 'ready', before)
    lifecycle_wait(id, 'updated', 160)
    wait_until(30, 'Proxy and exit protection did not resume together') do
      lifecycle_status.values_at(:connection, :holding, :proxy_running, :egress_on, :egress_active) ==
        ['disconnected', false, true, true, true]
    end
    fresh = address_after_rule_change(HYSTERIA_TARGET, synthetic: true)
    after = vm_hysteria_running(scratch, fresh, fixture.fetch('tls'))
    wait_until(10, 'The new managed proxy engine did not authenticate') do
      vm_hysteria_connection_times(log).size > authenticated
    end
    check((before.fetch(:client_pids) & after.fetch(:client_pids)).empty?,
          'The old Hysteria2 client survived the service upgrade')
    after[:protected_https] = lifecycle_assert_denied(scratch, PROBE_HOST)
    { before: before, after: after, egress_active: true, old_hysteria_client_gone: true }
  ensure
    # The fixture owns both settings. Leaving exit protection enabled
    # keeps the standalone network engine alive after the proxy is disabled.
    cli('egress', 'set', 'off') if Open3.capture3(CLI, 'version').last.success?
  end
end

# R2-10A/B/C (DESIGN §155): start connected on v0.7.33 with drop protection and
# egress protection on, swap to the candidate App while keeping the v0.7.33
# Helper active, exercise drop / disconnect / recover-network, then update the
# Helper and confirm automatic reconnection.
def case_mig_05(scratch)
  id = 'MIG-05'
  lifecycle_require_host(id)
  directory = own_tun_dir(id)
  baseline = own_tun_network
  observed = {}
  own_tun_gateway(directory) do |endpoint, options, probe_handshakes|
    begin
      own_tun_configure(scratch, endpoint, placeholder: true)
      cli('config', 'set', 'general.auto_connect_on_launch', 'on')
      own_tun_protect_and_wait_for_lookup(directory)
      cli('connect')
      tunnel_old = own_tun_connected(directory, connects: 1)
      own_tun_dns(directory, options)
      rule = vm_egress_fixture_rule('MIG-05 Egress', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS)
      vm_egress_set_rules(rule)
      cli('egress', 'set', 'on') unless vm_egress_status['on'] == true
      wait_until(20, 'Exit protection did not activate on v0.7.33') { vm_egress_status['active'] == true }
      observed[:v0733_tunnel] = tunnel_old
      lifecycle_mark(id, 'connected-old', { tunnel: tunnel_old })

      # Wait for host to swap the App bundle while keeping the v0.7.33 Helper running.
      lifecycle_wait(id, 'swapped-app', 120)
      mixed = cli_json('status')
      check(mixed.dig('helper', 'matches_bundle') == false,
            "Expected outdated v0.7.33 Helper during mixed checks (got: #{mixed.fetch('helper')})")
      check(mixed.dig('connection', 'state') == 'connected',
            "Connected tunnel was disturbed by candidate App takeover (R2-10B, state=#{mixed.dig('connection', 'state')}, holding=#{mixed.dig('drop_protection', 'holding')}, err=#{mixed['last_error']})")
      check(!mixed['last_error'].to_s.include?('恢复直连'), "Unexpected takeover error during mixed mode: #{mixed['last_error']}")
      own_tun_dns(directory, options)
      observed[:mixed_tunnel_dns_preserved] = true

      # 1) Drop while paired with v0.7.33 Helper: must report holding=true (R2-10A) and block probe.
      before_drop_connects = own_tun_events(directory, 'connected').size
      File.write(File.join(directory, 'reject-connect'), '')
      File.write(File.join(directory, 'drop-tunnel'), '')
      wait_until(12, 'Gateway did not drop the mixed-version tunnel') { !own_tun_events(directory, 'tunnel-dropped').empty? }
      File.unlink(File.join(directory, 'drop-tunnel'))
      cli('wait', '--until', 'holding', '--timeout', '50')
      drop_status = cli_json('status')
      check(drop_status.dig('drop_protection', 'holding') == true, 'R2-10A: holding must be true during drop on outdated Helper')
      probe_exit = protection_https(options.fetch('public_probe'), seconds: 3)
      check(protection_curl_is_blocked(probe_exit), 'Public HTTPS was not blocked during mixed-version drop')
      File.unlink(File.join(directory, 'reject-connect'))
      own_tun_connected(directory, connects: before_drop_connects + 1)
      observed[:mixed_drop_held_and_recovered] = true

      # 2) Disconnect while paired with v0.7.33 Helper: clean direct recovery.
      cli('disconnect')
      cli('wait', '--until', 'direct', '--timeout', '25')
      disc_status = cli_json('status')
      check(disc_status.dig('connection', 'state') == 'disconnected' && disc_status.dig('drop_protection', 'holding') == false,
            'Mixed-version disconnect did not clear state and hold')
      check(online?, 'Direct network was not reachable after mixed-version disconnect')
      observed[:mixed_disconnect_direct] = true

      # 3) Recover network while paired with v0.7.33 Helper.
      errors = File.join(scratch, 'recover-errors')
      recover_pid = Process.spawn(CLI, '--json', 'recover', out: File::NULL, err: errors)
      lifecycle_mark(id, 'recover-started')
      recover_status = nil
      wait_until(75, 'Mixed-version recover did not finish') do
        _, recover_status = Process.wait2(recover_pid, Process::WNOHANG)
        recover_status
      end
      check(recover_status.success?, "Mixed-version recover exited #{recover_status.exitstatus}: #{safe_error(File.read(errors))}")
      rec_status = cli_json('status')
      check(rec_status.dig('connection', 'state') == 'disconnected' && rec_status.dig('drop_protection', 'holding') == false,
            'Mixed-version recover left hold active')
      check(online?, 'Direct network was not reachable after mixed-version recover')
      observed[:mixed_recover_direct] = true

      # 4) Update Helper and verify candidate App automatically reconnects with drop protection,
      #    and exit protection (paused by recover per §94.3) re-enables cleanly on the new Helper.
      before_connects = own_tun_events(directory, 'connected').size
      lifecycle_mark(id, 'update-ready')
      lifecycle_wait(id, 'helper-updated', 150)
      tunnel_new = own_tun_connected(directory, connects: before_connects + 1)
      after = cli_json('status')
      check(after.dig('helper', 'matches_bundle') == true, 'Helper did not match candidate bundle after update')
      check(after.dig('drop_protection', 'on') == true, 'Drop protection did not stay on after Helper update')
      cli('egress', 'set', 'on') unless vm_egress_status['on'] == true
      wait_until(40, 'Exit protection did not reactivate after Helper update') { vm_egress_status['active'] == true }
      observed.merge!(reconnected_after_update: true, candidate_tunnel: tunnel_new, egress_active_after_update: true)
    rescue StandardError
      observed.merge!(own_tun_failure_evidence(directory, probe_handshakes))
      raise
    ensure
      File.unlink(File.join(directory, 'reject-connect')) if File.exist?(File.join(directory, 'reject-connect'))
      File.unlink(File.join(directory, 'drop-tunnel')) if File.exist?(File.join(directory, 'drop-tunnel'))
      if Open3.capture3(CLI, 'version').last.success?
        cli('egress', 'set', 'off') rescue nil
        cli('disconnect') rescue nil
        cli('wait', '--until', 'direct', '--timeout', '20') rescue nil
      end
    end
  end
  wait_until(15, 'Routes and DNS did not return to direct baseline after MIG-05') do
    own_tun_network == baseline && online?
  end
  observed
end

def mig_summarize_timeline(samples)
  spans = []
  samples.each do |sample|
    phase = sample.fetch(:phase)
    t = sample.fetch(:t)
    if spans.empty? || spans.last[:phase] != phase
      spans << { phase: phase, from_s: t, to_s: t, samples: 1 }
    else
      spans.last[:to_s] = t
      spans.last[:samples] += 1
    end
  end
  spans.each_with_index do |span, idx|
    next_start = idx + 1 < spans.size ? spans[idx + 1][:from_s] : span[:to_s]
    span[:duration_s] = [0.0, (next_start - span[:from_s]).round(2)].max
  end
  totals = Hash.new(0.0)
  spans.each { |span| totals[span[:phase]] = (totals[span[:phase]] + span[:duration_s]).round(2) }
  { spans: spans, totals_s: totals, sample_count: samples.size }
end

# Normal cert-relay upgrade from v0.7.33 via install.sh (DESIGN §155):
# connected with client certificate + drop protection + egress protection ->
# install.sh quits old App, replaces bundle, opens candidate -> approve one
# Helper update -> auto-reconnect with 1 login, both protections active, and
# full network phase timeline from quit to reconnect.
def case_mig_06(scratch)
  id = 'MIG-06'
  lifecycle_require_host(id)
  directory = own_tun_dir(id)
  baseline = own_tun_network
  observed = {}
  own_tun_gateway(directory) do |endpoint, options, probe_handshakes|
    stop_sampler = false
    samples = []
    sampler = nil
    begin
      own_tun_configure(scratch, endpoint)
      cli('config', 'set', 'general.auto_connect_on_launch', 'on')
      cli('connect')
      tunnel_old = own_tun_connected(directory, connects: 1)
      own_tun_dns(directory, options)
      cli('drop-protection', 'on')
      wait_until(10, 'Drop protection did not turn on on v0.7.33') do
        cli_json('status').dig('drop_protection', 'on') == true
      end
      rule = vm_egress_fixture_rule('MIG-06 Egress', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS)
      vm_egress_set_rules(rule)
      cli('egress', 'set', 'on') unless vm_egress_status['on'] == true
      wait_until(20, 'Exit protection did not activate on v0.7.33') { vm_egress_status['active'] == true }
      before_logins = own_tun_events(directory, 'login-complete').size
      before_connects = own_tun_events(directory, 'connected').size
      relay_log = File.expand_path('~/Library/Logs/AlwaysConnect/relay.log')
      relay_offset = File.file?(relay_log) ? File.size(relay_log) : 0
      observed[:v0733_tunnel] = tunnel_old
      observed[:logins_before_upgrade] = before_logins

      probe_addr = options.fetch('public_probe')
      started_at = lifecycle_now
      sampler = Thread.new do
        until stop_sampler
          t = (lifecycle_now - started_at).round(2)
          utun = (own_tun_interface rescue nil)
          route_if = (own_tun_route.last rescue nil)
          https_exit = (protection_https(probe_addr, seconds: 1) rescue -1)
          st = (cli_json('status') rescue nil)
          phase = if utun && route_if == utun
                    'tunnel'
                  elsif protection_curl_is_blocked(https_exit)
                    'blocked'
                  else
                    'direct'
                  end
          samples << {
            t: t, phase: phase, utun: utun, https_exit: https_exit,
            app_state: st&.dig('connection', 'state'),
            holding: st&.dig('drop_protection', 'holding'),
            helper_matches: st&.dig('helper', 'matches_bundle'),
          }
          sleep 0.35
        end
      end

      lifecycle_mark(id, 'connected-old', { tunnel: tunnel_old })
      lifecycle_wait(id, 'helper-updated', 240)
      cli('wait', '--until', 'connected', '--timeout', '120')
      tunnel_new = own_tun_connected(directory, connects: before_connects + 1)
      own_tun_dns(directory, options)
      wait_until(30, 'Exit protection did not stay active after normal install.sh upgrade') do
        st = vm_egress_status
        st['on'] == true && st['active'] == true
      end
      stop_sampler = true
      sampler&.join(5)

      after = cli_json('status')
      after_logins = own_tun_events(directory, 'login-complete').size
      logins_delta = after_logins - before_logins
      steps = File.file?(relay_log) ? File.open(relay_log, 'rb') { |f| f.seek(relay_offset); f.read.to_s.force_encoding('UTF-8').scrub } : ''
      asked = steps.scan('login: asking the service to start the engine').size
      refused = steps.scan(/login: step failed: .*/)
      check(after.dig('helper', 'matches_bundle') == true, 'Helper did not match candidate bundle after install.sh upgrade')
      check(after.dig('drop_protection', 'on') == true, 'Drop protection did not remain on after install.sh upgrade')
      check(logins_delta == 1, "Expected exactly 1 gateway login after normal upgrade, got #{logins_delta}")
      check(asked == 1 && refused.empty?, "Expected 1 engine start without login failure after upgrade (asked=#{asked}, refused=#{refused.first})")
      timeline = mig_summarize_timeline(samples)
      observed.merge!(
        reconnected_after_upgrade: true,
        candidate_tunnel: tunnel_new,
        logins_after_upgrade: after_logins,
        logins_delta: logins_delta,
        relay_engine_starts: asked,
        drop_protection_on: true,
        egress_active_after_upgrade: true,
        network_timeline: timeline,
      )
    rescue StandardError
      stop_sampler = true
      sampler&.join(3)
      observed[:network_timeline] = mig_summarize_timeline(samples) unless samples.empty?
      observed.merge!(own_tun_failure_evidence(directory, probe_handshakes))
      raise
    ensure
      stop_sampler = true
      sampler&.join(3)
      if Open3.capture3(CLI, 'version').last.success?
        cli('egress', 'set', 'off') rescue nil
        cli('disconnect') rescue nil
        cli('wait', '--until', 'direct', '--timeout', '20') rescue nil
      end
    end
  end
  wait_until(15, 'Routes and DNS did not return to direct baseline after MIG-06') do
    own_tun_network == baseline && online?
  end
  observed
end

# Abnormal cert-relay upgrade from v0.7.33 (DESIGN §155):
# old App with live CertificateRelay is replaced directly while v0.7.33 Helper
# stays running -> network remains blocked, CLI & panel truthfully show holding
# + outdated Helper update prompt, disconnect & recover both restore direct, and
# updating Helper automatically reconnects with client certificate + protections.
def case_mig_07(scratch)
  id = 'MIG-07'
  lifecycle_require_host(id)
  directory = own_tun_dir(id)
  baseline = own_tun_network
  observed = {}
  own_tun_gateway(directory) do |endpoint, options, probe_handshakes|
    begin
      own_tun_configure(scratch, endpoint)
      cli('config', 'set', 'general.auto_connect_on_launch', 'on')
      cli('connect')
      tunnel_old = own_tun_connected(directory, connects: 1)
      own_tun_dns(directory, options)
      cli('drop-protection', 'on')
      wait_until(10, 'Drop protection did not turn on on v0.7.33') do
        cli_json('status').dig('drop_protection', 'on') == true
      end
      rule = vm_egress_fixture_rule('MIG-07 Egress', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS)
      vm_egress_set_rules(rule)
      cli('egress', 'set', 'on') unless vm_egress_status['on'] == true
      wait_until(20, 'Exit protection did not activate on v0.7.33') { vm_egress_status['active'] == true }
      observed[:v0733_tunnel] = tunnel_old
      lifecycle_mark(id, 'connected-old', { tunnel: tunnel_old })

      # Host replaces App directly (killing old CertificateRelay) while keeping v0.7.33 Helper,
      # verifies panel OCR, then signals swapped-app.
      lifecycle_wait(id, 'swapped-app', 180)
      mixed = cli_json('status')
      check(mixed.dig('helper', 'installed') == true && mixed.dig('helper', 'matches_bundle') == false,
            "Expected outdated v0.7.33 Helper during abnormal upgrade (got: #{mixed.fetch('helper')})")
      check(mixed.dig('connection', 'state') == 'reconnecting',
            "Expected reconnecting state after old cert relay died (got: #{mixed.dig('connection', 'state')})")
      check(mixed.dig('drop_protection', 'on') == true && mixed.dig('drop_protection', 'holding') == true,
            "Expected drop protection holding=true after abnormal cert-relay App swap (got: #{mixed.fetch('drop_protection')})")
      err = mixed['last_error'].to_s
      check(err.include?('后台服务') && err.include?('更新'),
            "CLI status did not prompt to update outdated Helper (last_error=#{err.inspect})")
      check(!err.include?('尚未确认'),
            "CLI status showed contradictory unconfirmed-hold error while blocked (last_error=#{err.inspect})")
      probe_exit = protection_https(options.fetch('public_probe'), seconds: 3)
      check(protection_curl_is_blocked(probe_exit), 'Public HTTPS was not blocked after abnormal cert-relay App swap')
      observed[:abnormal_mixed_status] = {
        state: mixed.dig('connection', 'state'),
        holding: mixed.dig('drop_protection', 'holding'),
        helper_matches: mixed.dig('helper', 'matches_bundle'),
        last_error: err,
        https_exit: probe_exit,
      }

      # 1) Disconnect works while paired with v0.7.33 Helper.
      cli('disconnect')
      cli('wait', '--until', 'direct', '--timeout', '25')
      disc = cli_json('status')
      check(disc.dig('connection', 'state') == 'disconnected' && disc.dig('drop_protection', 'holding') == false,
            'Abnormal-upgrade disconnect did not clear state and hold')
      check(online?, 'Direct network was not reachable after abnormal-upgrade disconnect')
      observed[:mixed_disconnect_direct] = true

      # 2) Recover network works while paired with v0.7.33 Helper.
      errors = File.join(scratch, 'recover-errors')
      recover_pid = Process.spawn(CLI, '--json', 'recover', out: File::NULL, err: errors)
      lifecycle_mark(id, 'recover-started')
      recover_status = nil
      wait_until(75, 'Abnormal-upgrade recover did not finish') do
        _, recover_status = Process.wait2(recover_pid, Process::WNOHANG)
        recover_status
      end
      check(recover_status.success?, "Abnormal-upgrade recover exited #{recover_status.exitstatus}: #{safe_error(File.read(errors))}")
      rec = cli_json('status')
      check(rec.dig('connection', 'state') == 'disconnected' && rec.dig('drop_protection', 'holding') == false,
            'Abnormal-upgrade recover left hold active')
      check(online?, 'Direct network was not reachable after abnormal-upgrade recover')
      observed[:mixed_recover_direct] = true

      # 3) Update Helper and confirm candidate App automatically reconnects with client certificate.
      before_connects = own_tun_events(directory, 'connected').size
      lifecycle_mark(id, 'update-ready')
      lifecycle_wait(id, 'helper-updated', 150)
      cli('wait', '--until', 'connected', '--timeout', '120')
      tunnel_new = own_tun_connected(directory, connects: before_connects + 1)
      own_tun_dns(directory, options)
      after = cli_json('status')
      check(after.dig('helper', 'matches_bundle') == true, 'Helper did not match candidate bundle after update')
      check(after.dig('drop_protection', 'on') == true, 'Drop protection did not stay on after Helper update')
      cli('egress', 'set', 'on') unless vm_egress_status['on'] == true
      wait_until(40, 'Exit protection did not reactivate after Helper update') { vm_egress_status['active'] == true }
      observed.merge!(reconnected_after_update: true, candidate_tunnel: tunnel_new, egress_active_after_update: true)
    rescue StandardError
      observed.merge!(own_tun_failure_evidence(directory, probe_handshakes))
      raise
    ensure
      if Open3.capture3(CLI, 'version').last.success?
        cli('egress', 'set', 'off') rescue nil
        cli('disconnect') rescue nil
        cli('wait', '--until', 'direct', '--timeout', '20') rescue nil
      end
    end
  end
  wait_until(15, 'Routes and DNS did not return to direct baseline after MIG-07') do
    own_tun_network == baseline && online?
  end
  observed
end
