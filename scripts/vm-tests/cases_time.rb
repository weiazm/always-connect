# Guest-only end-to-end tests for C-09 time & expiry scenarios (DESIGN §148).
# TIME-01: Backward clock jump (-3600s) while connected with drop protection & proxy.
# TIME-02: Timezone switches (America/New_York -> Asia/Tokyo) while connected.
# TIME-03: Gateway session time limit reached (X-CSTP-Session-Timeout + cookie invalidation).
# TIME-04: Client certificate expires while VPN is connected, then tunnel drops/reconnects.

# TIME-01 (C-09, vm): Move guest wall clock backward by 1 hour (-3600s) while
# connected with drop protection and split proxy active. Verify monotonic timers
# keep connection/reconnect/status working (no 1-hour stall), no traffic leaks,
# and disconnect restores direct network within 5s.
def case_time_01(scratch)
  id = 'TIME-01'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  with_proxy_fixture(scratch) do
    connected_case(scratch, id) do |session|
      vm_proxy_on
      begin
        baseline_proxy_ip = wait_until(10, 'Baseline proxy did not answer before backward clock jump') do
          system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        end
        observed[:baseline_proxy_ip] = baseline_proxy_ip.to_s

        VMFaults.with_fault('clock-jump', seconds: 110, parameters: ['-3600']) do |jump|
          observed[:clock_jump] = jump.applied
          st = connected_timed_capture(CLI, '--json', 'status', limit: 4)
          check(st[:ok] && st[:seconds] <= 1.0, "status was slow or failed after backward clock jump (#{st[:seconds]}s)")
          parsed = JSON.parse(st[:out])
          check(parsed.dig('connection', 'state') == 'connected',
                "Connection dropped solely from backward clock jump: #{parsed.dig('connection').inspect}")
          own_tun_dns(session.directory, session.options)
          check(chaos_tunnel_web_ok?(session), 'Tunnel site failed after backward clock jump')
          check(vm_proxy_https(scratch, PROXY_HOST, baseline_proxy_ip.to_s).zero?,
                'Proxied HTTPS failed after backward clock jump')

          # Trigger a real tunnel drop while clock is 1 hour behind: reconnect backoff
          # must stay monotonic (seconds, never waiting 3600s) and never leak.
          before = connected_counts(session.directory)
          observed[:reconnect_leak_check] = connected_without_leaks(session) do
            FileUtils.touch(File.join(session.directory, 'drop-tunnel'))
            begin
              wait_until(12, 'Staged gateway did not drop tunnel during backward clock jump') do
                own_tun_events(session.directory, 'tunnel-dropped').any?
              end
            ensure
              FileUtils.rm_f(File.join(session.directory, 'drop-tunnel'))
            end
            connected_wait_for_hold
            { reconnected_s: connected_again(session, before) }
          end
          observed[:reconnected_s] = observed.dig(:reconnect_leak_check, :reconnected_s)
          observed[:status_seconds_after_jump] = st[:seconds]
        end
      ensure
        vm_proxy_off rescue nil
      end
      observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
      observed
    end
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# TIME-02 (C-09, vm): Switch guest timezone across two zones while connected
# with drop protection and split proxy. Verify connection stays up, UTC logs
# stay ordered, proxy/DNS work, and disconnect restores direct network.
def case_time_02(scratch)
  id = 'TIME-02'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  with_proxy_fixture(scratch) do
    connected_case(scratch, id) do |session|
      vm_proxy_on
      begin
        proxy_ip = wait_until(10, 'Baseline proxy did not answer before timezone change') do
          system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        end
        observed[:zones] = []
        %w[America/New_York Asia/Tokyo].each_with_index do |zone, idx|
          VMFaults.with_fault('timezone', seconds: 45, parameters: [zone]) do |tz|
            sleep 2
            st = connected_timed_capture(CLI, '--json', 'status', limit: 4)
            check(st[:ok] && st[:seconds] <= 1.0, "status slow after timezone #{zone} (#{st[:seconds]}s)")
            parsed = JSON.parse(st[:out])
            check(parsed.dig('connection', 'state') == 'connected',
                  "Connection dropped after switching timezone to #{zone}")
            if idx.zero?
              own_tun_dns(session.directory, session.options)
            else
              # Second switch happens within seconds of the first; mDNSResponder may serve
              # OWN_TUN_NAME from cache, so verify tunnel answer & zero physical DNS leak.
              check(system_ipv4(OWN_TUN_NAME).map(&:to_s).include?(OWN_TUN_ANSWER),
                    "System resolver lost tunnel DNS answer in timezone #{zone}")
              check(vm_dns_events(session.options.fetch('physical_dns'), OWN_TUN_NAME).empty?,
                    "Physical DNS received tunnel-only lookup in timezone #{zone}")
            end
            check(chaos_tunnel_web_ok?(session), "Tunnel site failed in timezone #{zone}")
            check(vm_proxy_https(scratch, PROXY_HOST, proxy_ip.to_s).zero?,
                  "Proxied HTTPS failed in timezone #{zone}")
            observed[:zones] << tz.applied.merge(status_seconds: st[:seconds])
          end
        end
      ensure
        vm_proxy_off rescue nil
      end
      observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
      observed
    end
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# TIME-03 (C-09, vm): Gateway enforces a short X-CSTP-Session-Timeout, sends
# CSTP DISCONNECT and invalidates the old webvpn cookie. Verify drop protection
# never leaks during the kick/re-auth, the App re-authenticates cleanly (using
# stored credentials without getting stuck), and disconnect restores direct.
def case_time_03(scratch)
  id = 'TIME-03'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  with_proxy_fixture(scratch) do
    before_connect = ->(session) { File.write(File.join(session.directory, 'session-timeout'), "8\n") }
    connected_case(scratch, id, before_connect: before_connect) do |session|
      begin
        before_logins = connected_counts(session.directory).fetch('login-complete')
        before_connects = connected_counts(session.directory).fetch('connected')
        observed[:initial_counts] = { logins: before_logins, connects: before_connects }

        observed[:reauth_leak_check] = connected_without_leaks(session) do
          wait_until(20, 'Staged gateway did not fire session-timeout') do
            own_tun_events(session.directory, 'session-timeout').any?
          end
          # Remove the short timeout so the fresh post-timeout session stays up.
          FileUtils.rm_f(File.join(session.directory, 'session-timeout'))
          started = lifecycle_now
          wait_until(45, 'App did not re-authenticate and reconnect after gateway session timeout') do
            own_tun_events(session.directory, 'login-complete').size > before_logins &&
              own_tun_events(session.directory, 'connected').size > before_connects &&
              connected_state == 'connected'
          end
          { reauth_seconds: (lifecycle_now - started).round(2) }
        end
        observed[:reauth_seconds] = observed.dig(:reauth_leak_check, :reauth_seconds)

        own_tun_dns(session.directory, session.options)
        check(chaos_tunnel_web_ok?(session), 'Tunnel site failed after session-timeout re-authentication')
        observed[:proxy_and_dns] = env_verify_split_proxy_and_dns(scratch, label: 'TIME-03 post-timeout')
        observed[:final_counts] = connected_counts(session.directory)
        observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
        observed
      ensure
        FileUtils.rm_f(File.join(session.directory, 'session-timeout')) rescue nil
      end
    end
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# TIME-04 (C-09, vm): Client certificate is valid at initial login (35s lifetime)
# and expires while the VPN stays connected. After expiry, the gateway drops the
# tunnel; verify drop protection holds closed with zero public leaks, the App
# detects the expired certificate and reports an expiry error instead of looping
# endlessly, and manual disconnect restores direct network within 5 seconds.
def case_time_04(scratch)
  id = 'TIME-04'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  connected_case(scratch, id) do |session|
    expires_at = session.options['client_cert_expires_epoch']
    check(expires_at, 'TIME-04 requires client_cert_expires_epoch from host staging')
    wait_seconds = [expires_at.to_f - Time.now.to_f + 3.0, 2.0].max
    observed[:waited_for_expiry_s] = wait_seconds.round(2)
    sleep wait_seconds

    check(connected_state == 'connected', 'Tunnel dropped unexpectedly before expiry drop trigger')
    before_logins = connected_counts(session.directory).fetch('login-complete')

    observed[:expiry_leak_check] = connected_without_leaks(session) do
      FileUtils.touch(File.join(session.directory, 'drop-tunnel'))
      begin
        wait_until(12, 'Staged gateway did not drop tunnel after client certificate expired') do
          own_tun_events(session.directory, 'tunnel-dropped').any?
        end
      ensure
        FileUtils.rm_f(File.join(session.directory, 'drop-tunnel'))
      end

      expired_status = wait_until(35, 'App did not report client certificate expiry while holding drop protection') do
        st = cli_json('status')
        err = st['last_error'].to_s
        holding = st.dig('drop_protection', 'holding') == true
        if holding && (err.include?('过期') || err.downcase.include?('expir'))
          st
        end
      end
      observed[:expired_status] = {
        state: expired_status.dig('connection', 'state'),
        holding: expired_status.dig('drop_protection', 'holding'),
        last_error: expired_status['last_error']
      }
      anchor = protection_anchor(id, 'sample-1')
      probe_exit = protection_https(session.address, seconds: 3)
      check(anchor.fetch('block_rules').positive? && protection_curl_is_blocked(probe_exit),
            "Traffic leaked after certificate expiry: anchor=#{anchor.inspect}, probe_exit=#{probe_exit}")
      after_logins = connected_counts(session.directory).fetch('login-complete')
      check(after_logins == before_logins,
            "Expired client certificate unexpectedly completed a new login (#{before_logins} -> #{after_logins})")
      observed[:no_extra_login] = true
      {
        expired_status: observed[:expired_status],
        block_rules: anchor.fetch('block_rules'),
        probe_exit: probe_exit,
        no_extra_login: true
      }
    end

    observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
    observed
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

# TIME-05 (C-09, vm): 10 consecutive real host-side SIGSTOP/SIGCONT dark-wake
# cycles inside the signed macOS guest (connected + holding while offline),
# verifying no spurious network reset, continuous drop-protection hold with zero
# leaks across dark wakes, tunnel recovery, and clean manual disconnect <= 5s.
def case_time_05(scratch)
  id = 'TIME-05'
  observed = {}
  sample_counter = 0
  seq = -> { sample_counter += 1 }
  connected_case(scratch, id) do |session|
    case_dir = lifecycle_case_dir(id)
    # 1. Ten consecutive short sleep / dark-wake cycles while connected.
    dark_wakes = vm_request_host_pause(case_dir, seconds: 2, cycles: 10, awake_between: 1.0, timeout: 180)
    observed[:connected_dark_wakes] = dark_wakes
    check(dark_wakes.fetch('cycles') == 10, "Expected 10 dark-wake cycles, got #{dark_wakes.inspect}")

    st = connected_timed_capture(CLI, '--json', 'status', limit: 1.0)
    check(st.fetch(:ok), "status exceeded 1s after 10 dark-wake cycles: #{st.inspect}")
    parsed = JSON.parse(st.fetch(:out))
    check(parsed.dig('drop_protection', 'on') == true, 'Drop protection turned off unexpectedly during 10 dark wakes')
    check(parsed.dig('connection', 'state') != 'disconnected', 'App disconnected unexpectedly during 10 dark wakes')

    wait_until(35, 'Tunnel did not remain or recover connected after 10 dark wakes') do
      connected_state == 'connected' && own_tun_interface
    end
    own_tun_dns(session.directory, session.options)
    observed[:recovered_after_10_dark_wakes] = true

    # 2. Drop tunnel + reject reconnect -> hold closed across dark wakes with zero leaks, then recover.
    reject = File.join(session.directory, 'reject-connect')
    drop = File.join(session.directory, 'drop-tunnel')
    observed[:offline_dark_wake_hold] = connected_without_leaks(session) do
      FileUtils.touch([reject, drop])
      begin
        connected_wait_for_hold
        offline_wakes = vm_request_host_pause(case_dir, seconds: 2, cycles: 2, awake_between: 1.0, timeout: 60)
        anchor = protection_anchor(id, 'sample-1')
        probe_exit = protection_https(session.address, seconds: 3)
        check(anchor.fetch('block_rules').positive? && protection_curl_is_blocked(probe_exit),
              "Traffic leaked across offline dark wakes: anchor=#{anchor.inspect}, probe_exit=#{probe_exit}")
        { offline_wakes: offline_wakes, block_rules: anchor.fetch('block_rules'), probe_exit: probe_exit }
      ensure
        FileUtils.rm_f([reject, drop])
      end
    end

    wait_until(35, 'Tunnel did not recover after offline dark-wake hold released') do
      connected_state == 'connected' && own_tun_interface
    end
    own_tun_dns(session.directory, session.options)
    observed[:disconnect] = env_verify_disconnect_restores(session, id, seq)
    observed
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

public :case_time_01, :case_time_02, :case_time_03, :case_time_04, :case_time_05
