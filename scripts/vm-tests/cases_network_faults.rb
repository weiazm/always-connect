# These cases run detached so the orchestration survives a lost SSH link.

def case_drop_06(scratch)
  id = 'DROP-06'
  protection_guard(scratch, id, seconds: 155) do |address|
    protection_hold
    protection_block_rules(id, 'held-0')
    gateway = protection_capture_start(id)
    protection_ping(gateway)
    protection_with_active_probes(address) do
      restored = VMFaults.with_fault('no-address', seconds: 20) do |fault|
        check(fault.applied.fetch('ipv4_present') == false, 'The NAT interface did not lose its address')
        check(lifecycle_status.fetch(:holding), 'Holding ended while the guest had no address')
        fault.wait
      end
      check(restored.values_at('trigger', 'same_default_route', 'ipv4_present') == ['deadline', true, true],
            'The guest did not regain the address and original route at the fault deadline')
      check(lifecycle_status.fetch(:holding), 'Holding ended after the guest address returned')
      protection_block_rules(id, 'after-0')
      protection_ping(gateway)
      check(protection_curl_is_blocked(protection_https(address)), 'Public HTTPS escaped after address renewal')
      lifecycle_mark(id, 'capture-stop.request')
      capture = protection_capture_result(id, seconds: 10)
      check(capture.fetch('duration_seconds') >= 20 && capture.fetch('gateway_ping_packets') >= 2 &&
            capture.fetch('dhcp_client_packets').positive?, 'Packet capture did not span address loss and DHCP recovery')
      { restored: restored, holding_after_address_recovery: true, capture: capture }
    end
  end
end

def case_drop_07(scratch)
  id = 'DROP-07'
  server = '192.0.2.53'
  protection_guard(scratch, id) do
    protection_hold
    protection_block_rules(id, 'held-0')
    gateway = protection_capture_start(id)
    protection_ping(gateway)
    VMFaults.with_fault('dns-servers', seconds: 20, parameters: [server]) do |fault|
      check(fault.applied.fetch('injected_value_present'), 'The new DNS server was not installed')
      result = protection_no_dns(server)
      protection_ping(gateway)
      lifecycle_mark(id, 'capture-stop.request')
      capture = protection_capture_result(id, seconds: 10)
      check(capture.fetch('new_dns_packets').zero? && capture.fetch('gateway_ping_packets') >= 2,
            'The DNS capture did not prove zero outbound queries with both traffic controls')
      check(lifecycle_status.fetch(:holding), 'Holding ended during the DNS query')
      { capture: capture, dns_query_exit: result, fault: fault.applied, restored: fault.restore }
    end
  end
end

def case_fb_06(_scratch)
  id = 'FB-06'
  lifecycle_require_host(id)
  protection_message(id, 'observer')
  # run adds the five-second offline grace to the command timeout.
  fallback_abandon(File.join(lifecycle_case_dir(id), 'fallback-child'), '55')
  lifecycle_mark(id, 'fallback-abandoned')
  link = protection_message(id, 'fallback-link', seconds: 125)
  check(link.fetch('address_restored'), 'The guest did not recover its original network')
  # The host checks the fallback's own TLS target and log after the lease
  # settles. These checks still run if the recovery stops the menu bar App.
  link
end

def case_egr_14(scratch)
  observation = nil
  receipt = vm_fault_run(scratch, seconds: 150, offline: 45) do |finish|
    smoke_with_only_proxy(scratch, protect: true) do |address|
      resolve = ['--resolve', "#{PROXY_HOST}:443:#{address}"]
      smoke_proxy_request(scratch, *resolve)
      initial = vm_egress_path(state: 'ok', country: SMOKE_TRACE_COUNTRY)
      restored = VMFaults.with_fault('link-down', seconds: 15) do |fault|
        check(fault.applied.values_at('interface_up', 'physical_default_present') == [false, false],
              'The guest physical path stayed available')
        fault.wait
      end
      check(restored.values_at('trigger', 'same_default_route', 'ipv4_present') == ['deadline', true, true],
            'The 15-second link fault did not restore the guest network')

      started = lifecycle_now
      cli_json('egress', 'status')
      previous = smoke_origin_events(scratch, 'business').size
      body, _, request = proxy_curl(scratch, '--ipv4', *resolve, '--max-time', '7')
      status = wait_until(30 - (lifecycle_now - started), 'Exit protection stayed in verification') do
        result = cli_json('egress', 'status').fetch('result')
        path = result.fetch('paths').find { |row| row.values_at('rule', 'name') == initial.values_at('rule', 'name') }
        result if result.values_at('on', 'active') == [true, true] && path && %w[ok blocked].include?(path['state'])
      end
      elapsed = lifecycle_now - started
      check(elapsed <= 30, 'Exit policy and HTTPS did not settle within 30 seconds')
      path = status.fetch('paths').find { |row| row.values_at('rule', 'name') == initial.values_at('rule', 'name') }
      delivered = smoke_origin_events(scratch, 'business').size - previous
      expected = if path.fetch('state') == 'ok'
                   request.success? && body.strip == PROXY_ORIGIN && delivered.positive?
                 else
                   [35, 52, 55, 56].include?(request.exitstatus) && delivered.zero? &&
                     status.fetch('alerts').any? { |row| row['rule'] == initial.fetch('rule') }
                 end
      check(expected, 'HTTPS and the exit protection rule state disagreed after link recovery')

      # Second phase: switch to the second router while changing the origin exit
      # country so the stale local-network exit decision is invalidated and rechecked.
      router_phase = {}
      VMFaults.with_fault('router-switch', seconds: 50) do |fault|
        router_phase[:applied] = fault.applied
        vm_egress_set_trace(scratch, 'JP')
        begin
          recheck_started = lifecycle_now
          before_blocked = smoke_origin_events(scratch, 'business').size
          _, _, blocked_req = proxy_curl(scratch, '--ipv4', *resolve, '--max-time', '7')
          blocked_status = wait_until(30, 'Exit protection did not settle after router switch') do
            result = cli_json('egress', 'status').fetch('result')
            row = result.fetch('paths').find { |item| item.values_at('rule', 'name') == initial.values_at('rule', 'name') }
            result if result.values_at('on', 'active') == [true, true] && row && %w[ok blocked].include?(row['state'])
          end
          blocked_path = blocked_status.fetch('paths').find { |item| item.values_at('rule', 'name') == initial.values_at('rule', 'name') }
          # Force a fresh recheck if cached decision predated the country flip.
          if blocked_path.fetch('state') == 'ok'
            cli('egress', 'recheck', initial.fetch('rule').to_s)
            blocked_status = wait_until(20, 'Exit protection did not detect the new country after router switch') do
              result = cli_json('egress', 'status').fetch('result')
              row = result.fetch('paths').find { |item| item.values_at('rule', 'name') == initial.values_at('rule', 'name') }
              result if row && row['state'] == 'blocked'
            end
            blocked_path = blocked_status.fetch('paths').find { |item| item.values_at('rule', 'name') == initial.values_at('rule', 'name') }
            before_blocked = smoke_origin_events(scratch, 'business').size
            _, _, blocked_req = proxy_curl(scratch, '--ipv4', *resolve, '--max-time', '7')
          end
          delivered_blocked = smoke_origin_events(scratch, 'business').size - before_blocked
          check(blocked_path.fetch('state') == 'blocked' && !blocked_req.success? && delivered_blocked.zero?,
                'Exit protection did not block traffic when exit country changed on the second router')
          router_phase.merge!(blocked_state: blocked_path, blocked_curl_exit: blocked_req.exitstatus,
                              blocked_business_requests: delivered_blocked,
                              seconds_to_settle: (lifecycle_now - recheck_started).round(3))
        ensure
          vm_egress_set_trace(scratch, SMOKE_TRACE_COUNTRY)
        end
        router_phase[:restored] = fault.restore
      end
      cli('egress', 'recheck', initial.fetch('rule').to_s)
      recovered = wait_until(25, 'Exit protection did not return to ok after restoring router and country') do
        result = cli_json('egress', 'status').fetch('result')
        row = result.fetch('paths').find { |item| item.values_at('rule', 'name') == initial.values_at('rule', 'name') }
        row if row && row['state'] == 'ok'
      end
      observation = { initial: initial, restored: restored, final: path, request_exit: request.exitstatus,
                      business_requests: delivered, seconds_after_restore: elapsed.round(3),
                      router_switch: router_phase, recovered_after_switch: recovered }
    end
    finish.call
  end
  observation.merge(guarded_run_exit: receipt.fetch(:exit))
end

def offline_app_cpu_seconds
  pid = protection_app_pid
  check(pid, 'The App disappeared while reconnecting')
  duration = command('/bin/ps', '-p', pid.to_s, '-o', 'time=').strip
  match = duration.match(/\A(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)\z/)
  check(match, 'Could not read the App process CPU time')
  [pid, match[1].to_i * 3600 + match[2].to_i * 60 + match[3].to_f]
end

def offline_fault_time(fault, step)
  event = File.foreach(VMFaults::LOG).map { |line| JSON.parse(line) }
              .find { |row| row.values_at('id', 'step', 'status') == [fault.fetch('fault_id'), step, 'ok'] }
  check(event, "Missing verified #{step} timestamp")
  Time.iso8601(event.fetch('timestamp'))
end

def case_off_01(scratch)
  id = 'OFF-01'
  protection_guard(scratch, id, seconds: 155) do
    own_unreachable_gateway do |target|
      own_set_gateway(target)
      baseline = own_helper_log
      asked_at = Time.now.utc
      cli('connect')
      # With drop protection off the App first looks for a redirect (DESIGN §128).
      # A refused endpoint ends that look immediately (DESIGN §137).
      attempts_before_fault = begin
        wait_until(16, 'The unreachable endpoint did not start retrying') do
          attempts = own_new_log(baseline).grep(/spawning openconnect \(attempt /)
          attempts if attempts.size >= 2
        end
      rescue StandardError => error
        relay = File.readlines(File.expand_path('~/Library/Logs/AlwaysConnect/relay.log')).last(25)
        raise VMFaults::Error.new('fail', safe_error(error.message),
                                  { service_log: own_new_log(baseline).last(60), relay_log: relay, status: cli_json('status') })
      end
      started_after = attempts_before_fault.first(2).map { |line| (Time.iso8601(line[/\A\S+/]) - asked_at).round(1) }
      initial_pid, cpu_before = offline_app_cpu_seconds
      resumed = nil
      fault_evidence = VMFaults.with_fault('link-down', seconds: 60) do |fault|
        applied = fault.applied
        check(applied.values_at('interface_up', 'physical_uplink_up', 'physical_default_present') == [false, false, false],
              'A physical uplink was still usable')
        applied_at = offline_fault_time(applied, 'apply:interface-down')
        restored = fault.wait
        check(restored.values_at('trigger', 'same_default_route', 'ipv4_present') == ['deadline', true, true],
              'The guest physical path did not return after the full outage')
        # Use the worker's readback timestamp so rollback command latency is
        # included in the ten-second recovery budget.
        recovered_at = offline_fault_time(applied, 'rollback')
        link_up = offline_fault_time(applied, 'undo:interface-up')
        final_pid, cpu_after = offline_app_cpu_seconds
        check(initial_pid == final_pid && cpu_after >= cpu_before, 'The sampled App process changed during the fault')
        duration = link_up - applied_at
        check(duration >= 59.5, 'The guest did not stay offline for the full 60-second injection')
        cpu_percent = (cpu_after - cpu_before) / duration * 100
        check(cpu_percent < 1.0, "The App used #{cpu_percent.round(3)}% CPU during the outage")

        resumed = wait_until(10 - (Time.now - recovered_at), 'No new attempt within 10 seconds of physical recovery') do
          attempts = own_new_log(baseline).grep(/spawning openconnect \(attempt /)
          check(attempts.take(attempts_before_fault.size) == attempts_before_fault,
                'The attempt log changed across the confirmed offline window')
          # Log stamps are rounded to seconds. A witnessed pre-cut attempt
          # belongs to the baseline even when it shares the cutoff second.
          stamps = attempts.drop(attempts_before_fault.size).map do |line|
            stamp = line[/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z/]
            check(stamp, 'Missing timestamp on an OpenConnect attempt')
            Time.iso8601(stamp)
          end
          early = stamps.select { |stamp| stamp.to_i >= applied_at.to_i && stamp.to_i < link_up.to_i }
          unless early.empty?
            raise VMFaults::Error.new('fail', 'OpenConnect started new attempts while the link was down',
                                      attempt_offsets_seconds: early.map { |stamp| stamp.to_i - applied_at.to_i })
          end
          # The service records wall time to whole seconds.
          stamps.find { |stamp| stamp.to_i >= link_up.to_i } if Time.now - recovered_at <= 10
        end
        { fault: applied, restored: restored, offline_seconds: duration.round(3), offline_attempts: 0,
          app_cpu_percent: cpu_percent.round(3), resumed_after_seconds: [resumed - recovered_at, 0].max.round(3) }
      end
      protection_disconnect(id, 15)
      fault_evidence.merge(attempts_started_after: started_after)
    end
  end
end
