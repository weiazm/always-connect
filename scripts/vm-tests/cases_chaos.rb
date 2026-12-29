# Guest-only randomized combination drill (CHAOS-01, DESIGN §141).
# Reuses VMFaults, connected_case, proxy/egress fixtures and existing checks.
# The planner (`chaos_plan`) is pure and deterministic given `seed`, so any
# failure can be reproduced identically or replayed for only its first N steps.

CHAOS_DEFAULT_SEED = 20_261_229
CHAOS_DEFAULT_STEPS = 14
CHAOS_TIME_BUDGET_SECONDS = 420
CHAOS_STATUS_LIMIT_SECONDS = 1.0
CHAOS_DISCONNECT_LIMIT_SECONDS = 5.0
CHAOS_STEP_ROUTE_CHANGE_LIMIT = 15
CHAOS_TOTAL_ROUTE_CHANGE_LIMIT = 60

CHAOS_ALL_ACTIONS = %w[
  attach_second_net detach_second_net switch_preferred
  switch_router restore_router
  dns_silent dns_restore
  restart_helper freeze_helper
  toggle_proxy toggle_drop_protection toggle_egress
  disconnect connect
].freeze

# Pure, deterministic step generator. Replaying with `max_steps = N` always
# executes the exact first N steps of the full sequence for the same `seed`.
def chaos_plan(seed, count: CHAOS_DEFAULT_STEPS, max_steps: nil)
  rng = Random.new(Integer(seed))
  state = {
    connected: true,
    second_net: false,
    second_mode: 'other-router',
    second_rank: 'primary',
    router_switched: false,
    dns_down: false,
    dns_down_age: 0,
    proxy_on: false,
    drop_protection: true,
    egress_on: false
  }
  used = Hash.new(0)
  steps = []

  count.times do |idx|
    step_num = idx + 1
    candidates = []
    if state[:dns_down] && state[:dns_down_age] >= 1
      candidates = ['dns_restore']
    else
      candidates << 'attach_second_net' if !state[:second_net] && !state[:router_switched]
      candidates << 'detach_second_net' if state[:second_net]
      candidates << 'switch_preferred' if state[:second_net]
      candidates << 'switch_router' if !state[:second_net] && !state[:router_switched]
      candidates << 'restore_router' if state[:router_switched]
      candidates << 'dns_silent' if !state[:dns_down] && state[:connected]
      candidates << 'dns_restore' if state[:dns_down]
      candidates << 'restart_helper'
      candidates << 'freeze_helper'
      candidates << 'toggle_proxy'
      candidates << 'toggle_drop_protection'
      candidates << 'toggle_egress' if state[:proxy_on] || state[:connected]
      candidates << (state[:connected] ? 'disconnect' : 'connect')
    end

    # Favor actions not yet exercised in this seed so short drills stay diverse.
    unseen = candidates.select { |name| used[name].zero? }
    pool = !unseen.empty? && rng.rand < 0.75 ? unseen : candidates
    action = pool[rng.rand(pool.length)]
    used[action] += 1

    params = {}
    case action
    when 'attach_second_net'
      mode = rng.rand(2).zero? ? 'same' : 'other-router'
      rank = rng.rand(2).zero? ? 'primary' : 'secondary'
      params = { mode: mode, rank: rank }
      state[:second_net] = true
      state[:second_mode] = mode
      state[:second_rank] = rank
    when 'detach_second_net'
      state[:second_net] = false
    when 'switch_preferred'
      next_rank = state[:second_rank] == 'primary' ? 'secondary' : 'primary'
      params = { mode: state[:second_mode], rank: next_rank }
      state[:second_rank] = next_rank
    when 'switch_router'
      state[:router_switched] = true
    when 'restore_router'
      state[:router_switched] = false
    when 'dns_silent'
      state[:dns_down] = true
      state[:dns_down_age] = 0
    when 'dns_restore'
      state[:dns_down] = false
      state[:dns_down_age] = 0
    when 'freeze_helper'
      params = { seconds: 3 }
    when 'toggle_proxy'
      state[:proxy_on] = !state[:proxy_on]
      params = { enabled: state[:proxy_on] }
    when 'toggle_drop_protection'
      state[:drop_protection] = !state[:drop_protection]
      params = { enabled: state[:drop_protection] }
    when 'toggle_egress'
      state[:egress_on] = !state[:egress_on]
      params = { enabled: state[:egress_on] }
    when 'disconnect'
      state[:connected] = false
      state[:dns_down] = false
      state[:dns_down_age] = 0
    when 'connect'
      state[:connected] = true
    end
    state[:dns_down_age] += 1 if state[:dns_down] && action != 'dns_silent'

    steps << {
      step: step_num,
      action: action,
      params: params,
      expected: state.reject { |k, _| k == :dns_down_age }.dup
    }
  end

  max_steps ? steps.take(Integer(max_steps)) : steps
end

def chaos_load_config(id)
  path = File.join(lifecycle_case_dir(id), 'chaos-config.json')
  raw = File.file?(path) ? JSON.parse(File.read(path)) : {}
  seed = raw['seed'] ? Integer(raw['seed']) : CHAOS_DEFAULT_SEED
  max_steps = raw['max_steps'] ? Integer(raw['max_steps']) : nil
  total_steps = raw['total_steps'] ? Integer(raw['total_steps']) : CHAOS_DEFAULT_STEPS
  [seed, total_steps, max_steps]
end

def chaos_count_route_changes(baseline, started_utc)
  res = connected_timed_capture(CLI, '--json', 'logs', '--source', 'helper', '--since', '300s', limit: 8)
  return [nil, baseline] unless res[:ok]

  lines = JSON.parse(res[:out]).fetch('result').fetch('lines')
  delta_lines = begin
    own_lines_after(baseline, lines)
  rescue StandardError
    lines.select do |line|
      stamp = line[/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ/]
      stamp && stamp >= started_utc
    end
  end
  [delta_lines.count { |line| line.include?('[route] change') }, lines]
end

def chaos_disconnect_within_limit(session, id, sample_seq, dns_down: false)
  started = lifecycle_now
  cmd = connected_timed_capture(CLI, 'disconnect', limit: 12)
  restored = false
  if cmd[:ok]
    wait_until_t = started + 12.0
    while lifecycle_now < wait_until_t
      st = connected_timed_capture(CLI, '--json', 'status', limit: 3)
      state = st[:ok] ? (JSON.parse(st[:out]).dig('connection', 'state') rescue nil) : nil
      if state == 'disconnected' && !own_tun_interface
        direct_ok = dns_down ? protection_https(session.address, seconds: 3).zero? : online?
        if direct_ok
          anchor = protection_anchor(id, "sample-#{sample_seq.call}")
          if anchor.fetch('block_rules').zero?
            restored = true
            break
          end
        end
      end
      sleep 0.25
    end
  end
  elapsed = (lifecycle_now - started).round(3)
  { ok: cmd[:ok] && restored && elapsed <= CHAOS_DISCONNECT_LIMIT_SECONDS,
    command_ok: cmd[:ok], restored: restored, seconds: elapsed }
end

def chaos_check_invariants(scratch, session, id, expected, step_route_changes, total_route_changes,
                           sample_seq, disconnect_result: nil)
  # 1. Status must respond within 1 second.
  st = connected_timed_capture(CLI, '--json', 'status', limit: 4)
  parsed = st[:ok] ? (JSON.parse(st[:out]) rescue nil) : nil
  if !parsed || st[:seconds] > CHAOS_STATUS_LIMIT_SECONDS
    return {
      ok: false,
      invariant: 'status_responsive',
      reason: "alwaysconnect --json status took #{st[:seconds]}s (limit #{CHAOS_STATUS_LIMIT_SECONDS}s, ok=#{st[:ok]}, timed_out=#{st[:timed_out]})",
      detail: { seconds: st[:seconds], ok: st[:ok], timed_out: st[:timed_out] }
    }
  end

  # 2. No repeated route rewriting.
  if step_route_changes.nil?
    return {
      ok: false,
      invariant: 'no_route_thrash',
      reason: 'Could not read background service log to verify route stability',
      detail: {}
    }
  end
  if step_route_changes > CHAOS_STEP_ROUTE_CHANGE_LIMIT || total_route_changes > CHAOS_TOTAL_ROUTE_CHANGE_LIMIT
    return {
      ok: false,
      invariant: 'no_route_thrash',
      reason: "Route rewrites exceeded limit (step=#{step_route_changes}/#{CHAOS_STEP_ROUTE_CHANGE_LIMIT}, total=#{total_route_changes}/#{CHAOS_TOTAL_ROUTE_CHANGE_LIMIT})",
      detail: { step_route_changes: step_route_changes, total_route_changes: total_route_changes }
    }
  end

  # 3. Disconnect restores direct network within 5 seconds.
  if disconnect_result && !disconnect_result[:ok]
    return {
      ok: false,
      invariant: 'disconnect_restores_direct',
      reason: "Disconnect took #{disconnect_result[:seconds]}s (limit #{CHAOS_DISCONNECT_LIMIT_SECONDS}s, command_ok=#{disconnect_result[:command_ok]}, restored=#{disconnect_result[:restored]})",
      detail: disconnect_result
    }
  end

  # 4. What should pass passes; what should be blocked is blocked.
  conn_state = parsed.dig('connection', 'state')
  holding = parsed.dig('drop_protection', 'holding') == true
  if holding
    anchor = protection_anchor(id, "sample-#{sample_seq.call}")
    probe_exit = protection_https(session.address, seconds: 3)
    unless anchor.fetch('block_rules').positive? && protection_curl_is_blocked(probe_exit)
      return {
        ok: false,
        invariant: 'traffic_policy',
        reason: "Drop protection held without blocking public traffic (block_rules=#{anchor['block_rules']}, probe_exit=#{probe_exit})",
        detail: { state: conn_state, holding: holding, anchor: anchor, probe_exit: probe_exit }
      }
    end
  elsif expected[:connected] && conn_state == 'connected'
    tunnel = own_tun_interface
    unlisted_if = own_tun_route(CONNECTED_UNLISTED).last
    unless tunnel && unlisted_if == tunnel
      return {
        ok: false,
        invariant: 'traffic_policy',
        reason: "Connected traffic left the VPN tunnel (tunnel=#{tunnel.inspect}, unlisted_if=#{unlisted_if.inspect})",
        detail: { state: conn_state, tunnel: tunnel, unlisted_if: unlisted_if }
      }
    end
    unless expected[:dns_down]
      dns_res = connected_timed_capture('/usr/bin/dscacheutil', '-q', 'host', '-a', 'name', OWN_TUN_NAME, limit: 5)
      answers = dns_res[:out].scan(/^ip_address: (\S+)/).flatten
      unless dns_res[:ok] && answers.include?(OWN_TUN_ANSWER)
        return {
          ok: false,
          invariant: 'traffic_policy',
          reason: "Tunnel DNS failed while connected (seconds=#{dns_res[:seconds]}, answers=#{answers.inspect})",
          detail: { dns_seconds: dns_res[:seconds], answers: answers }
        }
      end
    end
    if expected[:proxy_on] && !expected[:egress_on] && !expected[:dns_down]
      proxy_ip = system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
      proxy_ok = proxy_ip && begin
        vm_proxy_https(scratch, PROXY_HOST, proxy_ip.to_s)
        true
      rescue StandardError
        false
      end
      unless proxy_ok
        return {
          ok: false,
          invariant: 'traffic_policy',
          reason: "Proxied site #{PROXY_HOST} failed while split proxy was enabled (connected)",
          detail: { state: conn_state, proxy_ip: proxy_ip&.to_s }
        }
      end
    end
  elsif !expected[:connected] && conn_state == 'disconnected'
    anchor = protection_anchor(id, "sample-#{sample_seq.call}")
    direct_ok = expected[:dns_down] ? protection_https(session.address, seconds: 4).zero? : online?
    unless anchor.fetch('block_rules').zero? && direct_ok
      return {
        ok: false,
        invariant: 'traffic_policy',
        reason: "Direct network did not pass after disconnect (block_rules=#{anchor['block_rules']}, direct_ok=#{direct_ok})",
        detail: { state: conn_state, anchor: anchor, direct_ok: direct_ok }
      }
    end
    if expected[:proxy_on] && !expected[:egress_on] && !expected[:dns_down]
      proxy_ip = system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
      proxy_ok = proxy_ip && begin
        vm_proxy_https(scratch, PROXY_HOST, proxy_ip.to_s)
        true
      rescue StandardError
        false
      end
      unless proxy_ok
        return {
          ok: false,
          invariant: 'traffic_policy',
          reason: "Proxied site #{PROXY_HOST} failed while split proxy was enabled (disconnected)",
          detail: { state: conn_state, proxy_ip: proxy_ip&.to_s }
        }
      end
    end
  end

  {
    ok: true,
    status_seconds: st[:seconds],
    connection_state: conn_state,
    holding: holding,
    step_route_changes: step_route_changes,
    total_route_changes: total_route_changes
  }
end

def case_chaos_01(scratch)
  id = 'CHAOS-01'
  seed, total_steps, max_steps = chaos_load_config(id)
  plan = chaos_plan(seed, count: total_steps, max_steps: max_steps)

  with_proxy_fixture(scratch) do
    connected_case(scratch, id) do |session|
      drill_started = lifecycle_now
      deadline = drill_started + CHAOS_TIME_BUDGET_SECONDS
      FileUtils.touch(File.join(session.directory, 'serve-doh'))
      egress_rule = vm_egress_fixture_rule('VM chaos rule', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS)
      vm_egress_set_rules(egress_rule)

      second_lease = nil
      router_lease = nil
      dns_mute = File.join(session.directory, 'dns-down')
      restart_seq = 0
      freeze_seq = 0
      sample_counter = 0
      sample_seq = -> { sample_counter += 1 }
      log_baseline = own_helper_log
      total_route_changes = 0
      executed = []
      failure = nil
      stopped_for_budget = false

      begin
        plan.each do |item|
          if lifecycle_now + 35 > deadline
            stopped_for_budget = true
            break
          end
          step_started = lifecycle_now
          step_utc = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%SZ')
          action = item.fetch(:action)
          params = item.fetch(:params)
          expected = item.fetch(:expected)
          disconnect_result = nil

          case action
          when 'attach_second_net'
            second_lease = VMFaults.start_fault(
              'second-interface', seconds: 300,
              parameters: [params.fetch(:mode), 'auto', params.fetch(:rank)]
            )
            sleep 2
          when 'detach_second_net'
            second_lease&.close
            second_lease = nil
            sleep 2
          when 'switch_preferred'
            second_lease&.close
            second_lease = VMFaults.start_fault(
              'second-interface', seconds: 300,
              parameters: [params.fetch(:mode), 'auto', params.fetch(:rank)]
            )
            sleep 2
          when 'switch_router'
            router_lease = VMFaults.start_fault('router-switch', seconds: 180)
            connected_settled(session, seconds: 45) if expected[:connected] && !expected[:dns_down]
          when 'restore_router'
            router_lease&.close
            router_lease = nil
            connected_settled(session, seconds: 45) if expected[:connected] && !expected[:dns_down]
          when 'dns_silent'
            FileUtils.touch(dns_mute)
            sleep 2
          when 'dns_restore'
            FileUtils.rm_f(dns_mute)
            sleep 2
          when 'restart_helper'
            restart_seq += 1
            before_c = connected_counts(session.directory)
            protection_request(id, "restart-helper-#{restart_seq}", seconds: 34)
            if expected[:connected]
              wait_until(45, 'VPN did not recover after helper restart during chaos drill') do
                connected_state == 'connected' && own_tun_interface &&
                  own_tun_events(session.directory, 'connected').size >= before_c.fetch('connected')
              end
            else
              wait_until(20, 'App did not reconnect to restarted helper') { connected_timed_capture(CLI, '--json', 'status', limit: 3)[:ok] }
            end
          when 'freeze_helper'
            freeze_seq += 1
            protection_request(id, "freeze-helper-brief-#{freeze_seq}", seconds: 20)
            sleep 1
          when 'toggle_proxy'
            params.fetch(:enabled) ? vm_proxy_on : vm_proxy_off
          when 'toggle_drop_protection'
            target_on = params.fetch(:enabled)
            cli('drop-protection', target_on ? 'on' : 'off')
            wait_until(8, "Drop protection did not switch to #{target_on}") do
              cli_json('status').dig('drop_protection', 'on') == target_on
            end
          when 'toggle_egress'
            target_on = params.fetch(:enabled)
            before_c = connected_counts(session.directory)
            cli('egress', 'set', target_on ? 'on' : 'off')
            if expected[:connected]
              wait_until(45, "VPN did not settle after toggling egress to #{target_on}") do
                connected_state == 'connected' && own_tun_interface &&
                  own_tun_events(session.directory, 'connected').size >= before_c.fetch('connected')
              end
            else
              sleep 1
            end
          when 'disconnect'
            FileUtils.rm_f(dns_mute)
            disconnect_result = chaos_disconnect_within_limit(session, id, sample_seq, dns_down: false)
          when 'connect'
            before_c = connected_counts(session.directory)
            cli('connect')
            own_tun_connected(session.directory, connects: before_c.fetch('connected') + 1)
          end

          step_rc, log_baseline = chaos_count_route_changes(log_baseline, step_utc)
          total_route_changes += step_rc if step_rc
          verdict = chaos_check_invariants(
            scratch, session, id, expected, step_rc, total_route_changes, sample_seq,
            disconnect_result: disconnect_result
          )
          record = {
            step: item.fetch(:step),
            action: action,
            params: params,
            duration_s: (lifecycle_now - step_started).round(2),
            invariants: verdict
          }
          executed << record
          next if verdict[:ok]

          failure = {
            seed: seed,
            max_steps: max_steps,
            failed_step: item.fetch(:step),
            first_broken_invariant: {
              name: verdict.fetch(:invariant),
              reason: verdict.fetch(:reason),
              detail: verdict.fetch(:detail)
            },
            replay_command: "python3 scripts/vm-tests/host.py batch --case CHAOS-01 --slots 1 --chaos-seed #{seed} --chaos-steps #{item.fetch(:step)}",
            sequence: executed
          }
          break
        end

        # Final disconnect invariant check if the drill completed without failure.
        if failure.nil? && connected_state != 'disconnected'
          FileUtils.rm_f(dns_mute)
          final_disc = chaos_disconnect_within_limit(session, id, sample_seq, dns_down: false)
          unless final_disc[:ok]
            failure = {
              seed: seed,
              max_steps: max_steps,
              failed_step: executed.size + 1,
              first_broken_invariant: {
                name: 'disconnect_restores_direct',
                reason: "Final disconnect took #{final_disc[:seconds]}s (limit #{CHAOS_DISCONNECT_LIMIT_SECONDS}s)",
                detail: final_disc
              },
              replay_command: "python3 scripts/vm-tests/host.py batch --case CHAOS-01 --slots 1 --chaos-seed #{seed}",
              sequence: executed
            }
          end
        end
      ensure
        FileUtils.rm_f(dns_mute)
        begin
          cli('egress', 'set', 'off') if cli_json('egress', 'status').dig('result', 'on') == true
        rescue StandardError
          nil
        end
        begin
          vm_proxy_off if proxy_running?
        rescue StandardError
          nil
        end
        second_lease&.close rescue nil
        router_lease&.close rescue nil
      end

      observed = {
        seed: seed,
        max_steps: max_steps,
        planned_steps: plan.size,
        executed_steps: executed.size,
        stopped_for_time_budget: stopped_for_budget,
        elapsed_seconds: (lifecycle_now - drill_started).round(2),
        total_route_changes: total_route_changes,
        sequence: executed
      }
      if failure
        File.write(File.join(lifecycle_case_dir(id), 'chaos-failure.json'), JSON.pretty_generate(failure) + "\n")
        raise VMFaults::Error.new(
          'fail',
          "CHAOS-01 (seed=#{seed}) broke #{failure.dig(:first_broken_invariant, :name)} at step #{failure[:failed_step]}: #{failure.dig(:first_broken_invariant, :reason)}",
          observed.merge(failure)
        )
      end
      observed
    end
  end
end

public :case_chaos_01
