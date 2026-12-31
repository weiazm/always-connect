# Guest-only randomized combination drill (CHAOS-01, DESIGN §141).
# Reuses VMFaults, connected_case, proxy/egress fixtures and existing checks.
# The planner (`chaos_plan`) is pure and deterministic given `seed`, so any
# failure can be reproduced identically, replayed for only its first N steps,
# or minimized by skipping selected 1-based steps (`--chaos-skip`).

CHAOS_DEFAULT_SEED = 20_261_229
CHAOS_DEFAULT_STEPS = 14
CHAOS_DEFAULT_OVERLAP_RATE = 0.5
CHAOS_OVERLAP_DELAYS = [0.0, 0.15, 0.35, 0.65].freeze
CHAOS_MAX_CONSECUTIVE_OVERLAPS = 2
CHAOS_TIME_BUDGET_SECONDS = 420
CHAOS_STATUS_LIMIT_SECONDS = 1.0
CHAOS_CONVERGE_LIMIT_SECONDS = 45.0
CHAOS_PROXY_TOGGLE_LIMIT_SECONDS = 2.0
CHAOS_PROXY_RESTART_LIMIT_SECONDS = 15.0
CHAOS_DISCONNECT_LIMIT_SECONDS = 5.0
CHAOS_STEP_ROUTE_CHANGE_LIMIT = 15
CHAOS_TOTAL_ROUTE_CHANGE_LIMIT = 60

CHAOS_ALL_ACTIONS = %w[
  attach_second_net detach_second_net switch_preferred
  first_router_dead link_down
  switch_router restore_router
  dns_silent dns_restore
  restart_helper freeze_helper
  toggle_proxy toggle_drop_protection toggle_egress
  disconnect connect
].freeze

# Actions whose convergence wait can safely be skipped to collide with the next
# step without tripping a pure fixture precondition error.
CHAOS_OVERLAPPABLE_ACTIONS = %w[
  attach_second_net detach_second_net switch_preferred
  switch_router restore_router
  dns_silent dns_restore
  restart_helper
  toggle_proxy toggle_drop_protection toggle_egress
  disconnect connect
].freeze

def chaos_can_overlap_pair?(current_item, next_item)
  return false unless current_item && next_item
  return false if current_item[:skipped_precondition] || next_item[:skipped_precondition]
  return false unless CHAOS_OVERLAPPABLE_ACTIONS.include?(current_item[:action])

  cur_action = current_item[:action]
  nxt_action = next_item[:action]
  # Enabling egress requires drop protection to already be on; overlapping
  # drop-protection-on directly into egress-on would trigger an expected CLI refusal.
  return false if cur_action == 'toggle_drop_protection' && current_item.dig(:params, :enabled) == true &&
                  nxt_action == 'toggle_egress' && next_item.dig(:params, :enabled) == true
  # first_router_dead and dns_silent require an established tunnel to drop/mute.
  return false if cur_action == 'connect' && %w[first_router_dead dns_silent].include?(nxt_action)
  # Restarting the helper immediately before another root observer action or
  # CLI-only toggle that requires XPC readiness can raise a transport error
  # before App finishes its 2s reconnect; only collide restart_helper with
  # network/fault actions or let the next step collide into restart_helper.
  return false if cur_action == 'restart_helper' &&
                  %w[toggle_proxy toggle_drop_protection toggle_egress connect disconnect first_router_dead freeze_helper].include?(nxt_action)

  true
end

def chaos_annotate_overlaps(steps, seed:, overlap:, overlap_rate:)
  return steps unless overlap

  rate = Float(overlap_rate)
  overlap_rng = Random.new((Integer(seed) ^ 0x5f3759df) & 0x7fffffff)
  streak = 0
  steps.each_with_index.map do |item, index|
    nxt = steps[index + 1]
    eligible = streak < CHAOS_MAX_CONSECUTIVE_OVERLAPS && chaos_can_overlap_pair?(item, nxt)
    do_overlap = eligible && overlap_rng.rand < rate
    if do_overlap
      streak += 1
      delay = CHAOS_OVERLAP_DELAYS[overlap_rng.rand(CHAOS_OVERLAP_DELAYS.length)]
      item.merge(overlap_next: true, overlap_delay_s: delay)
    else
      streak = 0
      item.merge(overlap_next: false, overlap_delay_s: 0.0)
    end
  end
end

def chaos_initial_state
  {
    connected: true,
    second_net: false,
    second_mode: 'other-router',
    second_rank: 'primary',
    first_router_dead: false,
    router_switched: false,
    dns_down: false,
    dns_down_age: 0,
    proxy_on: false,
    drop_protection: true,
    egress_on: false
  }
end

def chaos_precondition_met?(state, action)
  case action
  when 'attach_second_net' then !state[:second_net] && !state[:router_switched]
  when 'detach_second_net' then state[:second_net]
  when 'switch_preferred' then state[:second_net]
  when 'first_router_dead'
    state[:connected] && state[:second_net] && state[:second_mode] == 'other-router' &&
      !state[:first_router_dead] && !state[:dns_down]
  when 'link_down' then !state[:second_net] && !state[:router_switched] && !state[:first_router_dead]
  when 'switch_router' then !state[:second_net] && !state[:router_switched] && !state[:first_router_dead]
  when 'restore_router' then state[:router_switched]
  when 'dns_silent' then !state[:dns_down] && state[:connected]
  when 'dns_restore' then state[:dns_down]
  when 'disconnect' then state[:connected]
  when 'connect' then !state[:connected]
  when 'toggle_egress'
    state[:egress_on] || (state[:drop_protection] && (state[:proxy_on] || state[:connected]))
  else true
  end
end

def chaos_apply_state!(state, action, params)
  case action
  when 'attach_second_net'
    state[:second_net] = true
    state[:second_mode] = params.fetch(:mode)
    state[:second_rank] = params.fetch(:rank)
  when 'detach_second_net'
    state[:second_net] = false
    state[:first_router_dead] = false
  when 'switch_preferred'
    state[:second_rank] = params.fetch(:rank)
  when 'first_router_dead'
    state[:first_router_dead] = true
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
  when 'toggle_proxy'
    state[:proxy_on] = params.fetch(:enabled)
  when 'toggle_drop_protection'
    state[:drop_protection] = params.fetch(:enabled)
    state[:egress_on] = false unless state[:drop_protection]
  when 'toggle_egress'
    state[:egress_on] = params.fetch(:enabled)
  when 'disconnect'
    state[:connected] = false
    state[:dns_down] = false
    state[:dns_down_age] = 0
  when 'connect'
    state[:connected] = true
  end
  state[:dns_down_age] += 1 if state[:dns_down] && action != 'dns_silent'
end

# Pure, deterministic step generator.
# - `max_steps = N` keeps the exact prefix 1..N of the seed's sequence.
# - `skip_steps = [3, 5]` drops those original 1-based step numbers and
#   recomputes expected state along the remaining steps, marking any step whose
#   precondition became unmet as `skipped_precondition: true`.
# - `overlap = true` annotates selected steps with `overlap_next: true` and a
#   deterministic short delay so the runner issues the next action before the
#   current step finishes converging (DESIGN §148). When `overlap = false`, the
#   original sequence and format are preserved verbatim.
def chaos_plan(seed, count: CHAOS_DEFAULT_STEPS, max_steps: nil, skip_steps: [],
               overlap: false, overlap_rate: CHAOS_DEFAULT_OVERLAP_RATE)
  rng = Random.new(Integer(seed))
  state = chaos_initial_state
  used = Hash.new(0)
  raw_steps = []

  count.times do |idx|
    step_num = idx + 1
    candidates = if state[:dns_down] && state[:dns_down_age] >= 1
                   ['dns_restore']
                 else
                   CHAOS_ALL_ACTIONS.select { |name| chaos_precondition_met?(state, name) }
                 end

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
    when 'switch_preferred'
      next_rank = state[:second_rank] == 'primary' ? 'secondary' : 'primary'
      params = { mode: state[:second_mode], rank: next_rank }
    when 'link_down'
      params = { down_seconds: 8 }
    when 'freeze_helper'
      params = { seconds: 3 }
    when 'toggle_proxy'
      params = { enabled: !state[:proxy_on] }
    when 'toggle_drop_protection'
      params = { enabled: !state[:drop_protection] }
    when 'toggle_egress'
      params = { enabled: !state[:egress_on] }
    end

    chaos_apply_state!(state, action, params)
    raw_steps << {
      step: step_num,
      action: action,
      params: params,
      expected: state.reject { |k, _| k == :dns_down_age }.dup
    }
  end

  prefix = max_steps ? raw_steps.take(Integer(max_steps)) : raw_steps
  skip_set = Array(skip_steps).map { |n| Integer(n) }.uniq
  if skip_set.empty?
    return chaos_annotate_overlaps(prefix, seed: seed, overlap: overlap, overlap_rate: overlap_rate)
  end

  # Recompute expected state cleanly after skipping requested step numbers.
  replayed = chaos_initial_state
  filtered = prefix.each_with_object([]) do |item, kept|
    next if skip_set.include?(item[:step])

    action = item[:action]
    params = item[:params].dup
    if !chaos_precondition_met?(replayed, action)
      kept << item.merge(skipped_precondition: true, expected: replayed.reject { |k, _| k == :dns_down_age }.dup)
      next
    end
    case action
    when 'switch_preferred'
      params = { mode: replayed[:second_mode], rank: replayed[:second_rank] == 'primary' ? 'secondary' : 'primary' }
    when 'toggle_proxy'
      params = { enabled: !replayed[:proxy_on] }
    when 'toggle_drop_protection'
      params = { enabled: !replayed[:drop_protection] }
    when 'toggle_egress'
      params = { enabled: !replayed[:egress_on] }
    end
    chaos_apply_state!(replayed, action, params)
    kept << item.merge(params: params, expected: replayed.reject { |k, _| k == :dns_down_age }.dup)
  end
  chaos_annotate_overlaps(filtered, seed: seed, overlap: overlap, overlap_rate: overlap_rate)
end

def chaos_load_config(id)
  path = File.join(lifecycle_case_dir(id), 'chaos-config.json')
  raw = File.file?(path) ? JSON.parse(File.read(path)) : {}
  seed = raw['seed'] ? Integer(raw['seed']) : CHAOS_DEFAULT_SEED
  max_steps = raw['max_steps'] ? Integer(raw['max_steps']) : nil
  total_steps = raw['total_steps'] ? Integer(raw['total_steps']) : CHAOS_DEFAULT_STEPS
  skip_steps = Array(raw['skip_steps']).map { |n| Integer(n) }.uniq.sort
  overlap = raw['overlap'] == true
  overlap_rate = raw['overlap_rate'] ? Float(raw['overlap_rate']) : (overlap ? CHAOS_DEFAULT_OVERLAP_RATE : 0.0)
  [seed, total_steps, max_steps, skip_steps, overlap, overlap_rate]
end

def chaos_replay_command(seed, steps:, skip_steps: [], overlap: false, overlap_rate: CHAOS_DEFAULT_OVERLAP_RATE)
  parts = ["python3 scripts/vm-tests/host.py batch --case CHAOS-01 --slots 1 --chaos-seed #{seed}"]
  parts << "--chaos-steps #{steps}" if steps
  parts << "--chaos-skip #{skip_steps.join(',')}" unless skip_steps.empty?
  if overlap
    parts << '--chaos-overlap'
    if (Float(overlap_rate) - CHAOS_DEFAULT_OVERLAP_RATE).abs > 0.001
      parts << "--chaos-overlap-rate #{overlap_rate}"
    end
  end
  parts.join(' ')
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

def chaos_failure_diagnostics(directory: nil)
  log_tail = begin
    res = connected_timed_capture(CLI, '--json', 'logs', '--source', 'helper', '--since', '300s', limit: 8)
    if res[:ok]
      JSON.parse(res[:out]).fetch('result').fetch('lines').last(40).map { |line| line.scrub[0, 240] }
    else
      ["<helper log unavailable: timed_out=#{res[:timed_out]} exit=#{res[:exit]}>"]
    end
  rescue StandardError => err
    ["<helper log error: #{safe_error(err.message)}>"]
  end
  relay_log_path = File.expand_path('~/Library/Logs/AlwaysConnect/relay.log')
  relay_tail = begin
    if File.file?(relay_log_path)
      File.readlines(relay_log_path, encoding: 'UTF-8').last(25).map { |line| line.scrub.strip[0, 240] }
    else
      []
    end
  rescue StandardError => err
    ["<relay log error: #{safe_error(err.message)}>"]
  end
  gateway_events = if directory
                     begin
                       %w[tls-established login-username-form login-password-form approval-pending
                          login-complete connected connect-rejected].to_h do |name|
                         [name, own_tun_events(directory, name).size]
                       end
                     rescue StandardError
                       {}
                     end
                   else
                     {}
                   end
  routes = begin
    command('/usr/sbin/netstat', '-rn', '-f', 'inet').lines.drop(4).map { |line| line.split.first(4).join(' ') }.first(60)
  rescue StandardError => err
    ["<route table error: #{safe_error(err.message)}>"]
  end
  status = begin
    st = connected_timed_capture(CLI, '--json', 'status', limit: 4)
    st[:ok] ? JSON.parse(st[:out]) : { ok: false, timed_out: st[:timed_out], seconds: st[:seconds] }
  rescue StandardError => err
    { error: safe_error(err.message) }
  end
  {
    helper_log_tail: log_tail,
    relay_log_tail: relay_tail,
    gateway_events: gateway_events,
    route_table: routes,
    status_snapshot: status
  }
end

def chaos_tunnel_web_ok?(session)
  res = connected_timed_capture(
    '/usr/bin/curl', '--disable', '--noproxy', '*', '--ipv4', '--silent', '--fail',
    '--max-time', '4', '--cacert', File.join(session.directory, 'ca.pem'),
    '--resolve', "www.gstatic.com:443:#{OWN_TUN_ANSWER}",
    'https://www.gstatic.com/',
    limit: 6
  )
  res[:ok] && res[:out].include?('alwaysconnect-cstp-origin')
end

# gvproxy's SECOND_ROUTER (192.168.127.253) forwards IP/HTTPS traffic (verified
# in faults.rb second_interface via --resolve) but does not serve DNS on port 53,
# and bridge1's /25 subnet cannot reach en0's .1 DNS when promoted to primary.
# While disconnected on that fixture topology, verify direct IP/HTTPS via
# protection_https(session.address) instead of system-DNS-dependent `online?`.
def chaos_direct_dns_unavailable?(expected)
  expected[:dns_down] == true ||
    (expected[:second_net] == true && expected[:second_mode] == 'other-router' && expected[:second_rank] == 'primary')
end

# How long the guest itself takes to run the smallest command (DESIGN §179).
# A guest whose memory the host has swapped out runs everything many times
# slower, and no limit measured in it says anything about the App.
class GuestLag
  SLOW_FACTOR = 5
  SLOW_SECONDS = 0.1

  def initialize(interval: 0.5, clock: -> { lifecycle_now }, work: -> { system('/usr/bin/true') })
    @clock = clock
    @work = work
    @lock = Mutex.new
    @samples = []
    @baseline = median(Array.new(5) { sample })
    @thread = Thread.new do
      loop do
        sample
        sleep interval
      end
    end
  end

  def stop
    @thread.kill
  end

  # The samples that ran at any time after `started`, the one still running included.
  def since(started)
    now = @clock.call
    taken = @lock.synchronize { @samples.dup << (@running && [@running, now]) }.compact
    spent = taken.select { |_, ended| ended >= started }.map { |from, ended| ended - from }
    typical = median(spent)
    { samples: spent.size, baseline_ms: ms(@baseline), median_ms: ms(typical), max_ms: ms(spent.max || 0),
      slow: spent.size >= 3 && typical >= SLOW_SECONDS && typical >= @baseline * SLOW_FACTOR }
  end

  private

  def sample
    from = @clock.call
    @lock.synchronize { @running = from }
    @work.call
    ended = @clock.call
    @lock.synchronize do
      @running = nil
      @samples << [from, ended]
      @samples.shift if @samples.size > 2000
    end
    ended - from
  end

  def median(values)
    values.empty? ? 0.0 : values.sort[values.size / 2]
  end

  def ms(seconds)
    (seconds * 1000).round(1)
  end
end

# The guest was slow for a reason outside the App: its own processes were not
# the ones using the processors. The host then runs the case again, once, and
# keeps this attempt (host_load.guest_slow); the limit itself never moves.
def chaos_guest_slow(lag, started)
  seen = lag.since(started)
  return nil unless seen[:slow]

  rows = command('/bin/ps', '-Aro', '%cpu=,comm=').lines.first(8).map(&:strip)
  ours = rows.grep(/AlwaysConnect/).sum { |row| row.to_f }
  return nil if ours >= 100

  seen.merge(app_cpu_percent: ours, busiest: rows.map { |row| "#{row.split.first} #{File.basename(row)}" })
end

def chaos_disconnect_within_limit(session, id, sample_seq, dns_down: false)
  started = lifecycle_now
  # When each part was first seen done, so that a slow one names itself.
  phases = {}
  done = ->(name) { phases[name] ||= (lifecycle_now - started).round(3) }
  cmd = connected_timed_capture(CLI, 'disconnect', limit: 12)
  done.call(:command)
  restored = false
  if cmd[:ok]
    wait_until_t = started + 12.0
    while lifecycle_now < wait_until_t
      st = connected_timed_capture(CLI, '--json', 'status', limit: 3)
      state = st[:ok] ? (JSON.parse(st[:out]).dig('connection', 'state') rescue nil) : nil
      done.call(:disconnected) if state == 'disconnected'
      if state == 'disconnected' && !own_tun_interface
        done.call(:tunnel_gone)
        direct_ok = dns_down ? protection_https(session.address, seconds: 3).zero? : online?
        if direct_ok
          done.call(:direct_works)
          anchor = protection_anchor(id, "sample-#{sample_seq.call}")
          if anchor.fetch('block_rules').zero?
            done.call(:rules_cleared)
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
    command_ok: cmd[:ok], restored: restored, seconds: elapsed, phases: phases }
end

def chaos_verify_proxy_site(scratch, conn_state, state_label, limit: CHAOS_PROXY_TOGGLE_LIMIT_SECONDS)
  # Bounded convergence wait for split proxy:
  # - toggle_proxy / normal steps: <= 2.0s (matches DESIGN §93.1 1s reroute coalescing + DNS flush)
  # - restart_helper: <= 15.0s (App's 2s restart recovery + proxy-only startup)
  # Always returns [failure_or_nil, waited_seconds] so every step records exact wait time.
  started = lifecycle_now
  deadline = started + limit
  last_ip = nil
  last_err = nil
  loop do
    proxy_ip = begin
      system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
    rescue StandardError => err
      last_err = safe_error(err.message)
      nil
    end
    last_ip = proxy_ip
    if proxy_ip
      begin
        vm_proxy_https(scratch, PROXY_HOST, proxy_ip.to_s)
        return [nil, (lifecycle_now - started).round(3)]
      rescue StandardError => err
        last_err = safe_error(err.message)
      end
    end
    break if lifecycle_now >= deadline

    sleep 0.2
  end
  waited = (lifecycle_now - started).round(3)
  # One connection stuck on the wrong road, or the proxy not working at all?
  retried = begin
    last_ip && vm_proxy_https(scratch, PROXY_HOST, last_ip.to_s) ? 'ok' : 'no address'
  rescue StandardError => err
    safe_error(err.message)
  end
  [
    {
      ok: false,
      invariant: 'traffic_policy',
      reason: "Proxied site #{PROXY_HOST} failed while split proxy was enabled (#{state_label}, waited #{waited}s, limit #{limit}s)",
      detail: {
        state: conn_state,
        proxy_ip: last_ip&.to_s,
        last_error: last_err,
        fresh_connection: retried,
        waited_s: waited,
        limit_s: limit
      }.compact
    },
    waited
  ]
end

def chaos_check_invariants(scratch, session, id, expected, step_route_changes, total_route_changes,
                           sample_seq, disconnect_result: nil, action: nil, restore_dhcp: nil,
                           direct_probe_limit: 10.0)
  # 1. Status must respond within 1 second.
  st = connected_timed_capture(CLI, '--json', 'status', limit: 4)
  parsed = st[:ok] ? (JSON.parse(st[:out]) rescue nil) : nil
  if !parsed || st[:seconds] > CHAOS_STATUS_LIMIT_SECONDS
    true_res = connected_timed_capture('/usr/bin/true', limit: 4)
    sample_info = begin
      protection_request(id, "sample-slow-status-#{sample_seq.call}", seconds: 20)
    rescue StandardError => err
      { 'error' => safe_error(err.message) }
    end
    return {
      ok: false,
      invariant: 'status_responsive',
      reason: "alwaysconnect --json status took #{st[:seconds]}s (limit #{CHAOS_STATUS_LIMIT_SECONDS}s, /usr/bin/true took #{true_res[:seconds]}s, ok=#{st[:ok]}, timed_out=#{st[:timed_out]})",
      detail: {
        seconds: st[:seconds], ok: st[:ok], timed_out: st[:timed_out],
        true_seconds: true_res[:seconds], true_ok: true_res[:ok],
        helper_pid: sample_info['helper_pid'],
        app_pid: sample_info['app_pid'],
        helper_sample: sample_info['helper_sample'],
        app_sample: sample_info['app_sample'],
        child_processes: sample_info['child_processes'],
        sample_error: sample_info['error']
      }.compact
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

  # 4. Converges to the expected state + traffic policy (what should pass passes;
  #    what should be blocked is blocked). Never accept staying stuck in
  #    reconnecting/holding (whether drop protection is on or off).
  conn_state = parsed.dig('connection', 'state')
  holding = parsed.dig('drop_protection', 'holding') == true
  converge_seconds = 0.0
  converge_trace = []
  proxy_wait_seconds = nil
  proxy_limit = action == 'restart_helper' ? CHAOS_PROXY_RESTART_LIMIT_SECONDS : CHAOS_PROXY_TOGGLE_LIMIT_SECONDS

  if expected[:connected]
    converge_started = lifecycle_now
    converge_deadline = converge_started + CHAOS_CONVERGE_LIMIT_SECONDS
    last_state = conn_state
    last_error = parsed['last_error']
    last_waiting = parsed['waiting']
    last_holding = holding
    last_tunnel = nil
    last_unlisted_if = nil
    dns_ok = false
    site_ok = false
    converged = false
    converge_attempts = 0

    loop do
      if last_holding
        anchor = protection_anchor(id, "sample-#{sample_seq.call}")
        probe_exit = protection_https(session.address, seconds: 3)
        unless anchor.fetch('block_rules').positive? && protection_curl_is_blocked(probe_exit)
          # Tolerate brief state propagation lag right after toggling drop
          # protection off: re-sample once after 1.5s and only fail if holding
          # and PF rules still disagree.
          sleep 1.5
          recheck_st = connected_timed_capture(CLI, '--json', 'status', limit: 4)
          if recheck_st[:ok]
            recheck_parsed = JSON.parse(recheck_st[:out]) rescue nil
            if recheck_parsed
              last_state = recheck_parsed.dig('connection', 'state')
              last_error = recheck_parsed['last_error']
              last_waiting = recheck_parsed['waiting']
              last_holding = recheck_parsed.dig('drop_protection', 'holding') == true
            end
          end
          if last_holding
            anchor = protection_anchor(id, "sample-#{sample_seq.call}")
            probe_exit = protection_https(session.address, seconds: 3)
            unless anchor.fetch('block_rules').positive? && protection_curl_is_blocked(probe_exit)
              return {
                ok: false,
                invariant: 'traffic_policy',
                reason: "Drop protection held without blocking public traffic after 1.5s recheck (block_rules=#{anchor['block_rules']}, probe_exit=#{probe_exit})",
                detail: { state: last_state, holding: last_holding, anchor: anchor, probe_exit: probe_exit, rechecked_after_s: 1.5 }
              }
            end
          end
        end
      end

      converge_attempts += 1
      if last_state == 'connected'
        last_tunnel = own_tun_interface
        last_unlisted_if = own_tun_route(CONNECTED_UNLISTED).last
        if last_tunnel && last_unlisted_if == last_tunnel
          if expected[:dns_down]
            converged = true
            break
          else
            dns_started = lifecycle_now
            dns_res = connected_timed_capture('/usr/bin/dscacheutil', '-q', 'host', '-a', 'name', OWN_TUN_NAME, limit: 5)
            dns_s = (lifecycle_now - dns_started).round(3)
            answers = dns_res[:out].scan(/^ip_address: (\S+)/).flatten
            dns_ok = dns_res[:ok] && answers.include?(OWN_TUN_ANSWER)
            web_started = lifecycle_now
            site_ok = dns_ok && chaos_tunnel_web_ok?(session)
            web_s = (lifecycle_now - web_started).round(3)
            if dns_ok && site_ok
              converged = true
              break
            end
            converge_trace << { attempt: converge_attempts, state: last_state, dns_ok: dns_ok, dns_s: dns_s, site_ok: site_ok, web_s: web_s }
          end
        else
          converge_trace << { attempt: converge_attempts, state: last_state, tunnel: last_tunnel, unlisted_if: last_unlisted_if }
        end
      else
        converge_trace << { attempt: converge_attempts, state: last_state, holding: last_holding }
      end

      break if lifecycle_now >= converge_deadline

      sleep 1.0
      poll_st = connected_timed_capture(CLI, '--json', 'status', limit: 4)
      next unless poll_st[:ok]

      poll_parsed = JSON.parse(poll_st[:out]) rescue nil
      next unless poll_parsed

      last_state = poll_parsed.dig('connection', 'state')
      last_error = poll_parsed['last_error']
      last_waiting = poll_parsed['waiting']
      last_holding = poll_parsed.dig('drop_protection', 'holding') == true
    end

    converge_seconds = (lifecycle_now - converge_started).round(2)
    unless converged
      return {
        ok: false,
        invariant: 'converges',
        reason: "Did not converge to connected within #{CHAOS_CONVERGE_LIMIT_SECONDS.to_i}s (state=#{last_state.inspect}, last_error=#{last_error.inspect}, waiting=#{last_waiting.inspect}, holding=#{last_holding}, tunnel=#{last_tunnel.inspect}, dns_ok=#{dns_ok}, site_ok=#{site_ok})",
        detail: {
          state: last_state, last_error: last_error, waiting: last_waiting,
          holding: last_holding, tunnel: last_tunnel, unlisted_if: last_unlisted_if,
          dns_ok: dns_ok, site_ok: site_ok, waited_s: converge_seconds
        }
      }
    end
    conn_state = last_state
    holding = last_holding

    if expected[:proxy_on] && !expected[:egress_on] && !expected[:dns_down]
      proxy_failure, proxy_wait_seconds = chaos_verify_proxy_site(scratch, conn_state, 'connected', limit: proxy_limit)
      return proxy_failure if proxy_failure
    end
  else
    unless conn_state == 'disconnected' && !holding
      return {
        ok: false,
        invariant: 'converges',
        reason: "Expected disconnected state, got state=#{conn_state.inspect}, holding=#{holding}, last_error=#{parsed['last_error'].inspect}, waiting=#{parsed['waiting'].inspect}",
        detail: {
          state: conn_state, holding: holding,
          last_error: parsed['last_error'], waiting: parsed['waiting']
        }
      }
    end
    anchor = protection_anchor(id, "sample-#{sample_seq.call}")
    restore_dhcp&.call if anchor.fetch('rules', anchor.fetch('block_rules')).zero?
    direct_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + direct_probe_limit.to_f
    direct_ok = false
    loop do
      direct_ok = chaos_direct_dns_unavailable?(expected) ? protection_https(session.address, seconds: 4).zero? : online?
      break if direct_ok || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= direct_deadline
      sleep 0.5
    end
    unless anchor.fetch('block_rules').zero? && direct_ok
      return {
        ok: false,
        invariant: 'traffic_policy',
        reason: "Direct network did not pass after disconnect (block_rules=#{anchor['block_rules']}, direct_ok=#{direct_ok})",
        detail: { state: conn_state, anchor: anchor, direct_ok: direct_ok }
      }
    end
    if expected[:proxy_on] && !expected[:egress_on] && !expected[:dns_down]
      proxy_failure, proxy_wait_seconds = chaos_verify_proxy_site(scratch, conn_state, 'disconnected', limit: proxy_limit)
      return proxy_failure if proxy_failure
    end
  end

  result = {
    ok: true,
    status_seconds: st[:seconds],
    converge_seconds: converge_seconds,
    connection_state: conn_state,
    holding: holding,
    step_route_changes: step_route_changes,
    total_route_changes: total_route_changes
  }
  result[:proxy_wait_seconds] = proxy_wait_seconds unless proxy_wait_seconds.nil?
  result[:converge_trace] = converge_trace.first(8) unless converge_trace.empty?
  result
end

# Fast invariant check between overlapped steps: never wait for convergence,
# but still enforce status responsiveness (<= 1s) and fail-closed PF coverage
# whenever drop protection is expected on and the user did not disconnect.
def chaos_check_overlap_step(session, id, expected, sample_seq, action:)
  st = connected_timed_capture(CLI, '--json', 'status', limit: 4)
  parsed = st[:ok] ? (JSON.parse(st[:out]) rescue nil) : nil
  if !parsed || st[:seconds] > CHAOS_STATUS_LIMIT_SECONDS
    true_res = connected_timed_capture('/usr/bin/true', limit: 4)
    sample_info = begin
      protection_request(id, "sample-slow-status-#{sample_seq.call}", seconds: 20)
    rescue StandardError => err
      { 'error' => safe_error(err.message) }
    end
    return {
      ok: false,
      invariant: 'status_responsive',
      reason: "Overlapped status after #{action} took #{st[:seconds]}s (limit #{CHAOS_STATUS_LIMIT_SECONDS}s, /usr/bin/true took #{true_res[:seconds]}s, ok=#{st[:ok]}, timed_out=#{st[:timed_out]})",
      detail: {
        action: action, overlapped: true,
        seconds: st[:seconds], ok: st[:ok], timed_out: st[:timed_out],
        true_seconds: true_res[:seconds], true_ok: true_res[:ok],
        helper_pid: sample_info['helper_pid'],
        app_pid: sample_info['app_pid'],
        helper_sample: sample_info['helper_sample'],
        app_sample: sample_info['app_sample'],
        child_processes: sample_info['child_processes'],
        sample_error: sample_info['error']
      }.compact
    }
  end

  conn_state = parsed.dig('connection', 'state')
  holding = parsed.dig('drop_protection', 'holding') == true
  pf_block_rules = nil
  if expected[:connected] && expected[:drop_protection] && conn_state != 'connected'
    anchor = protection_anchor(id, "overlap-sample-#{sample_seq.call}")
    pf_block_rules = anchor.fetch('block_rules')
    if pf_block_rules.zero?
      probe_exit = protection_https(session.address, seconds: 2)
      unless protection_curl_is_blocked(probe_exit)
        return {
          ok: false,
          invariant: 'traffic_policy',
          reason: "Fail-closed gap during overlapped #{action}: state=#{conn_state.inspect}, holding=#{holding}, block_rules=0, public HTTPS exit=#{probe_exit}",
          detail: {
            action: action, overlapped: true, state: conn_state,
            holding: holding, anchor: anchor, probe_exit: probe_exit
          }
        }
      end
    end
  end

  {
    ok: true,
    overlapped: true,
    status_seconds: st[:seconds],
    connection_state: conn_state,
    holding: holding,
    pf_block_rules: pf_block_rules
  }.compact
end

def chaos_build_failure(seed:, max_steps:, skip_steps:, failed_step:, invariant_name:, reason:, detail:, sequence:,
                        directory: nil, overlap: false, overlap_rate: CHAOS_DEFAULT_OVERLAP_RATE)
  diagnostics = chaos_failure_diagnostics(directory: directory)
  replay_cmd = chaos_replay_command(seed, steps: failed_step, skip_steps: skip_steps,
                                    overlap: overlap, overlap_rate: overlap_rate)
  minimize_example = if failed_step > 1
                       chaos_replay_command(seed, steps: failed_step, skip_steps: (skip_steps + [1]).uniq.sort,
                                            overlap: overlap, overlap_rate: overlap_rate)
                     end
  {
    seed: seed,
    max_steps: max_steps,
    skip_steps: skip_steps,
    overlap: overlap,
    overlap_rate: overlap ? overlap_rate : 0.0,
    failed_step: failed_step,
    first_broken_invariant: {
      name: invariant_name,
      reason: reason,
      detail: detail
    },
    replay_command: replay_cmd,
    minimize_command_example: minimize_example,
    sequence: sequence,
    gateway_events: diagnostics.fetch(:gateway_events),
    relay_log_tail: diagnostics.fetch(:relay_log_tail),
    helper_log_tail: diagnostics.fetch(:helper_log_tail),
    route_table: diagnostics.fetch(:route_table),
    status_snapshot: diagnostics.fetch(:status_snapshot)
  }
end

def case_chaos_01(scratch)
  id = 'CHAOS-01'
  seed, total_steps, max_steps, skip_steps, overlap, overlap_rate = chaos_load_config(id)
  plan = chaos_plan(seed, count: total_steps, max_steps: max_steps, skip_steps: skip_steps,
                    overlap: overlap, overlap_rate: overlap_rate)

  with_proxy_fixture(scratch) do
    connected_case(scratch, id) do |session|
      drill_started = lifecycle_now
      deadline = drill_started + CHAOS_TIME_BUDGET_SECONDS
      gw_ip = session.options.fetch('address')
      drop_flag = File.join(session.directory, 'drop-tunnel')
      FileUtils.touch(File.join(session.directory, 'serve-doh'))
      # Stage the egress rule disabled so startup does not flip egress ON
      # (matching chaos_initial_state[:egress_on] == false).
      egress_rule = vm_egress_fixture_rule('VM chaos rule', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS, enabled: false)
      vm_egress_set_rules(egress_rule)

      second_lease = nil
      first_dead_lease = nil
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
      guest_slow = nil
      last_expected = nil
      stopped_for_budget = false
      overlapped_steps = 0
      link_down_dirty = false
      restore_dhcp_seq = 0
      lag = GuestLag.new
      restore_dhcp_if_dirty = lambda do
        next unless link_down_dirty
        restore_dhcp_seq += 1
        reply = protection_request(id, "restore-dhcp-service-#{restore_dhcp_seq}", seconds: 28)
        check(reply['original_dhcp_route'] == true && reply['configured_resolver_active'] == true,
              "restore-dhcp-service-#{restore_dhcp_seq} did not confirm address and default route restoration: #{reply.inspect}")
        link_down_dirty = false
      end

      begin
        plan.each do |item|
          if lifecycle_now + 35 > deadline
            stopped_for_budget = true
            break
          end
          step_num = item.fetch(:step)
          action = item.fetch(:action)
          params = item.fetch(:params)
          expected = item.fetch(:expected)
          last_expected = expected
          overlap_next = item[:overlap_next] == true
          overlap_delay_s = item[:overlap_delay_s].to_f

          if item[:skipped_precondition]
            executed << { step: step_num, action: action, params: params, skipped: true,
                          skip_reason: 'precondition_unmet_after_chaos_skip' }
            next
          end

          step_started = lifecycle_now
          step_utc = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%SZ')
          disconnect_result = nil

          begin
            case action
            when 'attach_second_net'
              second_lease = VMFaults.start_fault(
                'second-interface', seconds: 300,
                parameters: [params.fetch(:mode), 'auto', params.fetch(:rank)]
              )
              sleep 2 unless overlap_next
            when 'detach_second_net'
              first_dead_lease&.close
              first_dead_lease = nil
              second_lease&.close
              second_lease = nil
              sleep 2 unless overlap_next
            when 'switch_preferred'
              second_lease&.close
              second_lease = VMFaults.start_fault(
                'second-interface', seconds: 300,
                parameters: [params.fetch(:mode), 'auto', params.fetch(:rank)]
              )
              sleep 2 unless overlap_next
            when 'first_router_dead'
              first_dead_lease = VMFaults.start_fault('first-router-dead', seconds: 180, parameters: [gw_ip])
              before_drops = own_tun_events(session.directory, 'tunnel-dropped').size
              FileUtils.touch(drop_flag)
              wait_until(12, 'The staged gateway did not drop the tunnel for first_router_dead') do
                own_tun_events(session.directory, 'tunnel-dropped').size > before_drops
              end
              FileUtils.rm_f(drop_flag)
            when 'link_down'
              seconds = params.fetch(:down_seconds, 8)
              VMFaults.with_fault('link-down', seconds: seconds) do |fault|
                check(fault.applied.values_at('interface_up', 'physical_default_present') == [false, false],
                      'The guest link did not go down during chaos link_down')
                restored = fault.wait
                check(restored.values_at('same_default_route', 'ipv4_present') == [true, true],
                      'The guest link did not come back up after chaos link_down')
              end
              link_down_dirty = true
            when 'switch_router'
              router_lease = VMFaults.start_fault('router-switch', seconds: 180)
              connected_settled(session, seconds: 45) if !overlap_next && expected[:connected] && !expected[:dns_down]
            when 'restore_router'
              router_lease&.close
              router_lease = nil
              connected_settled(session, seconds: 45) if !overlap_next && expected[:connected] && !expected[:dns_down]
            when 'dns_silent'
              FileUtils.touch(dns_mute)
              sleep 2 unless overlap_next
            when 'dns_restore'
              FileUtils.rm_f(dns_mute)
              sleep 2 unless overlap_next
            when 'restart_helper'
              restart_seq += 1
              req_name = expected[:drop_protection] && expected[:connected] ?
                "restart-helper-#{restart_seq}" : "restart-helper-any-#{restart_seq}"
              protection_request(id, req_name, seconds: 34)
              unless overlap_next
                wait_until(20, 'App did not reconnect to restarted helper') do
                  connected_timed_capture(CLI, '--json', 'status', limit: 3)[:ok] &&
                    connected_timed_capture(CLI, '--json', 'logs', '--source', 'helper', '--since', '60s', limit: 4)[:ok]
                end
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
              unless overlap_next
                wait_until(8, "Drop protection did not switch to #{target_on}") do
                  cli_json('status').dig('drop_protection', 'on') == target_on
                end
              end
            when 'toggle_egress'
              target_on = params.fetch(:enabled)
              cli('egress', 'set', target_on ? 'on' : 'off')
              sleep 1 unless overlap_next
            when 'disconnect'
              FileUtils.rm_f(dns_mute)
              if overlap_next
                cmd = connected_timed_capture(CLI, 'disconnect', limit: 12)
                check(cmd[:ok], "Overlapped disconnect command failed (timed_out=#{cmd[:timed_out]}, exit=#{cmd[:exit]})")
              else
                disconnect_result = chaos_disconnect_within_limit(
                  session, id, sample_seq, dns_down: chaos_direct_dns_unavailable?(expected) || link_down_dirty
                )
                restore_dhcp_if_dirty.call if disconnect_result[:ok]
              end
            when 'connect'
              if overlap_next
                cmd = connected_timed_capture(CLI, 'connect', limit: 12)
                check(cmd[:ok], "Overlapped connect command failed (timed_out=#{cmd[:timed_out]}, exit=#{cmd[:exit]})")
              else
                before_c = connected_counts(session.directory)
                cli('connect')
                own_tun_connected(session.directory, connects: before_c.fetch('connected') + 1)
              end
            end
          rescue StandardError => err
            FileUtils.rm_f(drop_flag)
            verdict = {
              ok: false,
              invariant: 'step_completes',
              reason: safe_error(err.message),
              detail: { error_class: err.class.name, overlap_next: overlap_next }
            }
            executed << {
              step: step_num, action: action, params: params,
              overlap_next: overlap_next,
              duration_s: (lifecycle_now - step_started).round(2),
              invariants: verdict
            }
            failure = chaos_build_failure(
              seed: seed, max_steps: max_steps, skip_steps: skip_steps, failed_step: step_num,
              invariant_name: 'step_completes', reason: verdict[:reason], detail: verdict[:detail],
              sequence: executed, directory: session.directory,
              overlap: overlap, overlap_rate: overlap_rate
            )
            break
          end

          if overlap_next
            overlapped_steps += 1
            verdict = chaos_check_overlap_step(session, id, expected, sample_seq, action: action)
            executed << {
              step: step_num,
              action: action,
              params: params,
              overlap_next: true,
              overlap_delay_s: overlap_delay_s,
              duration_s: (lifecycle_now - step_started).round(2),
              invariants: verdict
            }
            if verdict[:ok]
              sleep overlap_delay_s if overlap_delay_s.positive?
              next
            end
            failure = chaos_build_failure(
              seed: seed, max_steps: max_steps, skip_steps: skip_steps, failed_step: step_num,
              invariant_name: verdict.fetch(:invariant), reason: verdict.fetch(:reason),
              detail: verdict.fetch(:detail), sequence: executed, directory: session.directory,
              overlap: overlap, overlap_rate: overlap_rate
            )
            break
          end

          step_rc, log_baseline = chaos_count_route_changes(log_baseline, step_utc)
          total_route_changes += step_rc if step_rc
          verdict = chaos_check_invariants(
            scratch, session, id, expected, step_rc, total_route_changes, sample_seq,
            disconnect_result: disconnect_result, action: action, restore_dhcp: restore_dhcp_if_dirty
          )
          executed << {
            step: step_num,
            action: action,
            params: params,
            overlap_next: false,
            duration_s: (lifecycle_now - step_started).round(2),
            invariants: verdict,
            disconnect: disconnect_result,
            guest_lag: lag.since(step_started)
          }.compact
          next if verdict[:ok]

          guest_slow = chaos_guest_slow(lag, step_started) if verdict[:invariant] == 'disconnect_restores_direct'
          failure = chaos_build_failure(
            seed: seed, max_steps: max_steps, skip_steps: skip_steps, failed_step: step_num,
            invariant_name: verdict.fetch(:invariant), reason: verdict.fetch(:reason),
            detail: verdict.fetch(:detail), sequence: executed, directory: session.directory,
            overlap: overlap, overlap_rate: overlap_rate
          )
          break
        end

        # Final disconnect invariant check if the drill completed without failure.
        if failure.nil? && connected_state != 'disconnected'
          FileUtils.rm_f(dns_mute)
          final_dns_down = (last_expected ? chaos_direct_dns_unavailable?(last_expected) : false) || link_down_dirty
          final_started = lifecycle_now
          final_disc = chaos_disconnect_within_limit(session, id, sample_seq, dns_down: final_dns_down)
          restore_dhcp_if_dirty.call if final_disc[:ok]
          unless final_disc[:ok]
            guest_slow = chaos_guest_slow(lag, final_started)
            failure = chaos_build_failure(
              seed: seed, max_steps: max_steps, skip_steps: skip_steps,
              failed_step: (executed.last&.fetch(:step) || 0) + 1,
              invariant_name: 'disconnect_restores_direct',
              reason: "Final disconnect took #{final_disc[:seconds]}s (limit #{CHAOS_DISCONNECT_LIMIT_SECONDS}s)",
              detail: final_disc,
              sequence: executed, directory: session.directory,
              overlap: overlap, overlap_rate: overlap_rate
            )
          end
        end
      ensure
        lag.stop
        FileUtils.rm_f(drop_flag)
        FileUtils.rm_f(dns_mute)
        begin
          cli('egress', 'set', 'off') if cli_json('egress', 'status').dig('result', 'on') == true
        rescue StandardError
          nil
        end
        begin
          proxy_flag = begin
            cli_json('status').dig('split', 'proxy') == true
          rescue StandardError
            false
          end
          vm_proxy_off if proxy_flag || proxy_running?
        rescue StandardError
          nil
        end
        first_dead_lease&.close rescue nil
        second_lease&.close rescue nil
        router_lease&.close rescue nil
        if link_down_dirty
          restore_dhcp_seq += 1
          protection_request(session.id, "restore-dhcp-service-#{restore_dhcp_seq}", seconds: 28) rescue nil
          link_down_dirty = false
        end
      end

      observed = {
        seed: seed,
        max_steps: max_steps,
        skip_steps: skip_steps,
        overlap: overlap,
        overlap_rate: overlap ? overlap_rate : 0.0,
        overlapped_steps: overlapped_steps,
        planned_steps: plan.size,
        executed_steps: executed.size,
        stopped_for_time_budget: stopped_for_budget,
        elapsed_seconds: (lifecycle_now - drill_started).round(2),
        total_route_changes: total_route_changes,
        sequence: executed
      }
      if failure
        failure[:guest_slow] = guest_slow if guest_slow
        File.write(File.join(lifecycle_case_dir(id), 'chaos-failure.json'), JSON.pretty_generate(failure) + "\n")
        mode_tag = overlap ? ", overlap=#{overlap_rate}" : ''
        raise VMFaults::Error.new(
          'fail',
          "CHAOS-01 (seed=#{seed}#{mode_tag}) broke #{failure.dig(:first_broken_invariant, :name)} at step #{failure[:failed_step]}: #{failure.dig(:first_broken_invariant, :reason)}",
          observed.merge(failure)
        )
      end
      observed
    end
  end
end

public :case_chaos_01
