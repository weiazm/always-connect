# Guest-only soak tests for C-10 long-running resource stability (DESIGN §148).
# SOAK-01: short soak (default 20 cycles, for regular runs).
# SOAK-02: release soak (default 200 cycles, configurable via --soak-cycles / ALWAYSCONNECT_SOAK_CYCLES).
#
# Each cycle alternates connect/disconnect, router switch, drop-protection toggle,
# split-proxy toggle, and egress toggle. After 3 warmup cycles, takes a baseline
# V8 snapshot via the root observer (`soak-metrics`), runs N cycles, returns to
# idle disconnected state, and enforces strict growth ceilings on all 7 V8 metrics:
#   1) file descriptors (helper + app)
#   2) thread count (helper + app)
#   3) physical memory footprint / RSS (helper + app)
#   4) idle timer wakeups per second (helper + app)
#   5) log directory total bytes (bounded rotation)
#   6) leftover PF anchor rules (must be 0)
#   7) leftover utun interfaces and synthetic/gateway routes (must be 0)

SOAK_WARMUP_CYCLES = 3
SOAK_SHORT_DEFAULT_CYCLES = 20
SOAK_LONG_DEFAULT_CYCLES = 200

SOAK_SHORT_LIMITS = {
  helper_fd_growth: 10,
  app_fd_growth: 12,
  helper_thread_growth: 3,
  app_thread_growth: 4,
  helper_mem_mib_growth: 12.0,
  app_mem_mib_growth: 20.0,
  helper_idlew_growth: 5.0,
  app_idlew_growth: 5.0,
  max_log_total_mib: 25.0,
  max_leftover_pf_rules: 0,
  max_leftover_routes: 0
}.freeze

SOAK_LONG_LIMITS = SOAK_SHORT_LIMITS.merge(
  helper_mem_mib_growth: 16.0,
  app_mem_mib_growth: 28.0
).freeze

def soak_load_config(id, default_cycles:)
  path = File.join(lifecycle_case_dir(id), 'soak-config.json')
  raw = File.file?(path) ? JSON.parse(File.read(path)) : {}
  cycles = raw['cycles'] ? Integer(raw['cycles']) : default_cycles
  cycles = default_cycles if cycles < 1
  cycles
end

def soak_sample_metrics(id, tag)
  protection_request(id, "soak-metrics-#{tag}", seconds: 25)
end

def soak_compare_metrics(baseline, after, limits)
  violations = []
  diff = {}

  check_delta = lambda do |key, before_val, after_val, limit|
    if before_val.nil? || after_val.nil?
      violations << "#{key}: missing sample (before=#{before_val.inspect}, after=#{after_val.inspect})"
      return
    end
    delta = (after_val.to_f - before_val.to_f).round(2)
    diff[key] = { before: before_val, after: after_val, delta: delta, limit: limit }
    violations << "#{key} grew by #{delta} (before=#{before_val}, after=#{after_val}, limit=#{limit})" if delta > limit
  end

  check_delta.call(:helper_fds, baseline.dig('helper', 'fds'), after.dig('helper', 'fds'), limits.fetch(:helper_fd_growth))
  check_delta.call(:app_fds, baseline.dig('app', 'fds'), after.dig('app', 'fds'), limits.fetch(:app_fd_growth))
  check_delta.call(:helper_threads, baseline.dig('helper', 'threads'), after.dig('helper', 'threads'), limits.fetch(:helper_thread_growth))
  check_delta.call(:app_threads, baseline.dig('app', 'threads'), after.dig('app', 'threads'), limits.fetch(:app_thread_growth))
  check_delta.call(:helper_mem_mib, baseline.dig('helper', 'mem_mib'), after.dig('helper', 'mem_mib'), limits.fetch(:helper_mem_mib_growth))
  check_delta.call(:app_mem_mib, baseline.dig('app', 'mem_mib'), after.dig('app', 'mem_mib'), limits.fetch(:app_mem_mib_growth))
  check_delta.call(:helper_idlew, baseline.dig('helper', 'idlew_per_s'), after.dig('helper', 'idlew_per_s'), limits.fetch(:helper_idlew_growth))
  check_delta.call(:app_idlew, baseline.dig('app', 'idlew_per_s'), after.dig('app', 'idlew_per_s'), limits.fetch(:app_idlew_growth))

  log_mib = after.fetch('log_total_mib').to_f
  diff[:log_total_mib] = { before: baseline['log_total_mib'], after: log_mib, limit: limits.fetch(:max_log_total_mib) }
  if log_mib > limits.fetch(:max_log_total_mib)
    violations << "log_total_mib=#{log_mib} exceeds cap #{limits.fetch(:max_log_total_mib)}"
  end

  pf_rules = after.fetch('pf_rules_total').to_i
  diff[:leftover_pf_rules] = { after: pf_rules, limit: limits.fetch(:max_leftover_pf_rules) }
  if pf_rules > limits.fetch(:max_leftover_pf_rules)
    violations << "leftover_pf_rules=#{pf_rules} exceeds limit #{limits.fetch(:max_leftover_pf_rules)}"
  end

  leftover_routes = Array(after['leftover_routes']).size
  diff[:leftover_routes] = { after: leftover_routes, routes: after['leftover_routes'], limit: limits.fetch(:max_leftover_routes) }
  if leftover_routes > limits.fetch(:max_leftover_routes)
    violations << "leftover_routes=#{leftover_routes} (#{after['leftover_routes'].inspect})"
  end

  leftover_utuns = Array(after['leftover_utuns']) - Array(baseline['leftover_utuns'])
  diff[:leftover_utuns] = { before: baseline['leftover_utuns'], after: after['leftover_utuns'], leaked: leftover_utuns }
  unless leftover_utuns.empty?
    violations << "leaked utun interfaces: #{leftover_utuns.inspect}"
  end

  { ok: violations.empty?, diff: diff, violations: violations }
end

def soak_run_cycle(scratch, session, cycle_index, id)
  case cycle_index % 4
  when 0
    # Toggle split proxy + egress while disconnected, then verify clean off.
    vm_proxy_on
    proxy_ip = wait_until(10, "Soak cycle #{cycle_index}: proxy did not answer") do
      system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
    end
    wait_until(10, "Soak cycle #{cycle_index}: proxy-tun route did not settle") { vm_proxy_route_tun(proxy_ip) }
    check(vm_proxy_https(scratch, PROXY_HOST, proxy_ip.to_s).zero?, "Soak cycle #{cycle_index}: proxy HTTPS failed")
    cli('drop-protection', 'on')
    cli('egress', 'set', 'on')
    cli('egress', 'set', 'off')
    vm_proxy_off
  when 1
    # Full connect -> verify tunnel DNS -> drop-protection toggle -> disconnect <= 5s.
    before = connected_counts(session.directory)
    cli('drop-protection', 'on')
    cli('connect')
    own_tun_connected(session.directory, connects: before.fetch('connected') + 1)
    own_tun_dns(session.directory, session.options)
    cli('drop-protection', 'off')
    cli('drop-protection', 'on')
    cli('disconnect')
    wait_until(8, "Soak cycle #{cycle_index}: disconnect did not settle") do
      connected_state == 'disconnected' && !own_tun_interface
    end
  when 2
    # Connect -> router switch -> settle -> restore router -> disconnect.
    before = connected_counts(session.directory)
    cli('drop-protection', 'on')
    cli('connect')
    own_tun_connected(session.directory, connects: before.fetch('connected') + 1)
    VMFaults.with_fault('router-switch', seconds: 45) do
      connected_settled(session, seconds: 35)
    end
    connected_settled(session, seconds: 35)
    cli('disconnect')
    wait_until(8, "Soak cycle #{cycle_index}: post-router-switch disconnect did not settle") do
      connected_state == 'disconnected' && !own_tun_interface
    end
  when 3
    # Connected + split proxy on -> proxy HTTPS -> proxy off -> disconnect.
    before = connected_counts(session.directory)
    cli('drop-protection', 'on')
    cli('connect')
    own_tun_connected(session.directory, connects: before.fetch('connected') + 1)
    vm_proxy_on
    proxy_ip = wait_until(10, "Soak cycle #{cycle_index}: connected proxy did not answer") do
      system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
    end
    wait_until(10, "Soak cycle #{cycle_index}: connected proxy-tun route did not settle") { vm_proxy_route_tun(proxy_ip) }
    check(vm_proxy_https(scratch, PROXY_HOST, proxy_ip.to_s).zero?, "Soak cycle #{cycle_index}: connected proxy HTTPS failed")
    vm_proxy_off
    cli('disconnect')
    wait_until(8, "Soak cycle #{cycle_index}: connected+proxy disconnect did not settle") do
      connected_state == 'disconnected' && !own_tun_interface
    end
  end
  st = connected_timed_capture(CLI, '--json', 'status', limit: 4)
  check(st[:ok] && st[:seconds] <= 1.0, "Soak cycle #{cycle_index}: status exceeded 1s (#{st[:seconds]}s)")
end

def soak_execute(scratch, id:, default_cycles:, limits:)
  cycles = soak_load_config(id, default_cycles: default_cycles)
  observed = { cycles_planned: cycles, warmup_cycles: SOAK_WARMUP_CYCLES, limits: limits, checkpoints: [] }
  with_proxy_fixture(scratch) do
    connected_case(scratch, id) do |session|
      egress_rule = vm_egress_fixture_rule("VM #{id} rule", [PROXY_RULE]).merge(dns: VM_DNS_HTTPS, enabled: false)
      vm_egress_set_rules(egress_rule)
      # Start soak from clean disconnected state after initial fixture login.
      cli('disconnect')
      wait_until(10, "#{id}: initial disconnect did not settle") do
        connected_state == 'disconnected' && !own_tun_interface
      end

      SOAK_WARMUP_CYCLES.times { |idx| soak_run_cycle(scratch, session, idx, id) }
      sleep 3
      baseline = soak_sample_metrics(id, 'baseline')
      observed[:baseline] = baseline
      helper_pid_before = baseline.dig('helper', 'pid')
      app_pid_before = baseline.dig('app', 'pid')

      started = lifecycle_now
      begin
        cycles.times do |idx|
          soak_run_cycle(scratch, session, idx, id)
          if ((idx + 1) % 20).zero? && idx + 1 < cycles
            observed[:checkpoints] << { cycle: idx + 1, metrics: soak_sample_metrics(id, "c#{idx + 1}") }
          end
        end
      ensure
        cli('egress', 'set', 'off') rescue nil
        vm_egress_set_rules rescue nil
        vm_proxy_off rescue nil
        cli('drop-protection', 'on') rescue nil
        cli('disconnect') rescue nil
        cli('wait', '--until', 'disconnected', '--timeout', '10') rescue nil
      end
      observed[:cycles_completed] = cycles
      observed[:elapsed_seconds] = (lifecycle_now - started).round(2)

      sleep 3
      after = soak_sample_metrics(id, 'after')
      observed[:after] = after

      # Ensure neither process silently crashed and respawned mid-soak (which would mask leaks).
      check(after.dig('helper', 'pid') == helper_pid_before,
            "Background service restarted during soak (#{helper_pid_before} -> #{after.dig('helper', 'pid')})")
      check(after.dig('app', 'pid') == app_pid_before,
            "App restarted during soak (#{app_pid_before} -> #{after.dig('app', 'pid')})")

      verdict = soak_compare_metrics(baseline, after, limits)
      observed[:comparison] = verdict
      unless verdict[:ok]
        raise VMFaults::Error.new('fail', "#{id} exceeded resource growth limits: #{verdict[:violations].join('; ')}", observed)
      end
      observed
    end
  end
rescue StandardError => error
  raise foresight_wrap_failure(observed, error, attach_evidence: true)
end

def case_soak_01(scratch)
  soak_execute(scratch, id: 'SOAK-01', default_cycles: SOAK_SHORT_DEFAULT_CYCLES, limits: SOAK_SHORT_LIMITS)
end

def case_soak_02(scratch)
  soak_execute(scratch, id: 'SOAK-02', default_cycles: SOAK_LONG_DEFAULT_CYCLES, limits: SOAK_LONG_LIMITS)
end

public :case_soak_01, :case_soak_02
