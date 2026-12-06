# Use the same closed-loop workload for the signed PF and utun candidates.

VM_PROXY_PERF_UNITS = { 'B' => 1, 'K' => 1024, 'M' => 1024**2, 'G' => 1024**3, 'T' => 1024**4 }.freeze

def vm_proxy_perf_median(samples, key)
  values = samples.map { |sample| sample.fetch(key) }
  return nil if values.any?(&:nil?)

  values.sort!
  (values[1] + values[2]) / 2.0
end

def vm_proxy_perf_samples(text, pid)
  rows = text.lines.map(&:strip).select { |line| line.split.first == pid.to_s }
  check(rows.size == 5, "Expected five top rows for PID #{pid}, found #{rows.size}")

  parsed = rows.map do |row|
    fields = row.split.drop(1)
    fields.delete_at(1) if fields.size == 4 && ['+', '-'].include?(fields[1])
    fields
  end
  counters = parsed.map do |fields|
    idle = fields[2]
    Integer(idle.delete(',').sub(/[+-]\z/, ''), 10) if idle&.match?(/\A\d+(?:,\d{3})*[+-]?\z/)
  end
  samples = parsed.drop(1).each_with_index.map do |fields, index|
    memory, cpu = fields
    amount = memory&.match(/\A(\d+(?:\.\d+)?)([BKMGT])[+-]?\z/)
    check(amount && cpu&.match?(/\A\d+(?:\.\d+)?%?\z/),
          "Missing footprint or CPU in top sample #{index + 2} for PID #{pid}")
    wakeups = counters[index + 1] - counters[index] if counters[index + 1] && counters[index]
    check(wakeups.nil? || wakeups >= 0, "Idle-wakeup counter reset for PID #{pid}")
    { footprint_bytes: (Float(amount[1]) * VM_PROXY_PERF_UNITS.fetch(amount[2])).round,
      cpu_percent: Float(cpu.delete_suffix('%')), idle_wakeups_per_second: wakeups }
  end
  { samples: samples, medians: samples.first.keys.to_h { |key| [key, vm_proxy_perf_median(samples, key)] } }
end

def vm_proxy_perf_read
  pids = { app: vm_fault_app_pid, background_service: Integer(vm_dns_helper_pid) }
  args = pids.values.flat_map { |pid| ['-pid', pid.to_s] }
  text = Timeout.timeout(12) do
    command('/usr/bin/top', '-c', 'n', '-l', '5', '-s', '1', '-ncols', '160', *args, '-stats', 'pid,mem,cpu,idlew')
  end
  check(pids.values == [vm_fault_app_pid, Integer(vm_dns_helper_pid)], 'Process identity changed while sampling')
  pids.transform_values { |pid| vm_proxy_perf_samples(text, pid) }
end

def vm_proxy_perf_traffic(scratch, address)
  stream = fixture_stream(scratch, PROXY_HOST, address)
  stopped = false
  worker = Thread.new do
    hits = 0
    next_request = vm_proxy_now
    until stopped
      vm_proxy_request(stream, PROXY_HOST)
      hits += 1
      next_request += 0.10
      pause = next_request - vm_proxy_now
      sleep pause if pause.positive?
    end
    hits
  end
  worker.report_on_exception = false
  sleep 1
  active = vm_proxy_perf_read
  stopped = true
  hits = worker.value
  check(hits.positive?, 'The proxy fixture did not serve any keep-alive request')
  active.merge(https_requests: hits)
ensure
  stopped = true
  stream&.close
  worker&.join
end

def case_prx_19(scratch)
  snapshot = File.join(scratch, 'perf-baseline.json')
  cli('config', 'export', snapshot, '--snapshot')
  settings = JSON.parse(File.read(snapshot)).fetch('settings')
  state = cli_json('status')
  unless state.dig('connection', 'state') == 'disconnected' && !state.dig('split', 'proxy_running') &&
         Array(settings['proxyRoutes']).empty?
    raise VMFaults::Error.new('blocked', 'The overhead comparison requires a clean disconnected guest')
  end
  probe = vm_proxy_perf_read
  results = vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_https(scratch, PROXY_HOST, address)
    sleep 2
    idle = vm_proxy_perf_read
    active = vm_proxy_perf_traffic(scratch, address)
    { workload: 'loopback-socks5-tls-keepalive-10hz-v1', samples_per_mode: 4,
      sample_interval_seconds: 1, no_proxy: probe, proxy_idle: idle, proxy_active: active }
  end
  missing = %i[no_proxy proxy_idle proxy_active].flat_map do |mode|
    %i[app background_service].map do |process|
      "#{mode}.#{process}" if results.dig(mode, process, :medians, :idle_wakeups_per_second).nil?
    end.compact
  end
  unless missing.empty?
    raise VMFaults::Error.new('blocked', 'Guest did not expose all wakeup counters',
                              results.merge(unavailable_wakeup_counters: missing))
  end
  results
end
