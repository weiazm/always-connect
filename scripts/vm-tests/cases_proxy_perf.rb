# Use the same closed-loop workload for the signed PF and utun candidates.

VM_PROXY_PERF_UNITS = { 'B' => 1, 'K' => 1024, 'M' => 1024**2, 'G' => 1024**3, 'T' => 1024**4 }.freeze

def vm_proxy_perf_median(samples, key)
  values = samples.map { |sample| sample.fetch(key) }.sort
  (values[1] + values[2]) / 2.0
end

def vm_proxy_perf_samples(text, pid)
  matcher = /^\s*#{pid}\s+(\d+(?:\.\d+)?)([BKMGT])[+-]?\s+(\d+(?:\.\d+)?)%?\s+(\d+)\s*$/
  rows = text.scan(matcher)
  check(rows.size == 5, 'Expected one warm-up and four valid top samples for each process')
  samples = rows.drop(1).map do |memory, unit, cpu, idle|
    { footprint_bytes: (Float(memory) * VM_PROXY_PERF_UNITS.fetch(unit)).round,
      cpu_percent: Float(cpu), idle_wakeups_per_second: Integer(idle, 10) }
  end
  { samples: samples, medians: samples.first.keys.to_h { |key| [key, vm_proxy_perf_median(samples, key)] } }
end

def vm_proxy_perf_read
  pids = { app: vm_fault_app_pid, background_service: Integer(vm_dns_helper_pid) }
  args = pids.values.flat_map { |pid| ['-pid', pid.to_s] }
  text = Timeout.timeout(12) do
    command('/usr/bin/top', '-l', '5', '-s', '1', *args, '-stats', 'pid,mem,cpu,idlew')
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
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    vm_proxy_https(scratch, PROXY_HOST, address)
    sleep 2
    idle = vm_proxy_perf_read
    active = vm_proxy_perf_traffic(scratch, address)
    { workload: 'loopback-socks5-tls-keepalive-10hz-v1', samples_per_mode: 4,
      sample_interval_seconds: 1, no_proxy: probe, proxy_idle: idle, proxy_active: active }
  end
end
