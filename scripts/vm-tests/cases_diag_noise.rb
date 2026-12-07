# Both workloads address the product DNS forwarder. Fresh names avoid a cache-only test.
VM_DIAG_NOISE_ROWS = %w[helper.version connection.local dns.forwarder dns.custom proxy.tun proxy.health].freeze

def vm_diag_noise_worker(prefix, observations, stopped)
  Thread.new do
    count = 0
    until stopped.call
      started = vm_proxy_now
      name = "vm-#{prefix}-#{count}.example"
      answers = vm_dns_a(vm_dns_dig(name, options: ['+time=2']))
      observations << { name: name, started: started, finished: vm_proxy_now, answers: answers }
      count += 1
      sleep 0.025
    end
  end.tap { |worker| worker.report_on_exception = false }
end

def vm_diag_noise_checkups(scratch, observed)
  noise = { fast: [], burst: [] }
  intervals = []
  stopped = false
  workers = noise.map { |prefix, events| vm_diag_noise_worker(prefix, events, -> { stopped }) }
  begin
    wait_until(8, 'The DNS workload did not start on both routes') do
      workers.each { |worker| worker.value unless worker.alive? }
      noise.values.all? { |events| !events.empty? }
    end
    3.times do
      started = vm_proxy_now
      rows = smoke_checkup_rows
      intervals << [started, vm_proxy_now]
      passed = rows.select { |row| row.fetch('passed') }.map { |row| row.fetch('id') }
      dns = vm_dns_diag(scratch)
      state = cli_json('status')
      observed.fetch(:checkups) << { count: rows.size, ids: rows.map { |row| row.fetch('id') }.sort,
                                    core_passed: VM_DIAG_NOISE_ROWS & passed, dns_health: state.fetch('dns_health'),
                                    all_failing: dns.fetch(:all_failing) }
      check(state.dig('split', 'proxy_running') == true, 'Only-proxy mode stopped during DNS traffic')
      sleep 0.15
    end
  ensure
    stopped = true
    workers.each(&:join)
  end
  observed[:overlap] = intervals.map do |started, finished|
    noise.transform_values do |events|
      events.count { |event| event.fetch(:started) <= finished && event.fetch(:finished) >= started }
    end
  end
  noise
end

def vm_diag_noise_answered_names(directory)
  vm_proxy_dns_queries(directory).select { |event| event['type'] == 1 && event.fetch('reply_bytes').positive? }
                                 .to_h { |event| [event.fetch('name'), true] }
end

def case_diag_13(scratch)
  observed = { checkups: [] }
  physical, = vm_dns_system_peer
  vm_case_proxy_fixture(scratch, sites: [PROXY_RULE, 'keyword:vm-burst-']) do
    # Start the new DNS route with no prior success in the product health window.
    %w[primary backup].each { |peer| vm_dns_control(scratch, peer, mode: 'down') }
    vm_dns_start(VM_DNS_PLAIN)
    check(vm_dns_dig(PROXY_HOST).fetch(:rcode) == 'timeout', 'Neither stopped DNS peer should reply')
    observed[:outage_all_failing] = vm_dns_diag(scratch).fetch(:all_failing)
    observed[:outage_status] = cli_json('status').fetch('dns_health')
    check(observed[:outage_all_failing] && observed[:outage_status] == 'failing',
          'An actual all-peer DNS failure did not appear in status')
    vm_dns_control(scratch, 'backup', mode: 'normal')
    address = vm_dns_synthetic(vm_dns_dig(PROXY_HOST))
    vm_proxy_https(scratch, PROXY_HOST, address)
    vm_dns_control(scratch, 'primary', mode: 'normal')

    noise = vm_diag_noise_checkups(scratch, observed)
    observed[:queries] = noise.transform_values(&:size)
    physical_names = vm_diag_noise_answered_names(physical)
    proxy_names = vm_diag_noise_answered_names(scratch)
    observed[:physical_answers] = noise.fetch(:fast).count do |event|
      event.fetch(:answers) == ['203.0.113.36'] && physical_names[event.fetch(:name)]
    end
    observed[:proxy_answers] = noise.fetch(:burst).count do |event|
      answers = event.fetch(:answers)
      answers.size == 1 && SYNTHETIC.include?(IPAddr.new(answers.first)) && proxy_names[event.fetch(:name)]
    end
    check(observed[:physical_answers].positive? && observed[:proxy_answers].positive? &&
          observed.fetch(:overlap).all? { |counts| counts.values.all?(&:positive?) },
          'Both DNS workloads must overlap every checkup and return real answers')
    samples = observed.fetch(:checkups)
    check(samples.map { |sample| sample.fetch(:ids) }.uniq.size == 1 &&
          samples.all? { |sample| sample.fetch(:core_passed) == VM_DIAG_NOISE_ROWS },
          'Checkup rows changed or a core check failed under DNS load')
    check(samples.all? { |sample| !sample.fetch(:all_failing) && sample.fetch(:dns_health) == 'no_alert' },
          'CLI status retained a DNS alert after the proxy route recovered')
  end
  observed
rescue VMFaults::Error
  raise
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end
