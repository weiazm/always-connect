VM_PRX_PARALLEL_CONNECTIONS = 20
VM_PRX_ACTIVE_FOOTPRINT_LIMIT = 16 * 1024 * 1024
VM_PRX_RECOVERED_FOOTPRINT_LIMIT = 8 * 1024 * 1024

def vm_prx_21_sample(pid)
  text = command('/usr/bin/top', '-c', 'n', '-l', '4', '-s', '1', '-pid', pid, '-stats', 'pid,th,mem')
  rows = text.lines.map(&:split).select { |fields| fields.first == pid }.drop(1)
  check(rows.size == 3 && vm_dns_helper_pid == pid, 'The background service changed during resource sampling')
  samples = rows.map do |_, threads, memory|
    amount = memory&.match(/\A(\d+(?:\.\d+)?)([BKMGT])[+-]?\z/)
    check(threads&.match?(/\A[1-9]\d*(?:\/\d+)?\z/) && amount, 'top did not expose threads and physical footprint')
    { threads: threads.to_i, footprint_bytes: (Float(amount[1]) * VM_PROXY_PERF_UNITS.fetch(amount[2])).round }
  end
  { samples: samples, threads: samples.map { |sample| sample.fetch(:threads) }.max,
    footprint_bytes: samples.map { |sample| sample.fetch(:footprint_bytes) }.sort[1] }
end

def vm_prx_21_workload(scratch, address, pid, observed)
  streams = []
  before = vm_proxy_routing_requests(scratch)
  VM_PRX_PARALLEL_CONNECTIONS.times do
    streams << fixture_stream(scratch, PROXY_HOST, address)
    vm_proxy_request(streams.last, PROXY_HOST)
  end
  observed[:socks_connects] = vm_tun_data_requests(scratch, before, 'socks5', 443)
  check(observed[:socks_connects] == VM_PRX_PARALLEL_CONNECTIONS, 'Expected 20 simultaneously open proxied connections')
  observed[:requests_per_stream] = Array.new(streams.size, 0)
  stopped = false
  worker = Thread.new do
    until stopped
      streams.each_with_index do |stream, index|
        vm_proxy_request(stream, PROXY_HOST)
        observed[:requests_per_stream][index] += 1
      end
      sleep 0.15
    end
  end
  worker.report_on_exception = false
  observed[:active] = vm_prx_21_sample(pid)
ensure
  stopped = true
  begin
    worker&.value
  ensure
    streams.each(&:close)
  end
end

def case_prx_21(scratch)
  observed = {}
  vm_case_proxy_fixture(scratch) do
    vm_proxy_on
    address = address_after_rule_change(PROXY_HOST, synthetic: true)
    check(vm_proxy_route_tun(address), 'The workload must go through the product proxy interface')
    pid = vm_dns_helper_pid
    idle = observed[:idle] = vm_prx_21_sample(pid)
    vm_prx_21_workload(scratch, address, pid, observed)
    check(observed.fetch(:requests_per_stream).min >= 2, 'Every open connection must exchange data during sampling')
    active = observed.fetch(:active)
    observed[:thread_growth] = active.fetch(:threads) - idle.fetch(:threads)
    observed[:active_footprint_growth] = active.fetch(:footprint_bytes) - idle.fetch(:footprint_bytes)
    wait_until(18, 'The background-service threads or physical footprint did not return near idle') do
      recovered = observed[:recovered] = vm_prx_21_sample(pid)
      observed[:recovered_footprint_growth] = recovered.fetch(:footprint_bytes) - idle.fetch(:footprint_bytes)
      recovered.fetch(:threads) <= idle.fetch(:threads) + 4 &&
        observed[:recovered_footprint_growth] <= VM_PRX_RECOVERED_FOOTPRINT_LIMIT
    end
    check(observed[:thread_growth] <= 26, 'More than 26 additional threads were used for the 20 connections')
    check(observed[:active_footprint_growth] <= VM_PRX_ACTIVE_FOOTPRINT_LIMIT,
          'The active physical footprint grew by more than 16 MiB')
  end
  observed
rescue VMFaults::Error
  raise
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed)
end
