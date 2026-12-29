# Loaded by the guarded guest runner after proxy_checks.rb. The runner wraps
# each case in alwaysconnect run with a fresh scratch directory. Cases using
# the physical resolver need system-dns with the optional control directory
# passed to both the launchd job and this runner as ALWAYSCONNECT_VM_SYSTEM_DNS_DIR.

require 'resolv'

VM_DNS_PLAIN = { primary: '192.0.2.53', backup: '198.51.100.53' }.freeze
VM_DNS_HTTPS = { primary: 'https://vm-dns-primary.example/dns-query',
                 backup: 'https://vm-dns-backup.example/dns-query', doh: true }.freeze
VM_DNS_LOCAL = 'vm-local.example'.freeze
VM_DNS_LOCAL_IP = '203.0.113.32'.freeze
VM_DNS_PARALLEL_IP = '203.0.113.36'.freeze

def vm_dns_dig(name, type = 'A', server: '127.0.0.1', port: 53, options: [])
  output, error, status = Open3.capture3('/usr/bin/dig', "@#{server}", '-p', port.to_s, name, type,
                                         '+time=6', '+tries=1', '+nosearch', '+noall', '+comments', '+answer', '+stats',
                                         *options)
  if status.exitstatus == 9 && (output + error).match?(/no servers could be reached|timed out/i)
    return { rcode: 'timeout', answers: [], bytes: 0 }
  end
  code = output[/\bstatus: (\w+)/, 1]
  count = output[/\bANSWER: (\d+)/, 1]
  bytes = output[/MSG SIZE\s+rcvd: (\d+)/, 1]
  answers = output.scan(/^([^;\s]\S*)\s+\d+\s+IN\s+(\S+)\s+(.+)$/).map do |owner, rrtype, value|
    [owner.downcase, rrtype, value]
  end
  check(status.success? && code && bytes && count && answers.size == count.to_i,
        "dig did not produce a complete #{type} result")
  { rcode: code, answers: answers, bytes: bytes.to_i }
end

def vm_dns_a(reply)
  return [] unless reply[:rcode] == 'NOERROR'

  reply[:answers].select { |_, type, _| type == 'A' }.map(&:last)
end

def vm_dns_synthetic(reply)
  addresses = vm_dns_a(reply)
  check(addresses.size == 1 && SYNTHETIC.include?(IPAddr.new(addresses.first)), 'Expected a synthetic IPv4 answer')
  addresses.first
end

def vm_dns_start(config = nil)
  proxy_config('proxy.dns', config) if config
  cli('split', 'proxy', 'on')
  wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
end

def vm_dns_control(directory, peer, control)
  path = File.join(directory, "dns-#{peer}.json")
  File.write(path + '.partial', JSON.generate(control))
  File.rename(path + '.partial', path)
end

def vm_dns_events(directory, name)
  path = File.join(directory, 'dns-queries.jsonl')
  return [] unless File.file?(path)

  File.readlines(path).select { |line| line.end_with?("\n") }.map { |line| JSON.parse(line) }
      .select { |entry| entry.fetch('name') == name.downcase.sub(/\.$/, '') }
end

def vm_dns_diag(scratch, wait_for_health: false)
  row = proxy_dns_report(scratch)
  fields = row.match(/当前：(首选|备用)，近期全失败：(是|否)，最近错误：[^，]+，首选成功\/失败：(\d+)\/(\d+)，备用成功\/失败：(\d+)\/(\d+)，回落：(\d+) 次/)
  return nil if wait_for_health && !fields

  check(fields, 'Diagnostics did not report the active proxy DNS route')
  { protocol: row.include?('自定义DoH') ? 'doh' : 'plain',
    using: fields[1] == '首选' ? 'primary' : 'backup', all_failing: fields[2] == '是',
    primary_ok: fields[3].to_i, primary_fail: fields[4].to_i,
    backup_ok: fields[5].to_i, backup_fail: fields[6].to_i, fallback: fields[7].to_i }
end

def vm_dns_phase(scratch, phase, transport)
  down = { primary: [], backup: ['primary'], failed: %w[primary backup], recovered: ['backup'] }.fetch(phase)
  %w[primary backup].each do |peer|
    vm_dns_control(scratch, peer, mode: down.include?(peer) ? 'down' : 'normal')
  end
  before = vm_dns_events(scratch, PROXY_HOST).size
  answer = vm_dns_dig(PROXY_HOST)
  events = vm_dns_events(scratch, PROXY_HOST).drop(before)
  check(events.any? && events.all? { |row| row['transport'] == transport && row['type'] == 1 },
        'The configured DNS transport did not receive the production query')
  working = events.select { |event| event.fetch('reply_bytes').positive? }.map { |event| event.fetch('peer') }.uniq
  observation = { rcode: answer[:rcode], attempts: events.map { |event| event.fetch('peer') } }
  if phase == :failed
    check(answer[:answers].empty? && answer[:rcode] == 'timeout' && working.empty? &&
          %w[primary backup].all? { |peer| observation[:attempts].include?(peer) },
          'The query did not fail after contacting both stopped DNS peers')
  else
    expected_peer = phase == :backup ? 'backup' : 'primary'
    check(working == [expected_peer], "The #{expected_peer} DNS fixture did not supply the answer")
    observation[:address] = vm_dns_synthetic(answer)
  end

  row = vm_dns_checkup(phase)
  diag = vm_dns_diag(scratch)
  check(diag[:protocol] == (transport == 'doh' ? 'doh' : 'plain'), 'Diagnostics reported a different DNS protocol')
  case phase
  when :primary, :recovered
    check(diag[:using] == 'primary' && diag[:primary_ok].positive? && !diag[:all_failing],
          'Diagnostics did not confirm a healthy primary')
  when :backup
    check(diag[:using] == 'backup' && diag[:primary_fail].positive? && diag[:backup_ok].positive? && !diag[:all_failing],
          'Diagnostics did not confirm failover to backup')
  when :failed
    check(diag[:all_failing] && diag[:primary_fail].positive? && diag[:backup_fail].positive?,
          'Diagnostics did not record failure of both configured peers')
  end
  observation.merge(checkup: row, diagnostics: diag)
end

def vm_dns_checkup(phase)
  row = proxy_checkup.fetch('dns.custom')
  actual = row.values_at('passed', 'warning', 'informational')
  expected = { primary: [true, false, false], backup: [false, true, false],
               failed: [false, false, false], recovered: [true, false, false] }.fetch(phase)
  check(actual == expected, "Unexpected custom DNS checkup result during #{phase}")
  %i[passed warning informational].zip(actual).to_h
end

def vm_dns_proxy_phases(scratch, phases, doh: false)
  with_proxy_fixture(scratch) do
    vm_dns_start(doh ? VM_DNS_HTTPS : VM_DNS_PLAIN)
    phases.to_h { |phase| [phase, vm_dns_phase(scratch, phase, doh ? 'doh' : 'socks-tcp')] }
  end
end

def case_dns_01(scratch)
  vm_dns_proxy_phases(scratch, [:primary])
end

def case_dns_02(scratch)
  vm_dns_proxy_phases(scratch, [:backup])
end

def case_dns_04(scratch)
  vm_dns_proxy_phases(scratch, [:failed, :recovered])
end

def case_dns_05(scratch)
  healthy = vm_dns_proxy_phases(scratch, %i[primary backup], doh: true)
  # A successful answer stays in the five-minute diagnostic window. Give the
  # all-failed phase a fresh DNS session, as in DNS-04.
  Dir.mktmpdir('doh-outage-', scratch) do |outage|
    healthy.merge(vm_dns_proxy_phases(outage, %i[failed recovered], doh: true))
  end
end

def vm_dns_system_peer
  directory = ENV.fetch('ALWAYSCONNECT_VM_SYSTEM_DNS_DIR')
  server = command('/usr/sbin/ipconfig', 'getifaddr', 'en0').strip
  check(IPAddr.new(server).ipv4?, 'The guest physical DNS fixture has no IPv4 address')
  before = vm_dns_events(directory, VM_DNS_LOCAL).size
  reply = vm_dns_dig(VM_DNS_LOCAL, server: server)
  events = vm_dns_events(directory, VM_DNS_LOCAL).drop(before)
  check(vm_dns_a(reply) == [VM_DNS_LOCAL_IP] && events.any? { |event| event['peer'] == 'system' && event['type'] == 1 },
        'The controlled physical DNS fixture did not answer its positive control')
  [directory, server]
end

def case_dns_06(scratch)
  directory, = vm_dns_system_peer
  with_proxy_fixture(scratch) do
    %w[primary backup].each { |peer| vm_dns_control(scratch, peer, mode: 'down') }
    vm_dns_start(VM_DNS_PLAIN.merge(fallback: { target: 'routeDefault' }))
    before = vm_dns_diag(scratch)[:fallback]
    system_before = vm_dns_events(directory, PROXY_HOST).size
    address = vm_dns_synthetic(vm_dns_dig(PROXY_HOST))
    diag = vm_dns_diag(scratch)
    check(diag[:fallback] > before && diag[:primary_fail].positive? && diag[:backup_fail].positive?,
          'Diagnostics did not record fallback after both configured peers failed')
    system_on = vm_dns_events(directory, PROXY_HOST).size

    proxy_config('proxy.dns', VM_DNS_PLAIN)
    wait_until(3, 'The background service did not adopt the disabled fallback policy') do
      current = vm_dns_diag(scratch, wait_for_health: true)
      current && current[:fallback].zero?
    end
    events_before = vm_dns_events(scratch, PROXY_HOST).size
    answer = vm_dns_dig(PROXY_HOST)
    events = vm_dns_events(scratch, PROXY_HOST).drop(events_before)
    system_off = vm_dns_events(directory, PROXY_HOST).size
    check(answer[:rcode] == 'timeout' && answer[:answers].empty? &&
          events.map { |row| row.fetch('peer') }.uniq.sort == %w[backup primary] && system_off == system_on,
          'With fallback disabled, DNS did not fail privately after both fixture attempts')
    { enabled: { address: address, fallback_delta: diag[:fallback] - before, system_queries: system_on - system_before },
      disabled: { rcode: answer[:rcode], system_queries: system_off - system_on } }
  end
end

def vm_dns_https_hints(rdata)
  # Older dig prints TYPE65 in RFC 3597 format. Read the service parameter keys
  # so binary rendering cannot hide an IPv4 or IPv6 hint.
  return rdata.scan(/\b(?:ipv4hint|ipv6hint|key4|key6)=/i) unless rdata.start_with?('\\#')

  _, size, *words = rdata.split
  hex = words.join
  check(hex.match?(/\A[0-9a-f]+\z/i) && hex.size == Integer(size) * 2, 'Invalid HTTPS record hex')
  bytes = [hex].pack('H*')
  cursor = 2
  loop do
    label = bytes.getbyte(cursor)
    check(label && label <= 63 && cursor + label < bytes.bytesize, 'Invalid HTTPS target name')
    cursor += label + 1
    break if label.zero?
  end
  keys = []
  while cursor < bytes.bytesize
    check(cursor + 4 <= bytes.bytesize, 'Incomplete HTTPS service parameter')
    key, length = bytes.byteslice(cursor, 4).unpack('n2')
    cursor += 4 + length
    check(cursor <= bytes.bytesize, 'Invalid HTTPS service parameter length')
    keys << key if [4, 6].include?(key)
  end
  keys
end

def case_dns_10(scratch)
  host = 'vm-hinted.example'
  with_proxy_fixture(scratch, sites: ["full:#{host}"]) do |ports|
    baseline = vm_dns_dig(host, 'TYPE65', port: ports.fetch('dns'))
    check(baseline[:rcode] == 'NOERROR' && baseline[:answers].size == 1 &&
          vm_dns_https_hints(baseline[:answers].first.last).size == 2,
          'The fixture did not supply both HTTPS address hints for the positive control')
    vm_dns_start(VM_DNS_PLAIN)
    address = vm_dns_synthetic(vm_dns_dig(host))
    aaaa = vm_dns_dig(host, 'AAAA')
    https = vm_dns_dig(host, 'TYPE65')
    check(aaaa[:rcode] == 'NOERROR' && aaaa[:answers].empty?, 'Matching name did not return an empty AAAA answer')
    check(https[:rcode] == 'NOERROR' && https[:answers].all? { |_, type, value|
      %w[HTTPS TYPE65].include?(type) && vm_dns_https_hints(value).empty?
    }, 'Matching name returned unexpected HTTPS records or address hints')
    { address: address, aaaa_records: aaaa[:answers].size, https_records: https[:answers].size,
      fixture_https_hints: 2, forwarded_https_hints: 0 }
  end
end

def case_dns_11(scratch)
  directory, = vm_dns_system_peer
  with_proxy_fixture(scratch) do
    vm_dns_start(VM_DNS_PLAIN)
    before = vm_dns_events(directory, VM_DNS_LOCAL).size
    reply = vm_dns_dig(VM_DNS_LOCAL)
    system_events = vm_dns_events(directory, VM_DNS_LOCAL).drop(before)
    proxy_events = vm_dns_events(scratch, VM_DNS_LOCAL)
    check(vm_dns_a(reply) == [VM_DNS_LOCAL_IP] && system_events.any? && proxy_events.empty?,
          'An unmatched name did not resolve exclusively through the physical DNS fixture')
    { address: vm_dns_a(reply).first, system_queries: system_events.size, proxy_queries: proxy_events.size }
  end
end

def case_dns_12(scratch)
  _, server = vm_dns_system_peer
  name = 'vm-records.example'
  types = %w[A AAAA TYPE65 MX TXT PTR SRV]
  with_proxy_fixture(scratch) do
    vm_dns_start
    counts = types.to_h do |type|
      baseline = vm_dns_dig(name, type, server: server)
      forwarded = vm_dns_dig(name, type)
      check(baseline[:rcode] == 'NOERROR' && baseline[:answers].size == (type == 'AAAA' ? 0 : 1) &&
            forwarded.values_at(:rcode, :answers) == baseline.values_at(:rcode, :answers),
            "Forwarded #{type} did not match the physical fixture")
      [type, forwarded[:answers].size]
    end
    missing = 'vm-missing.example'
    codes = [vm_dns_dig(missing, server: server), vm_dns_dig(missing)].map { |reply| reply[:rcode] }
    check(codes == %w[NXDOMAIN NXDOMAIN], 'The forwarder did not preserve NXDOMAIN')
    punycode = 'xn--bcher-kva.example'
    plain = vm_dns_dig(punycode, server: server)
    check(vm_dns_a(plain) == ['203.0.113.34'] && vm_dns_a(vm_dns_dig(punycode)) == vm_dns_a(plain),
          'The forwarder did not preserve the punycode name answer')
    # A site no rule matches still loses what would lead around the rules: its
    # IPv6 addresses (DESIGN §28.3) and the hints in its HTTPS record (§42).
    hinted = 'vm-hinted.example'
    ipv6 = [vm_dns_dig(hinted, 'AAAA', server: server), vm_dns_dig(hinted, 'AAAA')]
    https = [vm_dns_dig(hinted, 'TYPE65', server: server), vm_dns_dig(hinted, 'TYPE65')]
    check(ipv6.first[:answers].size == 1 && vm_dns_https_hints(https.first[:answers].first.last).size == 2,
          'The fixture did not supply an IPv6 address and both address hints')
    check(ipv6.last[:rcode] == 'NOERROR' && ipv6.last[:answers].empty?, 'An unmatched name kept its IPv6 address')
    check(https.last[:rcode] == 'NOERROR' && https.last[:answers].size == 1 &&
          vm_dns_https_hints(https.last[:answers].first.last).empty?,
          "An unmatched name lost its HTTPS record or kept its address hints: #{https.last.inspect}")
    addresses = [PROXY_HOST, PROXY_HOST.upcase, PROXY_HOST + '.'].map { |host| vm_dns_synthetic(vm_dns_dig(host)) }
    check(addresses.uniq.size == 1, 'Case or a trailing dot changed a matching name’s synthetic address')
    { records: counts, missing: codes.last, unmatched_aaaa: 0, unmatched_https_hints: 0,
      punycode_address: vm_dns_a(plain).first, matched_address: addresses.first }
  end
end

def case_dns_13(scratch)
  directory, server = vm_dns_system_peer
  host = 'vm-large.example'
  vm_dns_control(directory, 'system', names: { host => { mode: 'truncate' } })
  with_proxy_fixture(scratch) do
    vm_dns_start
    before = vm_dns_events(directory, host).size
    baseline = vm_dns_dig(host, 'TXT', server: server, options: ['+noedns'])
    direct = vm_dns_events(directory, host).drop(before)
    forwarded = vm_dns_dig(host, 'TXT', options: ['+noedns'])
    through_forwarder = vm_dns_events(directory, host).drop(before + direct.size)
    check(baseline[:rcode] == 'NOERROR' && baseline[:answers].size == 1 && baseline[:bytes] > 512 &&
          forwarded.values_at(:rcode, :answers, :bytes) == baseline.values_at(:rcode, :answers, :bytes),
          'The forwarder did not deliver the entire DNS answer')
    [direct, through_forwarder].each do |events|
      check(events.map { |row| row['transport'] } == %w[udp tcp] &&
            events.map { |row| row['truncated'] } == [true, false] && events.last['reply_bytes'] == baseline[:bytes],
            'The client did not retry the truncated UDP answer over TCP')
    end
    { answer_bytes: forwarded[:bytes], dig_transports: %w[udp tcp], forwarder_upstream_transports: %w[udp tcp] }
  end
ensure
  FileUtils.rm_f(File.join(directory, 'dns-system.json')) if directory
end

def vm_dns_clock
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

# `resend:` asks again at that interval for whatever is still unanswered, as a
# real resolver does when the forwarder drops queries beyond its limit.
def vm_dns_batch(prefix, count, seconds, resend: nil)
  names = count.times.to_h { |id| [id, "vm-#{prefix}-#{id}.example"] }
  expected = names.dup
  answers = 0
  failures = 0
  rounds = 0
  started = vm_dns_clock
  socket = UDPSocket.new
  socket.connect('127.0.0.1', 53)
  until expected.empty?
    elapsed = vm_dns_clock - started
    break if elapsed >= seconds

    if rounds.zero? || (resend && elapsed >= rounds * resend)
      rounds += 1
      expected.each do |id, name|
        query = Resolv::DNS::Message.new(id)
        query.rd = 1
        query.add_question(name, Resolv::DNS::Resource::IN::A)
        socket.send(query.encode, 0)
      end
    end
    pause = [seconds, resend ? rounds * resend : seconds].min - (vm_dns_clock - started)
    next unless IO.select([socket], nil, nil, [pause, 0].max)

    reply = Resolv::DNS::Message.decode(socket.recv(4096))
    name = names[reply.id]
    check(name && reply.qr == 1 && reply.question.map { |question, _| question.to_s } == [name],
          'Received an unrelated DNS reply during the batch')
    first = expected.delete(reply.id)
    check(first || rounds > 1, 'Received a duplicate DNS reply during the batch')
    next unless first
    if reply.rcode == 0
      addresses = reply.answer.map { |_, _, resource| resource.address.to_s }
      check(addresses == [VM_DNS_PARALLEL_IP], 'Received the wrong A answer during the batch')
      answers += 1
    else
      check(reply.answer.empty?, 'DNS failure included an unexpected answer')
      failures += 1
    end
  end
  { sent: count, answered: answers, failed: failures, timed_out: expected.size, rounds: rounds,
    elapsed_ms: ((vm_dns_clock - started) * 1000).round(2) }
ensure
  socket&.close
end

def case_dns_15(scratch)
  directory, = vm_dns_system_peer
  slow_host = 'vm-slow.example'
  vm_dns_control(directory, 'system', names: { slow_host => { mode: 'delay', seconds: 10 } })
  slow = nil
  with_proxy_fixture(scratch) do
    vm_dns_start
    before = vm_dns_events(directory, slow_host).size
    slow = UDPSocket.new
    slow.connect('127.0.0.1', 53)
    query = Resolv::DNS::Message.new(1)
    query.rd = 1
    query.add_question(slow_host, Resolv::DNS::Resource::IN::A)
    slow.send(query.encode, 0)
    wait_until(2, 'The delayed DNS query did not reach the fixture') do
      vm_dns_events(directory, slow_host).drop(before).any? { |event| event['delay_ms'] == 10_000 }
    end
    batch = vm_dns_batch('fast', 20, 1)
    check(batch[:answered] == 20 && batch[:elapsed_ms] <= 1000 && !IO.select([slow], nil, nil, 0),
          'Other names did not all resolve within one second while the slow query was pending')
    batch.merge(slow_delay_seconds: 10)
  end
ensure
  slow&.close
  FileUtils.rm_f(File.join(directory, 'dns-system.json')) if directory
end

def vm_dns_helper_pid
  job = command('/bin/launchctl', 'print', 'system/com.alwaysconnect.app.helper')
  pid = job[/^\s*pid = ([1-9]\d*)\s*$/, 1]
  check(pid, 'The background service is not running')
  pid
end

def vm_dns_footprint(pid)
  sample = command('/usr/bin/top', '-l', '1', '-pid', pid, '-stats', 'pid,mem')
  amount = sample[/^\s*#{pid}\s+(\d+[BKMGT])\s*[+-]?\s*$/, 1]
  check(amount, 'top did not report the background service physical footprint')
  amount
end

def case_dns_16(scratch)
  vm_dns_system_peer
  with_proxy_fixture(scratch) do
    vm_dns_start
    pid = vm_dns_helper_pid
    before = vm_dns_footprint(pid)
    # The forwarder answers 64 at a time and drops the rest (dns_forwarder.rs
    # MAX_INFLIGHT). With one retry a second every name still has to resolve.
    batch = vm_dns_batch('burst', 500, 20, resend: 1)
    unless batch[:answered] == 500
      raise VMFaults::Error.new('fail', 'Some names in the burst never resolved, even when asked again', batch)
    end
    check(vm_dns_helper_pid == pid && proxy_running? && vm_dns_a(vm_dns_dig(VM_DNS_LOCAL)) == [VM_DNS_LOCAL_IP],
          'The background service did not survive the DNS burst')
    batch.merge(helper_pid: pid.to_i, footprint_before: before, footprint_after: vm_dns_footprint(pid))
  end
end

def case_dns_17(scratch)
  directory = lifecycle_case_dir('DNS-17')
  server = '192.0.2.54' # DNS_SWITCH_ADDRESS on the guest NAT interface

  before_control = vm_dns_events(directory, VM_DNS_LOCAL).size
  control = vm_dns_dig(VM_DNS_LOCAL, server: server)
  control_events = vm_dns_events(directory, VM_DNS_LOCAL).drop(before_control)
  check(vm_dns_a(control) == [VM_DNS_LOCAL_IP] && control_events.any? { |row|
    row.values_at('peer', 'type', 'reply_bytes') == ['system', 1, control.fetch(:bytes)]
  }, 'The unused replacement resolver did not answer its positive control')

  with_proxy_fixture(scratch) do
    check(cli_json('status').dig('connection', 'state') == 'disconnected', 'The resolver change requires only-proxy mode')
    vm_dns_start
    matched_before = vm_dns_synthetic(vm_dns_dig(PROXY_HOST))
    VMFaults.with_fault('dns-servers', seconds: 45, parameters: [server]) do |lease|
      applied = lease.applied
      check(applied.fetch('injected_value_present') == true && applied.fetch('static_entries') == 1,
            'The guest did not install the replacement DNS server')
      # Use a separate name while the system notification reaches the service,
      # then measure one query for each of the two registered paths.
      probe_name = 'vm-slow.example'
      before_probe = vm_dns_events(directory, probe_name).size
      wait_until(15, 'The running forwarder did not switch to the new physical DNS server') do
        answer = vm_dns_dig(probe_name, options: ['+time=1'])
        vm_dns_a(answer) == ['203.0.113.35'] && vm_dns_events(directory, probe_name).size > before_probe
      end
      before = vm_dns_events(directory, VM_DNS_LOCAL).size
      before_matched = vm_dns_events(directory, PROXY_HOST).size
      direct = vm_dns_dig(VM_DNS_LOCAL, options: ['+noedns'])
      check(vm_dns_a(direct) == [VM_DNS_LOCAL_IP], 'The unmatched name did not return the replacement fixture address')
      requests = vm_dns_events(directory, VM_DNS_LOCAL).drop(before)
      check(requests.any? { |row| row.values_at('peer', 'type', 'reply_bytes') == ['system', 1, direct.fetch(:bytes)] },
            'No matching successful query was recorded by the replacement resolver')
      check(vm_dns_events(scratch, VM_DNS_LOCAL).empty?, 'An unmatched name went to the proxy fixture DNS')
      matched = vm_dns_synthetic(vm_dns_dig(PROXY_HOST))
      check(vm_dns_events(directory, PROXY_HOST).size == before_matched && proxy_running?,
            'The matching name reached the replacement resolver or the proxy stopped')

      restored = lease.restore
      check(restored.fetch('trigger') == 'requested' && restored.fetch('injected_value_present') == false,
            'The original physical resolver settings did not return')
      { applied: applied, unmatched_address: vm_dns_a(direct).first,
        new_dns_queries: requests, matched_before: matched_before, matched_after: matched, restored: restored }
    end
  end
end

def case_dns_18(scratch)
  with_proxy_fixture(scratch) do
    vm_dns_start(VM_DNS_PLAIN)
    vm_dns_synthetic(vm_dns_dig(PROXY_HOST))
    path = File.join(scratch, 'dns-redaction.txt')
    cli('diag', 'export', path)
    report = File.read(path)
    check(report.include?('- 代理 1：自定义普通 DNS'), 'The report omitted the configured proxy DNS route')
    canaries = [PROXY_NAME, '127.0.0.1', *VM_DNS_PLAIN.values]
    check(canaries.none? { |canary| report.include?(canary) }, 'The diagnostic report exposed a fixture value')
    { expected_dns_row: true, canaries_checked: canaries.size, leaked: 0 }
  end
end

def case_dns_22(scratch)
  with_proxy_fixture(scratch) do
    vm_dns_start(VM_DNS_HTTPS)
    vm_dns_control(scratch, 'primary', mode: 'delay', seconds: 0.7)
    primary = vm_dns_checkup(:primary)
    vm_dns_control(scratch, 'primary', mode: 'delay', seconds: 2.3)
    vm_dns_control(scratch, 'backup', mode: 'delay', seconds: 0.7)
    backup = vm_dns_checkup(:backup)
    %w[primary backup].each { |peer| vm_dns_control(scratch, peer, mode: 'wrong-id') }
    failed = vm_dns_checkup(:failed)
    { delayed_primary: primary, delayed_backup: backup, invalid_replies: failed }
  end
end

public :case_dns_01, :case_dns_02, :case_dns_04, :case_dns_05, :case_dns_06,
       :case_dns_10, :case_dns_11, :case_dns_12, :case_dns_13, :case_dns_15, :case_dns_16, :case_dns_17, :case_dns_18,
       :case_dns_22
