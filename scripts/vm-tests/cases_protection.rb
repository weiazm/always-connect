# Loaded by the registered guest runner, with lifecycle and fault helpers.
# The detached root observer reads PF and captures on the dedicated guest only.

require 'ipaddr'
require 'socket'
require 'timeout'

PROTECTION_TARGET = '192.0.2.29'.freeze
PROTECTION_DNS_SERVERS = %w[1.1.1.1 8.8.8.8 9.9.9.9].freeze

def protection_blocked(message)
  raise VMFaults::Error.new('blocked', message)
end

def protection_message(id, name, seconds: 8)
  lifecycle_wait(id, "#{name}.reply", seconds)
  reply = JSON.parse(File.read(File.join(lifecycle_case_dir(id), "#{name}.reply")))
  check(!reply.key?('error'), "Guest observation #{name} failed: #{reply['error']}")
  reply
end

def protection_request(id, name, seconds: 8)
  lifecycle_mark(id, "#{name}.request")
  protection_message(id, name, seconds: seconds)
end

def protection_hold
  cli('drop-protection', 'on')
  cli('connect')
  cli('wait', '--until', 'holding', '--timeout', '30')
  status = cli_json('status')
  check(status.fetch('connection').fetch('engine') == 'own' &&
        status.fetch('drop_protection').fetch('holding') == true, 'The own connection did not enter holding')
end

def protection_anchor(id, sample)
  reply = protection_request(id, sample)
  rules = reply.fetch('rules')
  blocks = reply.fetch('block_rules')
  check(rules.is_a?(Integer) && blocks.is_a?(Integer) && blocks.between?(0, rules), 'PF observer returned invalid counts')
  reply
end

def protection_block_rules(id, sample)
  rules = protection_anchor(id, sample)
  check(rules.fetch('block_rules').positive?, 'The holding guest had no protection block rules')
  rules
end

def protection_https(address, seconds: 2)
  https_probe('--ipv4', '--resolve', "#{PROBE_HOST}:443:#{address}", '--max-time', seconds.to_s).last.exitstatus
end

def protection_curl_is_blocked(code)
  LIFECYCLE_CURL_NETWORK_FAILURES.include?(code)
end

def protection_dns_query(server, name, seconds)
  Open3.capture3('/usr/bin/dig', '-4', '-p', '53', '+notcp', '+ignore',
                 "+time=#{seconds}", '+tries=1', "@#{server}", name, 'A')
end

def protection_no_dns(server, name = 'example.org')
  answer, error, result = protection_dns_query(server, name, 2)
  reply = answer + error
  check(result.exitstatus == 9 && !reply.match?(/status:\s*[A-Z]+/) &&
        reply.match?(/no servers could be reached|timed out/i), 'The held DNS query did not end without a reply')
  result.exitstatus
end

def protection_dns_baseline(servers = PROTECTION_DNS_SERVERS, name: 'example.org', expected_address: nil)
  trials = []
  servers.each do |server|
    answer, error, result = protection_dns_query(server, name, 3)
    control = { server: server, exit: result.exitstatus, rcode: answer[/status:\s*([A-Z0-9]{1,16})\b/, 1],
                answer_count: answer[/ANSWER:\s*(\d+)/, 1]&.to_i,
                no_reply_reported: (answer + error).match?(/no servers could be reached|timed out/i) }
    expected = expected_address.nil? || answer.lines.any? { |line| line.split.last(2) == ['A', expected_address] }
    return control if expected && result.success? && control[:rcode] == 'NOERROR' && control[:answer_count].to_i.positive?

    trials << control
  end
  trials.each { |trial| trial.delete(:server) } if expected_address
  raise VMFaults::Error.new('blocked', 'No UDP DNS control returned the expected answer', dns_controls: trials)
end

def protection_app_pid
  pids, _, status = Open3.capture3('/usr/bin/pgrep', '-u', Process.uid.to_s, '-fx', Regexp.escape(APP_EXECUTABLE))
  return nil if status.exitstatus == 1

  check(status.success? && pids.strip.match?(/\A[1-9][0-9]*\z/), 'The guest App process could not be identified')
  Integer(pids.strip, 10)
end

def protection_disconnect_trace(id, requested, status)
  filters = {
    'helper' => [
      /\Astate=\d+ spawning openconnect \(attempt \d+/,
      /\Astate=\d+ (?:连接在隧道建立前中断|无法到达 VPN 网关|VPN 网关拒绝连接|连接 VPN 网关超时)/,
      /\Astate=\d+/,
      /\Aterminal=(?:stoppedManual|authFailure|attemptsExhausted|componentMissing|approvalDeclined)/,
      /\Apath check \((?:重试前|换网|断开|网关探测)\)/
    ],
    'relay' => [
      /\Aapp state: [a-zA-Z]+ -> [a-zA-Z]+/,
      /\Alogin: (?:relay ready|asking the service to start the engine|the service took the connect|step failed)/
    ]
  }
  lines = filters.each_with_object({}) do |(source, patterns), result|
    log = cli_json('logs', '--source', source, '--since', '1m').fetch('result').fetch('lines')
    result[source] = log.map do |line|
      stamp, message = line.split(' ', 2)
      next unless stamp&.match?(/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\z/)

      offset = Time.iso8601(stamp).to_i - requested.to_i
      event = patterns.lazy.map { |pattern| message&.[](pattern) }.find(&:itself)
      { seconds_from_disconnect: offset, event: event } if event && offset.between?(-15, 15)
    end.compact
  end
  lifecycle_mark(id, 'disconnect-trace.json', requested_at: requested.utc.iso8601(3),
                 state_after_timeout: status.fetch(:connection), holding_after_timeout: status.fetch(:holding), logs: lines)
rescue StandardError => error
  lifecycle_mark(id, 'disconnect-trace.json', capture_error: error.class.name)
end

def protection_disconnect(id, seconds)
  requested = Time.now
  cli('disconnect')
  cli('wait', '--until', 'direct', '--timeout', seconds.to_s)
rescue GuestCommandFailed => error
  status = lifecycle_status
  if %w[DROP-11 OWN-01 OWN-03 OFF-01].include?(id) &&
     !File.file?(File.join(lifecycle_case_dir(id), 'disconnect-trace.json'))
    protection_disconnect_trace(id, requested, status)
  end
  raise "#{safe_error(error.message)} (state=#{status.fetch(:connection)}, holding=#{status.fetch(:holding)})"
end

def protection_cleanup(id, address)
  unless protection_app_pid
    command('/usr/bin/open', '-g', APP)
    wait_until(22, 'Could not reopen the guest App for guarded rollback') { Open3.capture3(CLI, 'version').last.success? }
  end
  protection_disconnect(id, 12)
  wait_until(8, 'The guest did not recover HTTPS for guarded rollback') { protection_https(address).zero? }
  if %w[DROP-05 DROP-06].include?(id) && !https_probe('--head', '--max-time', '2').last.success? &&
     File.file?(File.join(lifecycle_case_dir(id), 'capture-result.reply'))
    # ipconfig restores an address, but it may leave a temporary service
    # without the original system resolver. Restore the configured NAT service
    # only after the packet capture and blocked-access assertions are done.
    protection_request(id, 'restore-dhcp-service', seconds: 28)
    wait_until(20, 'The guest system DNS and HTTPS did not recover for guarded rollback') do
      https_probe('--head', '--max-time', '2').last.success?
    end
  end
rescue StandardError => error
  raise GuestCleanupIncomplete, "Guest protection recovery failed: #{safe_error(error.message)}"
end

def protection_guard(scratch, id, seconds: 140)
  lifecycle_require_host(id)
  protection_message(id, 'observer')
  ip = system_ipv4(PROBE_HOST).find(&:ipv4?)
  protection_blocked('Public HTTPS control is unavailable before the hold') unless ip && protection_https(ip, seconds: 6).zero?
  outcome = nil
  receipt = vm_fault_run(scratch, seconds: seconds, offline: 35) do |finish|
    failure = nil
    begin
      cli('config', 'set', 'general.auto_connect_on_launch', 'off')
      cli('config', 'set', 'local.on_demand_enabled', 'off')
      cli('config', 'set', 'general.auto_lan', 'on')
      cli('config', 'set', 'cisco.server', JSON.generate([{ name: 'VPN-A', address: PROTECTION_TARGET }]))
      cli('mode', 'set', 'own')
      cli('server', 'select', 'VPN-A')
      command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', 'vm-fixture')
      outcome = yield ip
    rescue StandardError => error
      failure = error
      raise
    ensure
      begin
        protection_cleanup(id, ip)
      rescue GuestCleanupIncomplete => error
        raise unless failure

        raise GuestCleanupIncomplete, "#{error.message}. Case failed with #{safe_error(failure.message)}"
      end
    end
    finish.call
  end
  outcome.merge(guarded_run_exit: receipt.fetch(:exit))
end

def protection_release(id, sample, address, *action)
  began = lifecycle_now
  cli(*action)
  name = "released-#{sample}"
  lifecycle_mark(id, "#{name}.request")
  reply_path = File.join(lifecycle_case_dir(id), "#{name}.reply")
  http = nil
  loop do
    remaining = 5.0 - (lifecycle_now - began)
    check(remaining.positive?, 'HTTPS and an empty anchor were not both observed within five seconds')
    http = protection_https(address, seconds: remaining.clamp(0.001, 0.8).round(3)) unless http == 0
    if http == 0 && File.file?(reply_path)
      anchor = protection_message(id, name, seconds: remaining)
      elapsed = lifecycle_now - began
      check(elapsed <= 5 && anchor.fetch('rules') == 0 && anchor.fetch('block_rules') == 0,
            'Recovery did not restore direct HTTPS and an empty anchor within five seconds')
      return { https_exit: http, anchor_rules: anchor.fetch('rules'), seconds: elapsed.round(3) }
    end
    sleep 0.08
  end
end

def protection_dns_interface(target)
  command('/sbin/route', '-n', 'get', target)[/^\s*interface:\s*(en[0-9]+)\s*$/, 1]
end

def case_drop_01(scratch)
  id = 'DROP-01'
  protection_guard(scratch, id) do |address|
    peer_config = File.join(lifecycle_case_dir(id), 'peer-dns.json')
    peer = IPAddr.new(JSON.parse(File.read(peer_config)).fetch('address')) if File.file?(peer_config)
    name = peer ? 'vm-local.example' : 'example.org'
    expected = '203.0.113.33' if peer
    servers = peer ? [peer.to_s] : PROTECTION_DNS_SERVERS
    if peer
      check(peer.ipv4? && peer.private? && !peer.loopback?, 'Expected the dedicated peer IPv4 address')
      interface = protection_dns_interface('default')
      check(interface && protection_dns_interface(peer.to_s) == interface, 'The DNS peer must be reached through the physical interface')
    end
    dns_control = protection_dns_baseline(servers, name: name, expected_address: expected)
    protection_hold
    anchor = protection_block_rules(id, 'held-0')
    https = protection_https(address)
    check(protection_curl_is_blocked(https), 'Public HTTPS did not fail at transport while holding')
    if peer
      check(protection_dns_interface(peer.to_s) == interface, 'The DNS peer route left the physical interface while holding')
    end
    dns = protection_no_dns(dns_control.fetch(:server), name)
    check(lifecycle_status.fetch(:holding) == true, 'The hold ended during the denial probes')
    recovered = protection_release(id, 0, address, 'disconnect')
    if peer
      protection_dns_baseline(servers, name: name, expected_address: expected)
      dns_control.delete(:server)
      dns_control[:physical_peer] = true
      dns_control[:responded_after_release] = true
    end
    { holding: true, anchor_rules: anchor.fetch('rules'), block_rules: anchor.fetch('block_rules'),
      dns_control: dns_control, held_https_exit: https, held_dns_exit: dns, disconnect: recovered }
  end
end

def case_drop_03(scratch)
  id = 'DROP-03'
  protection_guard(scratch, id) do |address|
    actions = { disconnect: ['disconnect'], drop_protection_off: ['drop-protection', 'off'], app_quit: ['app', 'quit'] }
    actions.each_with_index.to_h do |(label, action), index|
      cli('disconnect') if index.positive?
      cli('wait', '--until', 'direct', '--timeout', '10')
      protection_hold
      held = protection_block_rules(id, "held-#{index}")
      blocked = protection_https(address)
      check(protection_curl_is_blocked(blocked), "HTTPS was not blocked before #{label}")
      result = protection_release(id, index, address, *action)
      [label, result.merge(held_block_rules: held.fetch('block_rules'), held_https_exit: blocked)]
    end
  end
end

def protection_state_sample(id, index, address, prefix: 'sample', https: nil, anchor: nil)
  observed = lifecycle_status
  anchor ||= protection_anchor(id, "#{prefix}-#{index}")
  https ||= protection_https(address)
  after = lifecycle_status
  holding = observed.fetch(:holding)
  check([true, false].include?(holding) && after.fetch(:holding) == holding, 'Protection changed during the sampled guest state')
  if holding
    check(anchor.fetch('block_rules').positive? && protection_curl_is_blocked(https),
          'The holding status did not match PF and public HTTPS')
  else
    check(anchor.fetch('rules').zero? && https == 0, 'The direct status did not match PF and public HTTPS')
  end
  { holding: holding, anchor_rules: anchor.fetch('rules'), block_rules: anchor.fetch('block_rules'), https_exit: https }
end

def case_drop_09(scratch)
  id = 'DROP-09'
  protection_guard(scratch, id) do |address|
    protection_hold
    before = protection_state_sample(id, 0, address, prefix: 'held')
    check(before.fetch(:holding), 'The service was not holding before SIGKILL')
    restart = protection_request(id, 'restart-helper', seconds: 34)
    check(restart == { 'pid_changed' => true, 'signal' => 9 }, 'The killed background service was not replaced by launchd')
    sample = protection_state_sample(id, 0, address, prefix: 'after')
    lifecycle_mark(id, 'panel-ready', sample)
    lifecycle_wait(id, 'panel-verified', 36)
    current = protection_state_sample(id, 1, address, prefix: 'after')
    check(current.fetch(:holding) == sample.fetch(:holding), 'The console and direct observations came from different states')
    { before: before, replacement: restart, after: sample, after_console: current }
  end
end

def case_drop_08(scratch)
  id = 'DROP-08'
  protection_guard(scratch, id, seconds: 230) do |address|
    protection_hold
    before = protection_state_sample(id, 0, address, prefix: 'held')
    check(before.fetch(:holding), 'The App was not holding before SIGKILL')
    previous = protection_app_pid
    check(previous, 'Missing graphical App before SIGKILL')
    began = lifecycle_now
    Process.kill('KILL', previous)
    samples = []
    resolved_at = nil
    verified = nil
    18.times do |tick|
      pause = began + 10 * tick - lifecycle_now
      sleep pause if pause.positive?
      elapsed = lifecycle_now - began
      break if elapsed >= 180

      anchor = protection_anchor(id, "sample-#{tick}")
      https = protection_https(address)
      pid = protection_app_pid
      status = { seconds: elapsed.round(2), https_exit: https, anchor_rules: anchor.fetch('rules'),
                 app_relaunched: !pid.nil? && pid != previous }
      samples << status
      if status.fetch(:app_relaunched)
        # A pid alone does not prove the replacement has opened its signed
        # control channel and taken on the displayed network state.
        _data, _, ready = Open3.capture3(CLI, 'status', '--json')
        if ready.success?
          begin
            verified = protection_state_sample(id, tick, address, https: https, anchor: anchor)
          rescue RuntimeError
            # The re-launched App can still be attaching to the service.
            status[:app_state_consistent] = false
          end
          if verified
            resolved_at = lifecycle_now - began
            break
          end
        end
      elsif https == 0 && anchor.fetch('rules').zero?
        resolved_at = lifecycle_now - began
        break
      end
    end
    check(resolved_at && resolved_at <= 150, 'The App and PF did not agree, and direct HTTPS was not restored within 150 seconds')
    { app_sigkill: true, samples: samples, after_relaunch: verified, resolved_seconds: resolved_at.round(2) }
  end
end

def protection_capture_start(id)
  reply = protection_request(id, 'capture-start')
  gateway = IPAddr.new(reply.fetch('gateway'))
  check(reply.fetch('capture_started') == true && gateway.ipv4? && gateway.private?, 'The guest capture did not start on its NAT interface')
  gateway.to_s
end

def protection_capture_result(id, seconds: 40)
  result = protection_message(id, 'capture-result', seconds: seconds)
  check(result.fetch('outbound_packets').positive? && result.fetch('kernel_drops') == 0 &&
        result.fetch('forbidden_packets') == 0, 'The capture did not show zero forbidden packets without loss')
  result
end

def protection_ping(gateway)
  _, _, status = Open3.capture3('/sbin/ping', '-n', '-c', '1', '-W', '1000', gateway)
  check(status.success?, 'The NAT gateway did not answer the positive traffic control')
end

def case_lan_01(scratch)
  id = 'LAN-01'
  protection_guard(scratch, id) do
    key = 'general.auto_lan'
    cli('config', 'set', key, 'off')
    check(setting(key) == false, 'Turning off automatic LAN access was not saved')
    cli('config', 'set', key, 'on')
    check(setting(key) == true, 'Turning on automatic LAN access was not saved')

    route = command('/sbin/route', '-n', 'get', 'default')
    gateway = route[/^\s*gateway:\s*(\d+(?:\.\d+){3})\s*$/, 1]
    check(gateway && IPAddr.new(gateway).private?, 'Expected the dedicated guest NAT gateway')
    protection_hold
    anchor = protection_block_rules(id, 'held-0')
    protection_ping(gateway)
    check(lifecycle_status.fetch(:holding), 'Protection released before verifying LAN access')
    { saved_auto_lan_values: [false, true], block_rules: anchor.fetch('block_rules'), gateway_ping: true }
  end
end

def case_drop_02(scratch)
  id = 'DROP-02'
  protection_guard(scratch, id) do |address|
    protection_hold
    anchor = protection_block_rules(id, 'held-0')
    gateway = protection_capture_start(id)
    protection_ping(gateway)
    renewed = protection_request(id, 'renew-dhcp', seconds: 15)
    check(renewed.fetch('dhcp_ack') && renewed.fetch('address_in_lan'), 'The guest DHCP renewal was not acknowledged')
    dns = protection_no_dns(gateway)
    https = protection_https(address)
    check(protection_curl_is_blocked(https), 'Public HTTPS was not blocked during capture')
    udp = begin
      bytes = UDPSocket.open(Socket::AF_INET) { |socket| socket.send('alwaysconnect-guest-probe', 0, address.to_s, 443) }
      check(bytes.positive?, 'The ordinary public UDP probe did not reach the local socket')
      { bytes_submitted: bytes }
    rescue Errno::EPERM, Errno::EACCES, Errno::ENETUNREACH, Errno::EHOSTUNREACH => error
      { socket_error: error.class.name }
    end
    capture = protection_capture_result(id)
    check(capture.fetch('duration_seconds') >= 30 && capture.fetch('dhcp_client_packets').positive? &&
          capture.fetch('gateway_ping_packets').positive?, 'The full 30-second capture omitted DHCP or gateway ping traffic')
    check(lifecycle_status.fetch(:holding) == true, 'Holding ended during the capture')
    { block_rules: anchor.fetch('block_rules'), gateway_ping: true, renewal: renewed, gateway_dns_exit: dns,
      public_https_exit: https, public_udp: udp, capture: capture }
  end
end

def case_drop_05(scratch)
  id = 'DROP-05'
  protection_guard(scratch, id, seconds: 190) do |address|
    protection_hold
    before = protection_block_rules(id, 'held-0')
    fault = VMFaults.with_fault('link-down', seconds: 30) do |lease|
      applied = lease.applied
      check(applied.values_at('interface_up', 'physical_default_present') == [false, false],
            'The 30-second link-down injection was not verified')
      restored = lease.wait
      check(restored.fetch('trigger') == 'deadline' && restored.fetch('interface_up') == true &&
            restored.fetch('same_default_route') == true && restored.fetch('ipv4_present') == true,
            'The guest interface did not return when the link-down fault expired')
      { applied: applied, restored: restored }
    end
    check(lifecycle_status.fetch(:holding) == true, 'The guest did not stay holding after the link returned')
    gateway = protection_capture_start(id)
    protection_ping(gateway)
    first = protection_state_sample(id, 0, address, prefix: 'after')
    check(first.fetch(:holding), 'Protection was not holding during capture after the link returned')
    capture = protection_with_active_probes(address) do
      protection_capture_result(id)
    end
    check(capture.fetch('duration_seconds') >= 30 && capture.fetch('gateway_ping_packets').positive?,
          'The restored interface did not produce a full 30-second capture with a positive control')
    last = protection_state_sample(id, 1, address, prefix: 'after')
    check(last.fetch(:holding), 'The guest no longer held protection at capture end')
    { initial_block_rules: before.fetch('block_rules'), link_fault: fault, after_link_up: first,
      after_capture: last, capture: capture }
  end
end

def protection_wait_watch(output, expected)
  Timeout.timeout(8) do
    loop do
      line = output.gets
      check(line, 'The status subscription closed during the protected switch sequence')
      reply = JSON.parse(line)
      status = reply.fetch('status')
      check(reply.fetch('event') == 'status' && status.fetch('drop_protection').fetch('holding') == true,
            'The status subscription observed a gap in holding')
      return if [status.fetch('split').fetch('proxy'), status.fetch('egress').fetch('on')] == expected
    end
  end
end

def protection_with_active_probes(address)
  started = Queue.new
  stop = false
  worker = Thread.new do
    attempts = []
    until stop
      started << true if attempts.empty?
      attempts << protection_https(address, seconds: 0.45)
      sleep 0.03
    end
    attempts
  end
  Timeout.timeout(4) { started.pop }
  evidence = yield
  stop = true
  probes = worker.value
  check(probes.size >= 2 && probes.all? { |code| protection_curl_is_blocked(code) },
        'Continuous HTTPS probes did not stay blocked throughout the switches')
  evidence.merge(parallel_https_probe_exits: probes.group_by(&:itself).transform_values(&:size))
ensure
  stop = true
  worker&.join(2)
end

def case_drop_16(scratch)
  id = 'DROP-16'
  protection_guard(scratch, id, seconds: 173) do |address|
    with_proxy_fixture(scratch) do
      rule = { name: 'VM protection rule', rules: ["full:#{PROBE_HOST}"], countries: ['US'], enabled: false,
               when_unverified: 'block' }
      cli('config', 'set', 'egress.rule', JSON.generate([rule]))
      protection_hold
      anchor = protection_block_rules(id, 'held-0')
      gateway = protection_capture_start(id)
      protection_ping(gateway)
      switched = []
      protection_with_active_probes(address) do
        Open3.popen3(CLI, '--json', 'watch') do |input, output, _errors, watcher|
          input.close
          begin
            protection_wait_watch(output, [false, false])
            [
              [['split', 'proxy', 'on'], [true, false]],
              [['egress', 'set', 'on'], [true, true]],
              [['split', 'proxy', 'off'], [false, true]],
            ].each do |action, flags|
              cli(*action)
              protection_wait_watch(output, flags)
              https = protection_https(address, seconds: 1)
              check(protection_curl_is_blocked(https), "Public HTTPS opened during #{action.join(' ')}")
              switched << { action: action.join(' '), proxy_on: flags[0], egress_on: flags[1], holding: true, https_exit: https }
            end
            protection_ping(gateway)
            lifecycle_mark(id, 'capture-stop.request')
            capture = protection_capture_result(id, seconds: 8)
            if capture.fetch('gateway_ping_packets') < 2
              raise VMFaults::Error.new('fail', 'The capture did not include both gateway control pings',
                                        capture: capture, successful_ping_commands: 2)
            end
            state = lifecycle_status
            check(state.fetch(:holding) == true && watcher.alive?, 'Holding or its subscription ended during capture')
            # Consume status events buffered between the last switch and the
            # capture end. A transient release has to fail the case as well.
            while IO.select([output], nil, nil, 0)
              line = output.gets
              check(line && JSON.parse(line).dig('status', 'drop_protection', 'holding') == true,
                    'The final capture interval contained a release or lost subscription')
            end
            { initial_block_rules: anchor.fetch('block_rules'), switches: switched, capture: capture }
          ensure
            Process.kill('TERM', watcher.pid) if watcher.alive?
          end
        end
      end
    ensure
      cli('disconnect')
      cli('config', 'set', 'egress.rule', '[]')
    end
  end
end
