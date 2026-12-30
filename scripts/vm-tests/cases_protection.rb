# Loaded by the registered guest runner, with lifecycle and fault helpers.
# The detached root observer reads PF and captures on the dedicated guest only.

require 'ipaddr'
require 'socket'
require 'timeout'

PROTECTION_TARGET = '192.0.2.29'.freeze
PROTECTION_DNS_PROBE = '192.0.2.53'.freeze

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

def protection_no_dns(server)
  answer, error, result = Open3.capture3('/usr/bin/dig', '-4', '+time=2', '+tries=1', "@#{server}", 'example.org')
  reply = answer + error
  check(result.exitstatus == 9 && !reply.match?(/status:\s*[A-Z]+/) &&
        reply.match?(/no servers could be reached|timed out/i), 'The held DNS query did not end without a reply')
  result.exitstatus
end

def protection_dns_probe_capture(id, index)
  started = protection_request(id, "dns-capture-start-#{index}", seconds: 12)
  check(started.fetch('capture_started') == true, 'The guest DNS packet capture did not start')
  gateway = started.fetch('gateway')
  dns_target = started.fetch('dns_target')
  check(dns_target == PROTECTION_DNS_PROBE, 'Unexpected guest DNS capture target')
  begin
    probe_result = yield dns_target
  ensure
    # Send a LAN control ping that PF permits even while holding, proving
    # tcpdump was actively recording outbound traffic on en0.
    Open3.capture3('/sbin/ping', '-c', '2', '-t', '2', gateway)
    lifecycle_mark(id, "dns-capture-stop-#{index}.request")
  end
  capture = protection_message(id, "dns-capture-result-#{index}", seconds: 12)
  check(capture.fetch('kernel_drops').zero?, 'Guest DNS packet capture dropped packets in the kernel')
  check(capture.fetch('gateway_ping_packets').positive?, 'Guest DNS packet capture missed its positive LAN control')
  [probe_result, capture]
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
  if %w[DROP-11 OWN-03 OFF-01].include?(id) &&
     !File.file?(File.join(lifecycle_case_dir(id), 'disconnect-trace.json'))
    protection_disconnect_trace(id, requested, status)
  end
  raise "#{safe_error(error.message)} (state=#{status.fetch(:connection)}, holding=#{status.fetch(:holding)})"
end

def protection_cleanup(id, address)
  unless protection_app_pid
    open_app
    wait_until(22, 'Could not reopen the guest App for guarded rollback') { Open3.capture3(CLI, 'version').last.success? }
  end
  protection_disconnect(id, 12)
  wait_until(8, 'The guest did not recover HTTPS for guarded rollback') { protection_https(address).zero? }
  needs_dhcp_restore =
    ((%w[DROP-05 DROP-06].include?(id) && File.file?(File.join(lifecycle_case_dir(id), 'capture-result.reply')) ||
      id == 'OFF-01') && !https_probe('--head', '--max-time', '2').last.success?) ||
    (id == 'DROP-02' && File.file?(File.join(lifecycle_case_dir(id), 'renew-dhcp.reply')))
  if needs_dhcp_restore
    # ipconfig restores an address, but it may leave a temporary service
    # without the original system resolver (or alter scutil --dns state).
    # Restore the configured NAT service only after the packet capture and
    # blocked-access assertions are done.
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
    prev_user_out, _, prev_user_status = Open3.capture3('/usr/bin/defaults', 'read', 'group.com.alwaysconnect.app', 'username')
    had_prev_user = prev_user_status.success?
    prev_user = prev_user_out.strip
    begin
      cli('config', 'set', 'general.auto_connect_on_launch', 'off')
      cli('config', 'set', 'local.on_demand_enabled', 'off')
      cli('config', 'set', 'general.auto_lan', 'on')
      cli('config', 'set', 'cisco.server', JSON.generate([{ name: 'VPN-A', address: PROTECTION_TARGET }]))
      cli('server', 'select', 'VPN-A')
      command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', 'vm-fixture')
      outcome = yield ip
    rescue StandardError => error
      failure = error
      raise
    ensure
      begin
        if had_prev_user
          Open3.capture3('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', prev_user)
        else
          Open3.capture3('/usr/bin/defaults', 'delete', 'group.com.alwaysconnect.app', 'username')
        end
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

def case_drop_01(scratch)
  id = 'DROP-01'
  protection_guard(scratch, id) do |address|
    _, before_dns = protection_dns_probe_capture(id, 0) do |server|
      Open3.capture3('/usr/bin/dig', '-4', '+time=1', '+tries=2', "@#{server}", 'example.org')
    end
    check(before_dns.fetch('dns_packets').positive?, 'Direct UDP/53 probe packets did not leave the guest interface before holding')
    # Open a pre-existing non-loopback TCP stream before holding (folded from DROP-04 / DESIGN §94.2).
    pre_tcp = TCPSocket.new(address.to_s, 443)
    begin
      protection_hold
      anchor = protection_block_rules(id, 'held-0')
      pre_tcp_blocked = false
      begin
        pre_tcp.write_nonblock("GET / HTTP/1.1\r\nHost: example.org\r\n\r\n")
        ready = IO.select([pre_tcp], nil, nil, 2)
        pre_tcp_blocked = ready.nil? || pre_tcp.read_nonblock(64).empty?
      rescue StandardError
        pre_tcp_blocked = true
      end
      check(pre_tcp_blocked, 'Pre-existing TCP stream kept flowing after drop protection held')
      https = protection_https(address)
      check(protection_curl_is_blocked(https), 'Public HTTPS did not fail at transport while holding')
      dns_exit, held_dns = protection_dns_probe_capture(id, 1) do |server|
        protection_no_dns(server)
      end
      check(held_dns.fetch('dns_packets').zero?, 'UDP/53 packets left the guest interface while holding')
      check(lifecycle_status.fetch(:holding) == true, 'The hold ended during the denial probes')
      recovered = protection_release(id, 0, address, 'disconnect')
      _, after_dns = protection_dns_probe_capture(id, 2) do |server|
        Open3.capture3('/usr/bin/dig', '-4', '+time=1', '+tries=2', "@#{server}", 'example.org')
      end
      check(after_dns.fetch('dns_packets').positive?, 'Direct UDP/53 probe packets did not resume leaving the guest interface after disconnect')
      { holding: true, pre_existing_tcp_blocked: pre_tcp_blocked,
        anchor_rules: anchor.fetch('rules'), block_rules: anchor.fetch('block_rules'),
        dns_before_hold: before_dns, dns_while_holding: held_dns, dns_after_disconnect: after_dns,
        held_https_exit: https, held_dns_exit: dns_exit, disconnect: recovered }
    ensure
      pre_tcp.close rescue nil
    end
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
    # The replacement takes the hold over (DESIGN §25.2, §30.1). Right after
    # the restart the App may still report what the killed service told it;
    # by the second sample it has asked the new one.
    sample = protection_state_sample(id, 0, address, prefix: 'after')
    check(sample.fetch(:holding), 'The network opened when the background service was replaced')
    lifecycle_mark(id, 'panel-ready')
    lifecycle_wait(id, 'panel-verified', 36)
    current = protection_state_sample(id, 1, address, prefix: 'after')
    check(current.fetch(:holding), 'The replaced background service let go of the hold')
    { before: before, replacement: restart, after: sample, after_console: current }
  end
end

# Moves the App's bundle out of everyone's reach for the block, and back
# before the cleanup, which needs the App and its command line.
def protection_without_app(id)
  yield protection_request(id, 'take-app-away').fetch('fallback_seconds_left')
ensure
  restored = protection_request(id, 'put-app-back')
  check(restored.fetch('app_installed') == true, 'The guest App was not put back')
end

# The App crashes and cannot be opened again: the hold ends on its own after
# the background service's two-minute grace period (DESIGN §25.2). The run's
# independent fallback is due later, so it cannot be what opens the network.
def case_drop_08(scratch)
  id = 'DROP-08'
  protection_guard(scratch, id, seconds: 250) do |address|
    protection_hold
    before = protection_state_sample(id, 0, address, prefix: 'held')
    check(before.fetch(:holding), 'The App was not holding before SIGKILL')
    app = protection_app_pid
    check(app, 'Missing graphical App before SIGKILL')
    outage = protection_without_app(id) do |fallback_seconds_left|
      Process.kill('KILL', app)
      killed = lifecycle_now
      held = protection_with_active_probes(address) do
        rules = (0..10).map do |tick|
          pause = killed + 10 * tick - lifecycle_now
          sleep pause if pause.positive?
          blocks = protection_anchor(id, "sample-#{tick}").fetch('block_rules')
          check(blocks.positive?, "The hold ended within #{(lifecycle_now - killed).round} seconds of the App being killed")
          blocks
        end
        { held_seconds: (lifecycle_now - killed).round(2), block_rules: rules }
      end
      opened = wait_until(150 - (lifecycle_now - killed), 'Public HTTPS was still blocked 150 seconds after the App was killed') do
        (lifecycle_now - killed).round(2) if protection_https(address).zero?
      end
      check(opened <= 150, "Public HTTPS came back only #{opened} seconds after the App was killed")
      # The observer answers only while the fallback registration is still pending.
      anchor = protection_anchor(id, 'released-0')
      check(anchor.fetch('rules').zero?, 'The project firewall rules outlived the hold')
      check(protection_app_pid.nil?, 'The App was running without its bundle')
      held.merge(opened_after: opened, anchor_rules: 0, fallback_seconds_left_at_kill: fallback_seconds_left)
    end

    open_app
    wait_until(25, 'The App did not open after its bundle was put back') { Open3.capture3(CLI, 'version').last.success? }
    cli('wait', '--until', 'direct', '--timeout', '10')
    reopened = protection_state_sample(id, 0, address, prefix: 'after')
    check(!reopened.fetch(:holding), 'The reopened App still reported a hold')
    { before: before, app_sigkill: true, without_app: outage, after_reopening: reopened }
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
        'Public HTTPS did not stay blocked under continuous probes')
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
