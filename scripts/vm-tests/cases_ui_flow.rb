# Guest half of the cases that click the App's own windows (ui_flow_cases.py).
# Each prepares a state, marks it and waits for the host, which clicks and reads
# the screen; what the click did is then checked here.

def ui_flow_stage(id, phase, observed = {}, seconds = 40)
  lifecycle_mark(id, phase, observed)
  lifecycle_wait(id, "#{phase}-observed", seconds)
end

# The switch on the panel is the only thing that connects and disconnects.
def case_ui_02(scratch)
  id = 'UI-02'
  before = nil
  click = lambda do |session|
    before = connected_counts(session.directory)
    check(own_tun_state.last == 'disconnected' && before.values.all?(&:zero?), 'Something connected before the click')
    ui_flow_stage(id, 'ready', {}, 60)
  end
  connected_case(scratch, id, connect: click) do |session|
    counts = connected_counts(session.directory)
    check(counts == { 'login-complete' => 1, 'connected' => 1 }, "One click gave the gateway #{counts}")
    check(own_tun_route(CONNECTED_UNLISTED).last == session.tunnel && protection_https(session.address) != 0,
          'Public traffic did not go into the VPN after the click')
    ui_flow_stage(id, 'connected', {}, 75)

    # The cleanup disconnects as well, so look before it does.
    wait_until(10, 'The click did not end the VPN') { own_tun_state.last == 'disconnected' && !own_tun_interface }
    wait_until(10, 'The gateway still had the session after the click') do
      own_tun_events(session.directory, 'disconnected').any?
    end
    wait_until(10, 'Public HTTPS did not come back after the click') { protection_https(session.address).zero? }
    released = protection_request(id, 'released-0').fetch('rules')
    check(released.zero?, 'Protection rules outlived the click')
    check(connected_counts(session.directory) == counts, 'The App connected again by itself after the click')
    { gateway_before_click: before, gateway_after_click: counts, tunnel_after_click: true,
      gateway_saw_logout: true, public_https_after_second_click: true, protection_rules: released }
  end
end

# A login that cannot reach its gateway keeps the network closed. The host
# opens it from the panel, each time by another way.
def case_ui_03(scratch)
  id = 'UI-03'
  lifecycle_require_host(id)
  address = system_ipv4(PROBE_HOST).find(&:ipv4?)
  protection_blocked('Public HTTPS is unavailable before the hold') unless address && protection_https(address, seconds: 6).zero?
  cli('config', 'set', 'general.auto_connect_on_launch', 'off')
  cli('config', 'set', 'cisco.server', JSON.generate([{ name: 'VPN-A', address: PROTECTION_TARGET }]))
  cli('server', 'select', 'VPN-A')
  command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', 'vm-fixture')
  saved = cli_case_snapshot(scratch, 'before-the-holds')
  begin
    { 'blocked' => 75, 'blocked-again' => 160 }.to_h do |phase, seconds|
      protection_hold
      blocked = protection_https(address)
      check(protection_curl_is_blocked(blocked), "Public HTTPS was open in #{phase}")
      ui_flow_stage(id, phase, { https_exit: blocked, snapshot: saved }, seconds)
      status = lifecycle_status
      check(status.fetch(:connection) == 'disconnected' && !status.fetch(:holding), "The App still held the network after #{phase}")
      check(protection_https(address).zero? && online?, "Public HTTPS was not usable after #{phase}")
      [phase.tr('-', '_'), { held_https_exit: blocked, direct_after_click: true }]
    end
  ensure
    failure = $!
    begin
      cli('disconnect')
      cli('wait', '--until', 'direct', '--timeout', '20')
    rescue StandardError
      raise unless failure
    end
  end
end

# Connected, so the panel shows every card. The host asks it both of its
# questions at once and leaves by the last button.
def case_ui_07(scratch)
  id = 'UI-07'
  connected_case(scratch, id) do |session|
    ui_flow_stage(id, 'connected', {}, 110)
    wait_until(15, 'Quitting from the panel did not give the direct network back') do
      protection_app_pid.nil? && !own_tun_interface && protection_https(session.address).zero?
    end
    rules = protection_request(id, 'released-0').fetch('rules')
    check(rules.zero?, 'Protection rules outlived the App')
    { quit_gave_direct_network_back: true, protection_rules: rules }
  end
end

# Every packet the guest sends is late by 300 ms. The proxy listens on this
# guest, so it stays fast and may not be blamed.
def case_nq_03(scratch)
  id = 'NQ-03'
  smoke_with_only_proxy(scratch) do
    ui_flow_stage(id, 'healthy', {}, 75)
    slowed = VMFaults.with_fault('slow', seconds: 110, parameters: [300, 0.0]) do |fault|
      ui_flow_stage(id, 'slowed', { router_rtt_ms: fault.applied.fetch('average_rtt_ms') }, 75)
      fault.applied
    end
    ui_flow_stage(id, 'recovered', {}, 60)
    # Folded from NQ-02: helper log must not report multicast addresses as unreachable site failures.
    helper_log = own_helper_log.last(120).join("\n")
    false_positive = helper_log.include?('224.0.0.') || helper_log.include?('239.255.255.')
    check(!false_positive, 'Helper log reported multicast addresses as unreachable site failures')
    { router_rtt_ms: slowed.values_at('baseline_rtt_ms', 'average_rtt_ms'), multicast_false_positive: false }
  end
end

# The host fills the account page with an account and a server the App did not
# have, and starts the connection from there.
def case_ui_04(scratch)
  id = 'UI-04'
  other = 'VPN-OLD'
  form = lambda do |session|
    cli('config', 'set', 'cisco.server', JSON.generate([{ name: other, address: PROTECTION_TARGET }]))
    cli('server', 'select', other)
    check(connected_counts(session.directory).values.all?(&:zero?), 'Something connected before the form was sent')
    ui_flow_stage(id, 'ready', { endpoint: session.endpoint.delete_prefix('https://') }, 200)
  end
  connected_case(scratch, id, protection: false, connect: form) do |session|
    counts = connected_counts(session.directory)
    check(counts == { 'login-complete' => 1, 'connected' => 1 }, "保存并连接 gave the gateway #{counts}")
    fields = own_tun_events(session.directory, 'login-field').map { |row| row.values_at('field', 'matches') }
    check(fields == [['username', true], ['password', true]], "The gateway got another account: #{fields}")
    ui_flow_stage(id, 'connected', {}, 60)
    { gateway: counts, account_reached_gateway: true }
  end
end

# Off and on by the panel's own switches; what the traffic does is checked after
# each click. The proxies and exit protection work without the VPN, the direct
# list and drop protection are on the panel only while connected.
def case_ui_05(scratch)
  id = 'UI-05'
  lifecycle_require_host(id)
  alone = ui_flow_switches_alone(scratch, id)
  check(online?, 'Public HTTPS did not work between the two halves')
  connected = connected_case(scratch, id) { |session| ui_flow_switches_connected(id, session) }
  alone.merge(connected)
end

UI_FLOW_PROXIED = 'example.com'.freeze

def ui_flow_switches_alone(scratch, id)
  File.write(File.join(scratch, 'quality-egress-control'), '')  # The origin answers for example.com too.
  vm_egress_set_trace(scratch, VM_EGRESS_WRONG_COUNTRY)
  smoke_with_only_proxy(scratch, protect: true, sites: [PROXY_RULE, "full:#{UI_FLOW_PROXIED}"],
                                 rules: [vm_egress_fixture_rule('VM panel rule', [PROXY_RULE])]) do
    proxied = -> { vm_proxy_routing_requests(scratch).count { |row| row['host'] == UI_FLOW_PROXIED } }
    ui_flow_proxied(scratch)
    ui_flow_stage(id, 'ready', {}, 60)
    ui_flow_stage(id, 'proxy-off')
    direct = address_after_rule_change(UI_FLOW_PROXIED, synthetic: false).to_s
    check(own_tun_route(direct).last == 'en0', 'The listed site did not go back to the local network')
    before = proxied.call
    # The fixture's DNS answers with an address nobody has: only the way there counts.
    Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--silent', '--max-time', '2', "https://#{UI_FLOW_PROXIED}/")
    check(proxied.call == before, 'The proxy still got the listed site with the switch off')
    ui_flow_stage(id, 'proxy-on')
    wait_until(12, 'The proxy did not come back') { proxy_running? }
    ui_flow_proxied(scratch)
    check(proxied.call > before, 'The proxy did not get the listed site with the switch on')

    denied = vm_egress_visit(scratch, denied: true, trace_country: VM_EGRESS_WRONG_COUNTRY)
    ui_flow_stage(id, 'egress-off')
    check(vm_egress_status['on'] == false, 'Exit protection was still on')
    allowed = vm_egress_visit(scratch, trace_count: 0)
    ui_flow_stage(id, 'egress-on')
    wait_until(12, 'Exit protection did not come back') { vm_egress_status['active'] == true }
    again = vm_egress_visit(scratch, denied: true, trace_country: VM_EGRESS_WRONG_COUNTRY)
    { proxy_followed_switch: true, wrong_exit_denied: denied.fetch(:curl_exit), allowed_while_off: allowed.fetch(:curl_exit),
      denied_again: again.fetch(:curl_exit) }
  end
end

def ui_flow_proxied(scratch)
  address = address_after_rule_change(UI_FLOW_PROXIED, synthetic: true)
  stream = fixture_stream(scratch, UI_FLOW_PROXIED, address)
  fixture_request(stream)
ensure
  stream&.close
end

def ui_flow_switches_connected(id, session)
  direct = connected_with_router_dns(session) do
    cli('config', 'set', 'split.direct.rules', JSON.generate(["full:#{PROBE_HOST}"]))
    cli('split', 'direct', 'on')
    connected_listed_site(session, 'before the click')
    site = system_ipv4(PROBE_HOST).first.to_s
    ui_flow_stage(id, 'direct-off')
    wait_until(8, 'The site kept its direct route after the click') { own_tun_route(site).last == session.tunnel }
    check(protection_https(IPAddr.new(site), seconds: 3) != 0, 'The site still opened outside the VPN')
    ui_flow_stage(id, 'direct-on')
    connected_listed_site(session, 'switched back on').fetch(:seconds)
  end
  ui_flow_stage(id, 'drop-off')
  released = protection_request(id, 'released-0').fetch('rules')
  check(cli_json('status').fetch('drop_protection') == { 'on' => false, 'holding' => false } && released.zero?,
        'Drop protection was still in force after the click')
  ui_flow_stage(id, 'drop-on')
  sleep 1
  blocks = protection_block_rules(id, 'held-1').fetch('block_rules')
  check(connected_state == 'connected', 'A switch on the panel ended the VPN')
  { listed_site_back_after: direct, rules_with_protection_off: released, block_rules_back_on: blocks }
end
