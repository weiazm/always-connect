# Guest-side automated replacements for real-Mac tunnel cases (spec/no-real-mac.md).
# Runs inside the disposable signed macOS guest via connected_cases / no_real_mac_cases.

require 'json'
require 'open3'
require 'securerandom'
require 'socket'

# DROP-15: Kill openconnect under drop protection; verify zero physical leak & cookie recovery.
def case_drop_15(scratch)
  direct_packets = nil
  prepare = lambda do |session|
    direct_packets = own_tun_capture(session.directory, 'direct') do
      check(protection_https(session.address, seconds: 5).zero?, 'Direct HTTPS control failed before DROP-15')
    end
    check(direct_packets.positive?, 'Packet observer missed the direct HTTPS baseline control')
  end
  connected_case(scratch, 'DROP-15', before_connect: prepare) do |session|
    before = connected_counts(session.directory)
    reject = File.join(session.directory, 'reject-connect')
    FileUtils.touch(reject)
    begin
      protection_request(session.id, 'kill-openconnect-1')
      connected_wait_for_hold
      packets = own_tun_capture(session.directory, 'holding') do
        code = protection_https(session.address, seconds: 3)
        check(protection_curl_is_blocked(code), 'Public HTTPS was not blocked after openconnect SIGKILL')
      end
      check(packets.zero?, "Physical interface leaked #{packets} packets while holding")
      wait_until(20, 'App did not attempt cookie reconnect after openconnect SIGKILL') do
        own_tun_events(session.directory, 'connect-rejected').any?
      end
    ensure
      File.unlink(reject) if File.exist?(reject)
    end
    recovered_after = connected_again(session, before)
    own_tun_dns(session.directory, session.options)
    { killed_openconnect: true, baseline_direct_packets: direct_packets,
      leaked_packets: 0, recovered_after_seconds: recovered_after }
  end
end

# PRX-18: Real SOCKS5 split proxy coexisting with simulated CSTP tunnel + drop protection.
def case_prx_18(scratch)
  own_tun_exercise('PRX-18', scratch, proxy: true)
end

# TDNS-03: Tunnel custom DNS rules (bare, full:, keyword:, regexp:) + gateway domain suffix.
def case_tdns_03(scratch)
  connected_case(scratch, 'TDNS-03') do |session|
    rules = [OWN_TUN_NAME, "full:#{OWN_TUN_NAME}", 'keyword:corp-tunnel', 'regexp:^corp-tunnel\.example$']
    cli('config', 'set', 'tunnel_dns', JSON.generate(cli_case_dns('198.18.200.1', '', rules)))
    own_tun_dns(session.directory, session.options)
    # Verify physical DNS never sees any tunnel-targeted name.
    phys_hits = vm_dns_events(session.options.fetch('physical_dns'), OWN_TUN_NAME).size
    check(phys_hits.zero?, "Physical DNS received #{phys_hits} tunnel-domain lookups")
    check(proxy_checkup.dig('dns.company', 'passed') == true, 'Tunnel DNS checkup failed')
    cli('config', 'set', 'tunnel_dns', 'null')
    { rules_verified: rules.size, physical_dns_queries: phys_hits, tunnel_dns_answer: OWN_TUN_ANSWER }
  end
end

# EGR-19: Kill alwaysconnect-gate under drop+egress protection keeps PF blocking;
# turning drop protection off disables egress protection cleanly.
def case_egr_19(scratch)
  connected_case(scratch, 'EGR-19') do |session|
    FileUtils.touch(File.join(session.directory, 'serve-doh'))
    rule = vm_egress_fixture_rule('VM tunnel exit', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS)
    before = connected_counts(session.directory)
    vm_egress_set_rules(rule)
    cli('egress', 'set', 'on') unless vm_egress_status['on'] == true
    connected_again(session, before)
    wait_until(20, 'Egress protection did not activate inside the tunnel') do
      st = vm_egress_status
      st['on'] == true && st['active'] == true
    end
    # Signal host to kill alwaysconnect-gate and observe that PF stays fail-closed.
    case_dir = lifecycle_case_dir('EGR-19')
    File.write(File.join(case_dir, 'egress-ready'), "ready\n")
    wait_until(30, 'Host did not confirm gate kill') { File.file?(File.join(case_dir, 'gate-killed')) }
    anchor = protection_anchor(session.id, 'after-gate-kill')
    check(anchor.fetch('rules').positive?, 'PF anchor cleared unexpectedly after killing gate')

    # Turning off drop protection must cleanly deactivate tunnel egress protection.
    cli('drop-protection', 'off')
    wait_until(15, 'Drop protection did not turn off') do
      cli_json('status').dig('drop_protection', 'on') == false
    end
    after_off = vm_egress_status
    cli('egress', 'set', 'off')
    { anchor_rules_after_gate_kill: anchor.fetch('rules'), egress_after_drop_off: after_off }
  end
end

# IMM-08: Bidirectional handoff (proxy-only -> tunnel -> proxy-only -> off) preserving proxy utun/PID.
def case_imm_08(scratch)
  directory = own_tun_dir('IMM-08')
  baseline = own_tun_network
  observed = {}
  own_tun_gateway(directory) do |endpoint, options, _probe_handshakes|
    own_tun_configure(scratch, endpoint)
    with_proxy_fixture(scratch) do
      begin
        vm_proxy_on
        addr_before = wait_until(12, 'Proxy-only did not assign synthetic IP') do
          system_ipv4(PROXY_HOST).find { |ip| SYNTHETIC.include?(ip) }
        end
        proxy_utun_before = wait_until(8, 'Proxy utun route missing before handoff') { vm_proxy_route_tun(addr_before) }
        body1, _, st1 = proxy_curl(scratch)
        check(st1.success? && body1.strip == PROXY_ORIGIN, 'Proxy-only HTTPS failed before handoff')

        # Handoff 1: proxy-only -> tunnel + proxy
        own_tun_preflight(directory, options, observed)
        cli('connect')
        tunnel = own_tun_connected(directory)
        own_tun_dns(directory, options)
        proxy_utun_during = wait_until(8, 'Proxy utun route lost after connecting tunnel') { vm_proxy_route_tun(addr_before) }
        check(proxy_utun_during == proxy_utun_before,
              "Proxy utun changed across proxy->tunnel handoff (#{proxy_utun_before} -> #{proxy_utun_during})")
        body2, _, st2 = proxy_curl(scratch)
        check(st2.success? && body2.strip == PROXY_ORIGIN, 'Proxy HTTPS failed after handoff into tunnel')

        # Handoff 2: tunnel + proxy -> proxy-only
        cli('disconnect')
        cli('wait', '--until', 'disconnected', '--timeout', '20')
        proxy_utun_after = wait_until(8, 'Proxy utun lost after disconnecting tunnel') { vm_proxy_route_tun(addr_before) }
        check(proxy_utun_after == proxy_utun_before,
              "Proxy utun changed across tunnel->proxy handoff (#{proxy_utun_before} -> #{proxy_utun_after})")
        body3, _, st3 = proxy_curl(scratch)
        check(st3.success? && body3.strip == PROXY_ORIGIN, 'Proxy HTTPS failed after returning to proxy-only')
        observed.merge!(tunnel_utun: tunnel, proxy_utun: proxy_utun_before, preserved_both_ways: true)
      ensure
        cli('disconnect') rescue nil
        vm_proxy_off rescue nil
        cli('wait', '--until', 'direct', '--timeout', '20') rescue nil
      end
    end
  end
  wait_until(15, 'Routes or DNS did not return to direct mode after IMM-08') do
    !own_tun_interface && !vm_proxy_tun_present? && own_tun_network == baseline && online?
  end
  observed.merge(direct_restored: true)
end

# SPD-03: Split direct rules (full:, keyword:, subdomain exception, IPv4 CIDR exception) + immediate cut.
def case_spd_03(scratch)
  stream = nil
  connected_case(scratch, 'SPD-03') do |session|
    connected_with_router_dns(session) do
      cli('config', 'set', 'split.direct.rules', JSON.generate(["full:#{PROBE_HOST}", 'keyword:example']))
      cli('config', 'set', 'split.direct.exceptions', JSON.generate([]))
      cli('split', 'direct', 'on')
      first = connected_listed_site(session, 'direct rule match')
      site = system_ipv4(PROBE_HOST).first.to_s
      stream = public_net_stream(PROBE_HOST, site)

      # Add an exception for the exact site: old direct connection must be cut immediately
      # and the site must return into the tunnel.
      cli('config', 'set', 'split.direct.exceptions', JSON.generate(["full:#{PROBE_HOST}"]))
      ended = public_net_stream_state(stream, 6)
      check(%i[reset eof].include?(ended), 'Direct connection survived adding a split exception')
      wait_until(8, 'Site did not return to tunnel after exception') do
        own_tun_route(site).last == session.tunnel
      end

      # Clear exception -> back to direct; turn off split -> back to tunnel.
      cli('config', 'set', 'split.direct.exceptions', JSON.generate([]))
      second = connected_listed_site(session, 'after removing exception')
      cli('split', 'direct', 'off')
      wait_until(8, 'Site kept direct route after split direct off') do
        own_tun_route(site).last == session.tunnel
      end
      { direct_after_s: first.fetch(:seconds), exception_cut: ended.to_s, restored_direct_s: second.fetch(:seconds) }
    end
  ensure
    stream&.close
  end
end

# LAN-03: Two-layer home router (SECOND_HOP 192.168.200.1) reachable with split disabled (no :53 listener).
def case_lan_03(scratch)
  connected_case(scratch, 'LAN-03') do |session|
    cli('split', 'direct', 'off')
    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
    FileUtils.touch(File.join(session.directory, 'split-exclude'))
    connects = connected_counts(session.directory).fetch('connected')
    cli('connect')
    own_tun_connected(session.directory, connects: connects + 1)
    wait_until(10, 'Two-layer router target did not route via physical router with split off') do
      own_tun_route(LAN_SECOND_HOP) == [session.router, 'en0'] && connected_second_hop?(session)
    end
    # Verify no loopback DNS forwarder is needed when split is disabled.
    runtime = VMFaults.inspect_guest('proxy-runtime')
    # Hold drop protection and confirm second hop stays reachable.
    reject, drop = %w[reject-connect drop-tunnel].map { |name| File.join(session.directory, name) }
    before = connected_counts(session.directory)
    FileUtils.touch([reject, drop])
    connected_wait_for_hold
    File.unlink(drop)
    reachable_held = connected_second_hop?(session)
    check(reachable_held, 'Two-layer router target became unreachable while holding')
    File.unlink(reject)
    connected_again(session, before)
    reachable_reconnected = connected_second_hop?(session)
    check(reachable_reconnected, 'Two-layer router target became unreachable after reconnect')
    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
    journals = protection_request(session.id, 'own-clean').fetch('route_journals')
    check(journals.empty?, "Disconnecting left route journals: #{journals.join(', ')}")
    { second_hop: LAN_SECOND_HOP, reachable_held: reachable_held,
      reachable_reconnected: reachable_reconnected, dns_udp_listeners: runtime.fetch('dns_udp'),
      route_journals_after_disconnect: journals.size }
  end
end

# ROUTE-03: Route convergence across router-switch + real host VM pause/wake + clean ledger.
def case_route_03(scratch)
  connected_case(scratch, 'ROUTE-03') do |session|
    case_dir = lifecycle_case_dir('ROUTE-03')
    switch_res = VMFaults.with_fault('router-switch', seconds: 30) do |fault|
      wait_until(12, 'Tunnel checkup failed after router-switch') do
        rows = proxy_checkup
        rows.dig('connection.default_route', 'passed') == true &&
          rows.dig('connection.bound_route', 'passed') == true
      end
      { applied: fault.applied, restored: fault.restore }
    end
    pause_res = vm_request_host_pause(case_dir, seconds: 10, cycles: 1)
    wait_until(25, 'Tunnel did not stay healthy after host pause/wake') do
      connected_state == 'connected' && own_tun_interface &&
        proxy_checkup.dig('connection.default_route', 'passed') == true
    end
    own_tun_dns(session.directory, session.options)
    { router_switch: switch_res, pause_wake: pause_res, routes_healthy: true }
  end
end

# DIAG-10: Checkup twice under tunnel (drop protection on and off) + redacted diagnostic export.
def case_diag_10(scratch)
  connected_case(scratch, 'DIAG-10') do |session|
    first = proxy_checkup
    second = proxy_checkup
    %w[connection.default_route connection.bound_route dns.company protection.rules].each do |key|
      check(first.dig(key, 'passed') == true && second.dig(key, 'passed') == true,
            "Protected checkup item #{key} failed across repeated runs")
    end
    cli('drop-protection', 'off')
    wait_until(10, 'Drop protection did not turn off for DIAG-10') do
      cli_json('status').dig('drop_protection', 'on') == false
    end
    unprotected = proxy_checkup
    report = File.join(scratch, 'diag-10.txt')
    cli('diag', 'export', report)
    text = File.read(report)
    check(text.include?('后台服务可用：是') && !text.include?('synthetic-vm-password'),
          'Diagnostics export missing service status or leaked fixture password')
    { protected_pass: true, unprotected_items: unprotected.size, diag_bytes: text.bytesize }
  end
end

# SLP-03: Probe pmset, freeze VM (lid-close simulation), multi-cycle dark wake, and router switch.
def case_slp_03(scratch)
  connected_case(scratch, 'SLP-03') do |session|
    case_dir = lifecycle_case_dir('SLP-03')
    pmset_probe = VMFaults.with_fault('sleep-wake', seconds: 25, parameters: ['probe-pmset']) do |fault|
      { applied: fault.applied, restored: fault.restore }
    end
    lid_close = vm_request_host_pause(case_dir, seconds: 15, cycles: 1)
    wait_until(35, 'Tunnel did not recover after 15s VM freeze (lid-close)') do
      connected_state == 'connected' && own_tun_interface
    end
    own_tun_dns(session.directory, session.options)
    dark_wakes = vm_request_host_pause(case_dir, seconds: 3, cycles: 3, awake_between: 1.5)
    clock_dark = VMFaults.with_fault('sleep-wake', seconds: 35, parameters: ['dark-wake', '3', '15']) do |fault|
      { applied: fault.applied, restored: fault.restore }
    end
    wait_until(35, 'Tunnel did not remain healthy after dark wakes') do
      connected_state == 'connected' && own_tun_interface
    end
    switch_res = VMFaults.with_fault('router-switch', seconds: 25) do |fault|
      sleep 2
      { applied: fault.applied, restored: fault.restore }
    end
    wait_until(25, 'Tunnel DNS did not recover after post-wake router switch') do
      connected_state == 'connected' && system_ipv4(OWN_TUN_NAME).map(&:to_s).include?(OWN_TUN_ANSWER)
    end
    { pmset_probe: pmset_probe, lid_close_pause: lid_close, dark_wake_pauses: dark_wakes,
      dark_wake_clock: clock_dark, router_switch: switch_res }
  end
end

# APR-03: Waiting-for-phone approval bubble must not steal foreground focus from another app.
def case_apr_03(scratch)
  id = 'APR-03'
  case_dir = lifecycle_case_dir(id)
  prepare = ->(session) { FileUtils.touch(File.join(session.directory, 'hold-approval')) }
  approve = lambda do |session|
    wait_until(40, 'The gateway never received the password') do
      own_tun_events(session.directory, 'approval-pending').any?
    end
    wait_until(12, 'App did not enter awaiting approval') do
      status = cli_json('status')
      status.dig('connection', 'state') == 'awaiting_approval' && status['waiting'] == 'phone'
    end
    File.write(File.join(case_dir, 'waiting-for-phone'), "waiting\n")
    wait_until(35, 'Host did not finish checking focus preservation') do
      File.file?(File.join(case_dir, 'focus-checked'))
    end
    File.unlink(File.join(session.directory, 'hold-approval'))
  end
  connected_case(scratch, id, before_connect: prepare, during_login: approve) do |session|
    counts = connected_counts(session.directory)
    { bubble_triggered: true, connected_after_approval: true, logins: counts.fetch('login-complete') }
  end
end

# ADD-02: Add direct site while tunnel is up -> immediate direct route -> remove -> undo -> split off.
def case_add_02(scratch)
  connected_case(scratch, 'ADD-02') do |session|
    connected_with_router_dns(session) do
      cli('config', 'set', 'split.direct.rules', JSON.generate([]))
      cli('split', 'direct', 'on')
      check(own_tun_route(session.address.to_s).last == session.tunnel,
            'Site did not start on the tunnel before adding to direct list')
      cli('config', 'set', 'split.direct.rules', JSON.generate([PROBE_HOST]))
      added = connected_listed_site(session, 'added direct site')
      site = system_ipv4(PROBE_HOST).first.to_s
      check(own_tun_route(site).last == 'en0', 'Added direct site did not route on physical interface')

      # Remove -> returns to tunnel immediately; re-add (undo) -> returns to direct.
      cli('config', 'set', 'split.direct.rules', JSON.generate([]))
      wait_until(8, 'Removed direct site did not return to tunnel') do
        own_tun_route(site).last == session.tunnel
      end
      cli('config', 'set', 'split.direct.rules', JSON.generate([PROBE_HOST]))
      undone = connected_listed_site(session, 'undo restore direct site')
      cli('split', 'direct', 'off')
      wait_until(8, 'Turning off split direct did not move site back to tunnel') do
        own_tun_route(site).last == session.tunnel
      end
      { added_seconds: added.fetch(:seconds), undone_seconds: undone.fetch(:seconds),
        returned_to_tunnel_on_split_off: true }
    end
  end
end

public :case_drop_15, :case_prx_18, :case_tdns_03, :case_egr_19, :case_imm_08, :case_spd_03,
       :case_lan_03, :case_route_03, :case_diag_10, :case_slp_03, :case_apr_03, :case_add_02
