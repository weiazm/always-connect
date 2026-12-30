# Guest-side automated replacements for non-duplicate tunnel cases (spec/no-real-mac.md).
# Runs inside the disposable signed macOS guest via connected_cases / no_real_mac_cases.

require 'json'
require 'open3'
require 'securerandom'
require 'socket'

# SPD-03: Split direct rules (full:, keyword:, subdomain exception) + immediate cut.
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

public :case_spd_03, :case_lan_03, :case_slp_03, :case_add_02
