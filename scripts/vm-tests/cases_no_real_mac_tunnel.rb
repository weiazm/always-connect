# Guest-side automated replacements for non-duplicate tunnel cases (spec/no-real-mac.md).
# Runs inside the disposable signed macOS guest via connected_cases / no_real_mac_cases.

require 'json'
require 'open3'
require 'securerandom'
require 'socket'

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
    anchor = protection_anchor(session.id, 'after-1')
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

# EGR-32: Deterministic repro of CHAOS-01 seed=20270201 step 4->5 (DESIGN §171):
# connected with drop protection on -> enable egress protection (triggers handover restart
# into is_awaiting_login) -> disable drop protection while the new engine is kept alive.
# On pre-fix code, session_handover.rs:758 fired SupersedeGuard before the R2-6A keep-alive
# branch, marking the kept engine's holder superseded so its next spawn_next() silently wedged.
def case_egr_32(scratch)
  connected_case(scratch, 'EGR-32') do |session|
    FileUtils.touch(File.join(session.directory, 'serve-doh'))
    hold = File.join(session.directory, 'hold-approval')
    reject_session = File.join(session.directory, 'reject-session')
    rule = vm_egress_fixture_rule('VM EGR-32 rule', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS, enabled: false)
    vm_egress_set_rules(rule)
    begin
      cli('drop-protection', 'on')
      cli('egress', 'set', 'off') if vm_egress_status['on'] == true
      wait_until(20, 'EGR-32: baseline not connected') do
        st = cli_json('status')
        st.dig('connection', 'state') == 'connected' && own_tun_interface &&
          st.dig('drop_protection', 'on') == true && st.dig('egress', 'on') == false
      end

      # Phase 1 (100% deterministic): reject the cached cookie once and hold phone approval
      # so the handover engine pauses in awaiting_approval (is_awaiting_login) while drop
      # protection is turned off, then trigger one child drop so spawn_next() must not wedge.
      before_approvals = own_tun_events(session.directory, 'approval-pending').size
      FileUtils.touch([reject_session, hold])
      cli('egress', 'set', 'on')
      wait_until(20, 'EGR-32: handover engine did not pause in awaiting_approval') do
        own_tun_events(session.directory, 'approval-pending').size > before_approvals &&
          cli_json('status').dig('connection', 'state') == 'awaiting_approval'
      end
      FileUtils.rm_f(reject_session)
      cli('drop-protection', 'off')
      wait_until(8, 'EGR-32: drop protection did not turn off while awaiting approval') do
        st = cli_json('status')
        st.dig('drop_protection', 'on') == false && st.dig('drop_protection', 'holding') == false
      end
      FileUtils.rm_f(hold)
      wait_until(20, 'EGR-32: kept engine did not finish connecting after approval released') do
        connected_state == 'connected' && own_tun_interface
      end

      # Trigger one tunnel drop on the kept engine: if SupersedeGuard wrongly marked its holder,
      # spawn_next() returns silently and the session wedges forever.
      before_connects = connected_counts(session.directory).fetch('connected')
      protection_request(session.id, 'kill-openconnect-1')
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      wait_until(30, 'EGR-32: kept engine wedged in spawn_next after SupersedeGuard bug') do
        connected_counts(session.directory).fetch('connected') > before_connects &&
          connected_state == 'connected' && own_tun_interface
      end
      reconnect_s = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(2)
      own_tun_dns(session.directory, session.options)
      { reconnect_after_drop_seconds: reconnect_s, state: connected_state }
    ensure
      FileUtils.rm_f(reject_session) rescue nil
      FileUtils.rm_f(hold) rescue nil
      cli('egress', 'set', 'off') rescue nil
      vm_egress_set_rules rescue nil
      cli('drop-protection', 'on') rescue nil
    end
  end
end

# OWN-TUN-32: Deterministic repro of CHAOS-01 seed=20270203 step 5->7:
# connected with drop protection on -> helper restarts while physical network is down so App
# enters reconnecting + protectedLoginRetryPending -> disabling drop protection must release PF
# and keep reconnecting (never silently drop to disconnected via disconnect()).
def case_own_tun_32(scratch)
  connected_case(scratch, 'OWN-TUN-32') do |session|
    mid_status = nil
    after_off_status = nil
    begin
      cli('drop-protection', 'on')
      VMFaults.with_fault('link-down', seconds: 10) do
        protection_request(session.id, 'restart-helper-1')
        wait_until(8, 'OWN-TUN-32: App did not enter reconnecting+holding after helper restart during link-down') do
          mid_status = cli_json('status')
          mid_status.dig('connection', 'state') == 'reconnecting' &&
            mid_status.dig('drop_protection', 'holding') == true
        end
        sleep 1.2
        cli('drop-protection', 'off')
        wait_until(5, 'OWN-TUN-32: drop protection did not release PF') do
          after_off_status = cli_json('status')
          after_off_status.dig('drop_protection', 'on') == false &&
            after_off_status.dig('drop_protection', 'holding') == false
        end
        check(after_off_status.dig('connection', 'state') != 'disconnected',
              "OWN-TUN-32: disabling drop protection during protected-login retry dropped VPN to disconnected (#{after_off_status.inspect})")
      end
      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      wait_until(35, 'OWN-TUN-32: VPN did not reconnect after link restored with drop protection off') do
        st = cli_json('status')
        st.dig('connection', 'state') == 'connected' && own_tun_interface &&
          st.dig('drop_protection', 'on') == false &&
          st.dig('drop_protection', 'holding') == false
      end
      elapsed = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(2)
      own_tun_dns(session.directory, session.options)
      { mid_state: mid_status&.dig('connection', 'state'),
        after_drop_off_state: after_off_status&.dig('connection', 'state'),
        reconnect_seconds: elapsed }
    ensure
      cli('drop-protection', 'on') rescue nil
    end
  end
end

public :case_egr_19, :case_egr_32, :case_own_tun_32, :case_slp_03, :case_add_02
