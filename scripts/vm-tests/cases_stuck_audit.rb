# Guest-side deterministic fixed-sequence regression cases for stuck-audit.md (#1, #2, #4, #5).
# Runs inside the disposable signed macOS guest via no_real_mac_cases / connected_cases.

require 'fileutils'
require 'json'

# OWN-TUN-33 (stuck-audit #1): Recover + Cancel while pendingProtectedStart awaits Helper reply.
# On unfixed code, the late reply sees current()==false and returns without clearing
# pendingProtectedStart, leaving the App stuck in connecting and ignoring manual connect().
def case_own_tun_33(scratch)
  connected_case(scratch, 'OWN-TUN-33') do |session|
    begin
      cli('drop-protection', 'on')
      cli('disconnect')
      wait_until(12, 'OWN-TUN-33: initial disconnect did not settle') do
        connected_state == 'disconnected' && !own_tun_interface
      end

      freeze_thread = Thread.new do
        protection_request(session.id, 'freeze-helper-brief-1', seconds: 15)
      rescue StandardError => err
        { error: err.message }
      end
      sleep 0.6

      # Start protected login while Helper is frozen -> arms pendingProtectedStart (3 s XPC wait).
      connect_thread = Thread.new do
        Open3.capture3(CLI, '--json', 'connect')
      end
      sleep 0.3

      # Trigger recover while pendingProtectedStart is awaiting Helper reply -> sets resettingNetwork.
      recover_thread = Thread.new do
        Open3.capture3(CLI, '--json', 'recover')
      end
      lifecycle_mark(session.id, 'recover-prompt-ready')
      lifecycle_wait(session.id, 'recover-cancelled', 40)

      recover_out = recover_thread.value
      connect_thread.join(8)
      freeze_thread.join(8)

      # After cancelling Recover, App must not stay wedged with leaked pendingProtectedStart:
      # either it resumes connecting on its own, or a fresh manual connect succeeds cleanly.
      reconnected = false
      begin
        wait_until(10, 'OWN-TUN-33: auto-resume check') do
          connected_state == 'connected' && own_tun_interface
        end
        reconnected = true
      rescue StandardError
        cli('connect')
        wait_until(25, 'OWN-TUN-33: stuck after pendingProtectedStart invalidated by Recover+Cancel') do
          connected_state == 'connected' && own_tun_interface
        end
        reconnected = true
      end
      own_tun_dns(session.directory, session.options)
      { recovered_and_connected: reconnected, recover_exit: recover_out[2].exitstatus }
    ensure
      cli('disconnect') rescue nil
      cli('drop-protection', 'on') rescue nil
    end
  end
end

# OWN-TUN-34 (stuck-audit #2): Rapid double server switch (A -> B -> A) while connected.
# On unfixed code, the second switchServer invalidates the first restartSession and exits early
# because state == .disconnected && !networkHeld, leaving VPN permanently disconnected.
def case_own_tun_34(scratch)
  connected_case(scratch, 'OWN-TUN-34') do |session|
    second = "https://#{session.options.fetch('second_hostname')}:#{session.options.fetch('port')}"
    servers = [{ name: 'VM CSTP', address: session.endpoint }, { name: 'VM CSTP B', address: second }]
    cli('config', 'set', 'cisco.server', JSON.generate(servers))
    check(own_tun_state.last == 'connected', 'OWN-TUN-34: saving second server disturbed live session')

    cli('server', 'switch', 'VM CSTP B')
    sleep 0.4
    cli('server', 'switch', 'VM CSTP')

    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    wait_until(30, 'OWN-TUN-34: rapid double server switch left VPN disconnected instead of reconnecting') do
      connected_state == 'connected' && own_tun_interface
    end
    elapsed = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(2)
    own_tun_dns(session.directory, session.options)
    { double_switch_converge_seconds: elapsed, state: connected_state }
  end
end

# OWN-TUN-35 (stuck-audit #4a): Saving a changed username + new password in Settings while drop
# protection is on and App is genuinely waiting for physical network (protectedLoginRetryPending).
# Staying connected and restarting the background service during link-down triggers an automatic
# recovery login (`start: .automatic`), which pauses on missing physical network instead of settling
# like a manual `cli('connect')` (DESIGN §106). On unfixed code, retry cancels itself on username
# mismatch while leaving the network held.
def case_own_tun_35(scratch)
  connected_case(scratch, 'OWN-TUN-35') do |session|
    begin
      cli('drop-protection', 'on')
      check(connected_state == 'connected' && own_tun_interface, 'OWN-TUN-35: expected live VPN before link-down')

      # Open Settings -> 账号 and cache button coordinates while SSH is still reachable.
      lifecycle_mark(session.id, 'settings-open-ready')
      lifecycle_wait(session.id, 'settings-ready', 35)

      log_baseline = own_helper_log
      restart_info = nil
      VMFaults.with_fault('link-down', seconds: 35) do
        restart_info = protection_request(session.id, 'restart-helper', seconds: 15)
        wait_until(15, 'OWN-TUN-35: App did not enter automatic waiting-for-network retry after helper restart') do
          st = cli_json('status')
          holding = st.dig('drop_protection', 'holding') == true
          state = st.dig('connection', 'state')
          paused = own_new_log(log_baseline).any? { |line| line.include?('protected login paused:') }
          holding && %w[connecting reconnecting].include?(state) && paused
        end
        lifecycle_mark(session.id, 'waiting-for-network')
        lifecycle_wait(session.id, 'account-saved', 18)
      end

      saved_user, = Open3.capture3('/usr/bin/defaults', 'read', 'group.com.alwaysconnect.app', 'username')
      check(saved_user.strip == 'vm-cstp-fixture-2',
            "OWN-TUN-35: VNC save did not persist username vm-cstp-fixture-2 (got #{saved_user.strip.inspect})")

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      begin
        wait_until(35, 'OWN-TUN-35: saving new username+password while waiting for network stalled auto-reconnect') do
          connected_state == 'connected' && own_tun_interface
        end
      rescue StandardError => err
        st = cli_json('status') rescue {}
        raise "#{err.message} (status_before_cleanup=#{JSON.generate(st)})"
      end
      elapsed = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(2)
      own_tun_dns(session.directory, session.options)
      { saved_username: saved_user.strip, helper_restart: restart_info,
        reconnected_after_account_save_seconds: elapsed, state: connected_state }
    ensure
      cli('disconnect') rescue nil
      wait_until(10, 'OWN-TUN-35: cleanup disconnect did not settle') { connected_state == 'disconnected' } rescue nil
      protection_request(session.id, 'restore-dhcp-service', seconds: 28) rescue nil
      cli('drop-protection', 'on') rescue nil
    end
  end
end

# OWN-TUN-37 (stuck-audit #4b): Changing ONLY username with blank password while waiting for network.
# Staying connected and restarting the background service during link-down enters genuine automatic
# waiting-for-network (`protectedLoginRetryPending`, DESIGN §106). On unfixed d12fb6cf,
# saveCredentialsFromUI checks hasCredentials against the OLD username, skips KeychainStore.save,
# overwrites username to one with no keychain entry, and stalls auto-reconnect.
# Fixed code rejects the save with a password prompt, keeps the original account, and reconnects.
def case_own_tun_37(scratch)
  connected_case(scratch, 'OWN-TUN-37') do |session|
    begin
      original_user, = Open3.capture3('/usr/bin/defaults', 'read', 'group.com.alwaysconnect.app', 'username')
      original_user = original_user.strip
      check(!original_user.empty?, 'OWN-TUN-37: original stored username is empty')

      cli('drop-protection', 'on')
      check(connected_state == 'connected' && own_tun_interface, 'OWN-TUN-37: expected live VPN before link-down')

      lifecycle_mark(session.id, 'settings-open-ready')
      lifecycle_wait(session.id, 'settings-ready', 35)

      log_baseline = own_helper_log
      restart_info = nil
      VMFaults.with_fault('link-down', seconds: 35) do
        restart_info = protection_request(session.id, 'restart-helper', seconds: 15)
        wait_until(15, 'OWN-TUN-37: App did not enter automatic waiting-for-network retry after helper restart') do
          st = cli_json('status')
          holding = st.dig('drop_protection', 'holding') == true
          state = st.dig('connection', 'state')
          paused = own_new_log(log_baseline).any? { |line| line.include?('protected login paused:') }
          holding && %w[connecting reconnecting].include?(state) && paused
        end
        lifecycle_mark(session.id, 'waiting-for-network')
        lifecycle_wait(session.id, 'account-saved', 18)
      end

      saved_user, = Open3.capture3('/usr/bin/defaults', 'read', 'group.com.alwaysconnect.app', 'username')
      check(saved_user.strip == original_user,
            "OWN-TUN-37: changing username with blank password overwrote stored username (#{original_user.inspect} -> #{saved_user.strip.inspect})")

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      begin
        wait_until(35, 'OWN-TUN-37: rejected blank-password username edit stalled auto-reconnect with original account') do
          connected_state == 'connected' && own_tun_interface
        end
      rescue StandardError => err
        st = cli_json('status') rescue {}
        raise "#{err.message} (status_before_cleanup=#{JSON.generate(st)})"
      end
      elapsed = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(2)
      own_tun_dns(session.directory, session.options)
      { original_username: original_user, kept_username: saved_user.strip, helper_restart: restart_info,
        reconnected_with_original_account_seconds: elapsed, state: connected_state }
    ensure
      cli('disconnect') rescue nil
      wait_until(10, 'OWN-TUN-37: cleanup disconnect did not settle') { connected_state == 'disconnected' } rescue nil
      protection_request(session.id, 'restore-dhcp-service', seconds: 28) rescue nil
      cli('drop-protection', 'on') rescue nil
    end
  end
end

# OWN-TUN-36 (stuck-audit #5): Clicking forced restore (强制恢复网络) and cancelling its password prompt.
# On unfixed code, prepareForForcedRestore cancels protectedLoginRetry & invalidates sessions, while
# forcedRestoreAbandoned only clears resettingNetwork, leaving the App stuck without resuming login.
def case_own_tun_36(scratch)
  connected_case(scratch, 'OWN-TUN-36') do |session|
    begin
      cli('drop-protection', 'on')
      cli('disconnect')
      wait_until(12, 'OWN-TUN-36: initial disconnect did not settle') do
        connected_state == 'disconnected' && !own_tun_interface
      end
      protection_request(session.id, 'freeze-helper', seconds: 10)

      # Trigger servicePatience timeout (5 s) while cleanly disconnected -> helperUnresponsive=true
      # with switchIsOn=false so the following connect actually enters protectedLoginRetryPending.
      disc_thread = Thread.new { Open3.capture3(CLI, '--json', 'disconnect') }
      sleep 6.0
      disc_thread.join(2)

      # Start protected login while Helper is frozen -> loginIntentActive=true + protectedLoginRetryPending=true
      # while helperUnresponsive remains true, so panel offers 「强制恢复网络（需电脑密码）」.
      conn_thread = Thread.new { Open3.capture3(CLI, '--json', 'connect') }
      sleep 4.0
      conn_thread.join(2)

      lifecycle_mark(session.id, 'forced-restore-ready')
      lifecycle_wait(session.id, 'forced-restore-cancelled', 55)

      started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      wait_until(30, 'OWN-TUN-36: cancelling forced restore left App stuck without resuming reconnect') do
        connected_state == 'connected' && own_tun_interface
      end
      elapsed = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - started).round(2)
      own_tun_dns(session.directory, session.options)
      { recovered_after_forced_cancel_seconds: elapsed, state: connected_state }
    ensure
      cli('disconnect') rescue nil
      cli('drop-protection', 'on') rescue nil
    end
  end
end

public :case_own_tun_33, :case_own_tun_34, :case_own_tun_35, :case_own_tun_36, :case_own_tun_37
