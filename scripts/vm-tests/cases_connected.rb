# The VPN is already up when something goes wrong. These cases use the staged
# gateway with the signed App's own relay, engine, routes and firewall. Each
# runs detached inside the guest's alwaysconnect run (GUARDED_FIXTURE_CASES);
# connected_cases.py holds the fixtures and the root observer on the host side.

# From the fault, or from the network's return, to a working VPN.
CONNECTED_BACK = 60
# A public-looking address that no rule or fixture knows.
CONNECTED_UNLISTED = '203.0.113.77'.freeze

ConnectedSession = Struct.new(:id, :directory, :options, :endpoint, :address, :router, :tunnel, keyword_init: true)

# nil while the App is away, so a case can poll across a crash or a relaunch.
def connected_state
  own_tun_state.last
rescue GuestCommandFailed, JSON::ParserError
  nil
end

def connected_counts(directory)
  %w[login-complete connected].to_h { |name| [name, own_tun_events(directory, name).size] }
end

# Back on the session it already had: a new tunnel but no new login, so a real
# gateway would not ask for another approval on the phone.
def connected_again(session, before, started: lifecycle_now, logins: 0, within: CONNECTED_BACK)
  wait_until([within - (lifecycle_now - started), 1].max, "The VPN did not come back within #{within} seconds") do
    own_tun_events(session.directory, 'connected').size > before.fetch('connected') && connected_state == 'connected'
  end
  seconds = (lifecycle_now - started).round(2)
  own_tun_connected(session.directory, connects: before.fetch('connected') + 1)
  own_tun_dns(session.directory, session.options)
  added = connected_counts(session.directory).fetch('login-complete') - before.fetch('login-complete')
  check(added == logins, "Coming back took #{added} logins at the gateway instead of #{logins}")
  seconds
end

# en0 is watched from before the fault until the VPN is back, while probes keep
# asking for a public site. Only LAN, DHCP and link-local traffic may leave
# (the staged gateway is on the LAN); the two pings prove both that the capture
# sees packets and that the LAN stays reachable.
def connected_without_leaks(session)
  gateway = protection_capture_start(session.id)
  protection_ping(gateway)
  outcome = protection_with_active_probes(session.address) do
    observed = yield
    protection_ping(gateway)
    lifecycle_mark(session.id, 'capture-stop.request')
    observed.merge(capture: protection_capture_result(session.id, seconds: 15))
  end
  check(outcome.dig(:capture, 'gateway_ping_packets') >= 2, 'The capture missed the pings at its start and end')
  outcome
end

def connected_direct_again(session, baseline)
  wait_until(15, 'Routes, interface or system DNS did not return to direct mode') do
    own_tun_state.last == 'disconnected' && !own_tun_interface && own_tun_network == baseline &&
      protection_https(session.address).zero?
  end
  released = protection_request(session.id, 'released-9', seconds: 8)
  check(released.fetch('rules').zero?, 'Protection rules were left behind after a manual disconnect')
end

# Connects the way the App does for a user, hands the live session to the block
# and always leaves the guest on its direct network. The gateway serves one of
# the sites the App tries after connecting; without it the App would end the
# VPN after 30 seconds (OWN-TUN-06). connect: replaces the command that starts
# the connection. protect_first: drop protection is on before the first login,
# as it is for users, so the network is closed while the login waits.
def connected_case(scratch, id, protection: true, before_connect: nil, during_login: nil, connect: nil, protect_first: false)
  lifecycle_require_host(id)
  protection_message(id, 'observer')
  directory = own_tun_dir(id)
  baseline = nil
  observed = {}
  own_tun_gateway(directory) do |endpoint, options, probe_handshakes|
    own_tun_configure(scratch, endpoint, placeholder: protect_first)
    own_tun_preflight(directory, options, observed)
    session = ConnectedSession.new(id: id, directory: directory, options: options, endpoint: endpoint,
                                   address: IPAddr.new(options.fetch('public_probe')))
    before_connect&.call(session)
    baseline = own_tun_network
    session.router = baseline.first.first
    begin
      FileUtils.touch(File.join(directory, 'serve-web'))
      own_tun_protect_and_wait_for_lookup(directory) if protect_first
      connect ? connect.call(session) : cli('connect')
      during_login&.call(session)
      session.tunnel = own_tun_connected(directory)
      own_tun_dns(directory, options)
      if protection
        cli('drop-protection', 'on')
        wait_until(8, 'Drop protection did not turn on while connected') do
          cli_json('status').dig('drop_protection', 'on') == true
        end
        sleep 1
        protection_block_rules(id, 'held-0')
      end
      observed.merge!(yield(session))
    rescue StandardError
      observed.merge!(own_tun_failure_evidence(directory, probe_handshakes))
      raise
    ensure
      failure = $!
      begin
        connected_cleanup(session, baseline)
      rescue StandardError => cleanup
        observed[:cleanup_failure] = safe_error(cleanup.message)
        observed[:cleanup_evidence] = own_tun_failure_evidence(directory, probe_handshakes)
        raise unless failure
      end
    end
  end
  observed.merge(direct_network_restored: true)
rescue VMFaults::Error => error
  raise VMFaults::Error.new(error.status, error.message, (observed || {}).merge(error.observed || {}))
rescue StandardError => error
  raise VMFaults::Error.new('fail', safe_error(error.message), observed || {})
end

def connected_cleanup(session, baseline)
  unless protection_app_pid
    open_app
    wait_until(25, 'The App did not reopen for the cleanup') { Open3.capture3(CLI, 'version').last.success? }
  end
  cli('disconnect')
  cli('wait', '--until', 'direct', '--timeout', '20')
  connected_direct_again(session, baseline)
end

def own_tun_relay_closed_count
  path = File.expand_path('~/Library/Logs/AlwaysConnect/relay.log')
  return 0 unless File.file?(path)

  File.readlines(path, encoding: 'UTF-8').count { |line| line.scrub.include?(' closed after ') }
rescue StandardError
  0
end

# The network goes away until the relay closes the tunnel pair and comes back,
# as when Wi-Fi drops. Also verify a short drop where the pair stays alive
# (no reconnect, no re-login, zero leaks, tunnel web stays working). Then drop
# four more times until pair close: its address returns a moment after the link,
# and a route written in between once kept the VPN down for good, about every
# third time (DESIGN §125.16).
def case_own_tun_03(scratch)
  connected_case(scratch, 'OWN-TUN-03') do |session|
    before = connected_counts(session.directory)
    closed_before = own_tun_relay_closed_count
    first = connected_without_leaks(session) do
      away = nil
      restored = VMFaults.with_fault('link-down', seconds: 25) do |fault|
        check(fault.applied.values_at('interface_up', 'physical_default_present') == [false, false],
              'The guest link did not go down')
        started = lifecycle_now
        wait_until(8, 'The App still reported a working VPN with the network gone') do
          status = cli_json('status')
          status.dig('connection', 'state') == 'reconnecting' && status.dig('drop_protection', 'holding') == true
        end
        away = (lifecycle_now - started).round(2)
        wait_until(20, 'The relay pair did not close while the link stayed down') do
          own_tun_relay_closed_count > closed_before
        end
        fault.restore
      end
      check(restored.values_at('same_default_route', 'ipv4_present') == [true, true],
            'The guest link did not come back at the end of the fault')
      { reported_down_after: away, back_after_link: connected_again(session, before) }
    end

    # Short cut: restore before the relay (~8s) declares the gateway pair dead.
    # The existing tunnel stays up: no reconnect, no re-login, zero leaks, web works.
    sleep 1
    before_short = connected_counts(session.directory)
    closed_before_short = own_tun_relay_closed_count
    short_cut = connected_without_leaks(session) do
      restored = VMFaults.with_fault('link-down', seconds: 2, &:wait)
      check(restored.values_at('same_default_route', 'ipv4_present') == [true, true],
            'The guest link did not recover after the short cut')
      wait_until(15, 'The VPN did not return to connected after the short cut') do
        connected_state == 'connected'
      end
      if own_tun_relay_closed_count == closed_before_short
        after_short = connected_counts(session.directory)
        check(after_short.fetch('connected') == before_short.fetch('connected'),
              "Short cut unexpectedly reconnected (#{before_short['connected']} -> #{after_short['connected']})")
        check(after_short.fetch('login-complete') == before_short.fetch('login-complete'),
              "Short cut unexpectedly re-logged in (#{before_short['login-complete']} -> #{after_short['login-complete']})")
        own_tun_dns(session.directory, session.options)
        check(chaos_tunnel_web_ok?(session),
              'Web access through the tunnel failed after short cut recovery')
        { pair_stayed_open: true, reconnected: false, relogged_in: false, web_ok: true }
      else
        { pair_stayed_open: false, back_after_short: connected_again(session, before_short) }
      end
    end

    again = 4.times.map do
      sleep 1
      before = connected_counts(session.directory)
      closed_before = own_tun_relay_closed_count
      VMFaults.with_fault('link-down', seconds: 25) do |fault|
        wait_until(20, 'The relay pair did not close during repeated link-down') do
          own_tun_relay_closed_count > closed_before
        end
        fault.restore
      end
      connected_again(session, before)
    end
    first.merge(short_cut: short_cut, back_after_four_more: again)
  end
end

# The App dies while connected. Its relay carries the tunnel, so the tunnel
# dies with it; the background service must keep the network closed, reopen the
# App and get back on the saved session.
def case_own_tun_04(scratch)
  connected_case(scratch, 'OWN-TUN-04') do |session|
    before = connected_counts(session.directory)
    previous = protection_app_pid
    check(previous, 'The App was not running before the crash')
    connected_without_leaks(session) do
      started = lifecycle_now
      Process.kill('KILL', previous)
      wait_until(40, 'The background service did not reopen the crashed App') do
        current = protection_app_pid
        current && current != previous
      end
      reopened = (lifecycle_now - started).round(2)
      { app_sigkill: true, reopened_after: reopened, back_after: connected_again(session, before, started: started) }
    end
  end
end

# The background service dies while connected.
def case_own_tun_05(scratch)
  connected_case(scratch, 'OWN-TUN-05') do |session|
    before = connected_counts(session.directory)
    outcome = connected_without_leaks(session) do
      started = lifecycle_now
      replaced = protection_request(session.id, 'restart-helper', seconds: 34)
      check(replaced == { 'pid_changed' => true, 'signal' => 9 }, 'launchd did not replace the killed background service')
      { service_sigkill: true, back_after: connected_again(session, before, started: started) }
    end
    processes = protection_request(session.id, 'own-clean').fetch('openconnect_processes')
    check(processes == 1, "#{processes} OpenConnect processes were running after the service came back")
    outcome.merge(openconnect_processes: processes)
  end
end

# Connected, but nothing gets through: the App gives up after 30 seconds and
# hands the direct network back, the one time it ends a VPN on its own
# (DESIGN §26.11). First the same session with one of its test sites answering
# inside the tunnel, which has to stay up well past those 30 seconds.
def case_own_tun_06(scratch)
  connected_case(scratch, 'OWN-TUN-06') do |session|
    healthy_until = lifecycle_now + 40
    while lifecycle_now < healthy_until
      check(own_tun_state.last == 'connected', 'The App ended a VPN whose traffic was getting through')
      sleep 1
    end
    answered = own_tun_events(session.directory, 'web-request').size
    check(answered.positive?, 'The App never asked for a test site through the tunnel')

    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
    File.unlink(File.join(session.directory, 'serve-web'))
    before = connected_counts(session.directory)
    cli('connect')
    own_tun_connected(session.directory, connects: before.fetch('connected') + 1)
    started = lifecycle_now
    wait_until(60, 'The App kept a VPN that carried no traffic') { connected_state == 'disconnected' }
    ended = (lifecycle_now - started).round(2)
    check(ended >= 20, "The App ended the VPN after only #{ended} seconds")
    cli('wait', '--until', 'direct', '--timeout', '10')
    wait_until(8, 'Public HTTPS did not come back after the App ended the VPN') do
      protection_https(session.address).zero?
    end
    check(protection_request(session.id, 'released-1').fetch('rules').zero?, 'Protection rules outlived the ended VPN')
    reason = cli_json('status')['last_error']
    check(reason.to_s.include?('上不了网'), "status did not say why the App ended the VPN: #{reason.inspect}")
    lifecycle_mark(session.id, 'ended')
    lifecycle_wait(session.id, 'panel-verified', 60)
    check(own_tun_state.last == 'disconnected' &&
          connected_counts(session.directory).fetch('connected') == before.fetch('connected') + 1,
          'The App connected again on its own after ending the VPN')
    { healthy_seconds: 40, test_site_requests: answered, ended_after: ended, panel_explains: true, status_reason: reason }
  end
end

# The DNS fixture listens on the guest's own address, so its answers pass lo0,
# where drop protection rightly lets no lookup through. A site on the direct
# list needs a resolver on the network, as at home: the router.
def connected_with_router_dns(session, seconds: 150)
  VMFaults.with_fault('dns-servers', seconds: seconds, parameters: [session.router]) { yield }
end

# The listed site resolves through the local network, leaves by the physical
# card and opens, while an address nobody listed stays in the VPN.
def connected_listed_site(session, step, router: nil, seconds: 15)
  started = lifecycle_now
  seen = {}
  begin
    wait_until(seconds, "#{step}: the listed site did not leave by the physical network") do
      site = system_ipv4(PROBE_HOST).first&.to_s
      gateway, interface = site ? own_tun_route(site) : []
      seen = { resolved: !site.nil?, interface: interface, router: gateway }
      seen[:https] = interface == 'en0' && (router.nil? || gateway == router) && online?
    end
  rescue StandardError => error
    raise VMFaults::Error.new('fail', safe_error(error.message), seen)
  end
  tunnel = own_tun_interface
  check(tunnel && own_tun_route(CONNECTED_UNLISTED).last == tunnel, "#{step}: an unlisted address left the VPN")
  { seconds: (lifecycle_now - started).round(2), router: seen[:router] }
end

# The direct list while connected: a listed site leaves by the physical
# network with drop protection on, everything else stays in the VPN, and
# existing connections follow the switch.
def case_own_tun_07(scratch)
  stream = nil
  connected_case(scratch, 'OWN-TUN-07') do |session|
    check(own_tun_route(session.address.to_s).last == session.tunnel && protection_https(session.address) != 0,
          'The public site did not use the VPN before it was listed')
    connected_with_router_dns(session) do
      cli('config', 'set', 'split.direct.rules', JSON.generate(["full:#{PROBE_HOST}"]))
      cli('config', 'set', 'split.direct.exceptions', JSON.generate([]))
      cli('split', 'direct', 'on')
      first = connected_listed_site(session, 'first use')
      own_tun_dns(session.directory, session.options)
      # Folded from TDNS-03: physical DNS must never see tunnel-domain lookups.
      phys_hits = vm_dns_events(session.options.fetch('physical_dns'), OWN_TUN_NAME).size
      check(phys_hits.zero?, "Physical DNS received #{phys_hits} tunnel-domain lookups")
      site = system_ipv4(PROBE_HOST).first.to_s
      stream = public_net_stream(PROBE_HOST, site)

      # Folded from SPD-03: adding a split direct exception immediately cuts the direct stream
      # and routes the site back into the tunnel; clearing restores direct.
      cli('config', 'set', 'split.direct.exceptions', JSON.generate(["full:#{PROBE_HOST}"]))
      exc_ended = public_net_stream_state(stream, 6)
      check(%i[reset eof].include?(exc_ended), 'Direct connection survived adding a split exception')
      wait_until(8, 'Site did not return to tunnel after split exception') do
        own_tun_route(site).last == session.tunnel
      end
      stream.close rescue nil
      cli('config', 'set', 'split.direct.exceptions', JSON.generate([]))
      connected_listed_site(session, 'after removing exception')
      stream = public_net_stream(PROBE_HOST, site)

      cli('split', 'direct', 'off')
      ended = public_net_stream_state(stream, 6)
      check(%i[reset eof].include?(ended), 'A direct connection survived turning the direct list off')
      wait_until(8, 'The site kept its direct route after the list was turned off') do
        own_tun_route(site).last == session.tunnel
      end
      check(protection_https(IPAddr.new(site), seconds: 3) != 0, 'The site still opened outside the VPN')

      cli('split', 'direct', 'on')
      { listed_after: first.fetch(:seconds), exception_cut: exc_ended.to_s,
        physical_dns_tunnel_queries: phys_hits, old_connection: ended.to_s,
        listed_again_after: connected_listed_site(session, 'switched back on').fetch(:seconds) }
    end
  ensure
    stream&.close
  end
end

# Opening the App connects without another click, and asks for one login only.
def case_own_tun_08(scratch)
  connected_case(scratch, 'OWN-TUN-08') do |session|
    before = connected_counts(session.directory)
    cli('config', 'set', 'general.auto_connect_on_launch', 'on')
    cli('app', 'quit')
    wait_for_app_quit
    wait_until(12, 'Quitting the App did not give the direct network back') do
      !own_tun_interface && own_tun_route.last == 'en0' && protection_https(session.address).zero?
    end
    check(protection_request(session.id, 'released-1').fetch('rules').zero?, 'Protection rules survived quitting the App')
    started = lifecycle_now
    open_app
    { back_after_launch: connected_again(session, before, started: started, logins: 1) }
  end
end

# Drop protection off: when the tunnel process ends, the direct network is
# usable at once, and the traffic goes back into the VPN when that returns.
# Exercises BOTH gateway rejection modes (DESIGN §151):
#   1. reject-session (HTTP 401): gateway explicitly turned the saved session
#      down -> fresh password login expected (logins: 1).
#   2. reject-connect (HTTP 503): gateway temporarily unavailable -> saved
#      session must survive and reconnect without re-login (logins: 0).
def case_own_tun_09(scratch)
  connected_case(scratch, 'OWN-TUN-09', protection: false) do |session|
    before = connected_counts(session.directory)
    check(protection_https(session.address) != 0, 'A public site opened outside the VPN while connected')
    reject_session = File.join(session.directory, 'reject-session')
    FileUtils.touch(reject_session)
    started = lifecycle_now
    protection_request(session.id, 'kill-openconnect-1')
    wait_until(15, 'The direct network was not usable after the VPN dropped with drop protection off') do
      connected_state == 'reconnecting' && protection_https(session.address).zero?
    end
    direct_after = (lifecycle_now - started).round(2)
    status = cli_json('status').fetch('drop_protection')
    check(status == { 'on' => false, 'holding' => false }, 'The App reported a hold with drop protection off')
    check(protection_anchor(session.id, 'sample-0').fetch('block_rules').zero?, 'Rules blocked the network with drop protection off')
    wait_until(20, 'The App did not hit the 401 session rejection during reconnect') do
      own_tun_events(session.directory, 'session-rejected').any?
    end
    File.unlink(reject_session)
    # The gateway explicitly turned the saved session down (401), so one fresh login is due.
    back = connected_again(session, before, logins: 1)
    check(own_tun_route(CONNECTED_UNLISTED).last == own_tun_interface && protection_https(session.address) != 0,
          'Public traffic stayed on the local network after the VPN came back from 401')

    # Phase 2: transient HTTP 503 (reject-connect) must keep the saved session (logins: 0).
    before_503 = connected_counts(session.directory)
    rejected_before = own_tun_events(session.directory, 'connect-rejected').size
    reject_503 = File.join(session.directory, 'reject-connect')
    FileUtils.touch(reject_503)
    protection_request(session.id, 'kill-openconnect-2')
    wait_until(20, 'The App did not hit the transient 503 during reconnect') do
      own_tun_events(session.directory, 'connect-rejected').size > rejected_before
    end
    File.unlink(reject_503)
    back_503 = connected_again(session, before_503, logins: 0)
    check(own_tun_route(CONNECTED_UNLISTED).last == own_tun_interface && protection_https(session.address) != 0,
          'Public traffic stayed on the local network after the VPN came back from transient 503')

    # The drop is on record as recovered, and clearing the history works on a
    # history that has something in it.
    records = wait_until(8, 'The recovered drop was not recorded') do
      drops = cli_json('drops').dig('result', 'drops')
      drops if drops.any? { |row| row['outcome'] == 'recovered' }
    end
    cli('drops', 'clear')
    check(cli_json('drops').dig('result', 'drops') == [], 'Clearing the drop history left records')
    { direct_after: direct_after, back_after: back, back_after_503: back_503,
      recorded_drops: records.size, recorded_outcome: 'recovered' }
  end
end

# Drop protection off and a gateway that is gone. openconnect tries again for
# five minutes, and every packet went into the dead tunnel meanwhile (DESIGN
# §125.1). Then it goes while protection holds the network: turning protection
# off has to open it at once. Both times the saved session has to survive, or
# coming back would take another approval on the phone.
def case_own_tun_19(scratch)
  connected_case(scratch, 'OWN-TUN-19', protection: false) do |session|
    gone = %w[gateway-down drop-tunnel].map { |name| File.join(session.directory, name) }
    direct = -> { own_tun_route.last == 'en0' && protection_https(session.address, seconds: 3).zero? }
    back = lambda do |before|
      gone.each { |flag| File.unlink(flag) }
      seconds = connected_again(session, before)
      check(own_tun_route(CONNECTED_UNLISTED).last == own_tun_interface, 'Public traffic stayed on the local network')
      seconds
    end

    before = connected_counts(session.directory)
    FileUtils.touch(gone)
    started = lifecycle_now
    wait_until(35, 'The local network stayed unusable with drop protection off and the gateway gone') { direct.call }
    given_back = (lifecycle_now - started).round(2)
    5.times do
      check(direct.call && connected_state == 'reconnecting', 'The local network went away again while the App went on trying')
      sleep 1
    end
    resumed = back.call(before)

    cli('drop-protection', 'on')
    wait_until(8, 'Drop protection did not turn on') { cli_json('status').dig('drop_protection', 'on') == true }
    before = connected_counts(session.directory)
    FileUtils.touch(gone)
    connected_wait_for_hold
    check(!direct.call, 'The network was open while drop protection held it')
    started = lifecycle_now
    cli('drop-protection', 'off')
    wait_until(10, 'Turning drop protection off did not open the network while the VPN was down') { direct.call }
    opened = (lifecycle_now - started).round(2)
    { given_back_after: given_back, resumed_after: resumed, opened_by_the_switch_after: opened,
      resumed_again_after: back.call(before), logins: 1 }
  end
end

# Updating the background service while connected: the network stays closed
# during the swap and the session comes back without another login. The host
# answers the administrator prompt.
def case_own_tun_10(scratch)
  connected_case(scratch, 'OWN-TUN-10') do |session|
    before = connected_counts(session.directory)
    outcome = connected_without_leaks(session) do
      started = lifecycle_now
      errors = File.join(scratch, 'install-errors')
      installer = Process.spawn(CLI, '--json', 'helper', 'install', out: File::NULL, err: errors)
      lifecycle_mark(session.id, 'install-started')
      status = nil
      wait_until(75, 'Installing the background service did not finish') do
        _, status = Process.wait2(installer, Process::WNOHANG)
        status
      end
      check(status.success?, "Installing the background service exited #{status.exitstatus}. #{safe_error(File.read(errors))}")
      { install_exit: 0, back_after: connected_again(session, before, started: started) }
    end
    processes = protection_request(session.id, 'own-clean').fetch('openconnect_processes')
    check(processes == 1, "#{processes} OpenConnect processes were running after the update")
    wait_until(8, 'The update is on record as a drop that never recovered') do
      cli_json('drops').dig('result', 'drops').all? { |row| row['outcome'] == 'recovered' }
    end
    outcome.merge(openconnect_processes: processes)
  end
end

# The first start of a new version with auto-connect on, while the old service
# is still there: the login has to wait for the new one. Prepared on the old
# one it was refused, and once hung for 87 seconds (DESIGN §69.19). The host
# installs the version, opens it and answers the administrator prompt. Not
# inside the guest's own run: that is a process of the App as well, and the
# installer waits for all of them to quit.
def case_own_tun_18(scratch)
  connected_case(scratch, 'OWN-TUN-18') do |session|
    before = connected_counts(session.directory)
    cli('config', 'set', 'general.auto_connect_on_launch', 'on')
    log = File.expand_path('~/Library/Logs/AlwaysConnect/relay.log')
    offset = File.size(log)
    lifecycle_mark(session.id, 'update-ready')
    lifecycle_wait(session.id, 'approved', 120)
    # macOS asks for the keychain again after every update, and the host needs
    # a while to find and answer each question.
    back = connected_again(session, before, logins: 1, within: 180)
    steps = File.open(log, 'rb') { |file| file.seek(offset) && file.read.to_s.force_encoding('UTF-8').scrub }
    asked = steps.scan('login: asking the service to start the engine').size
    refused = steps.scan(/login: step failed: .*/)
    check(asked == 1 && refused.empty?, "The first login after the update was asked for #{asked} times. #{refused.first}")
    check(cli_json('status').dig('helper', 'matches_bundle') == true, 'The background service is still the old one')
    { back_after_approval: back, logins: 1 }
  end
end

# Another server, picked while connected: the old session ends first, then the
# new server is looked up and signed in to once.
def case_own_tun_11(scratch)
  connected_case(scratch, 'OWN-TUN-11') do |session|
    second = "https://#{session.options.fetch('second_hostname')}:#{session.options.fetch('port')}"
    servers = [{ name: 'VM CSTP', address: session.endpoint }, { name: 'VM CSTP B', address: second }]
    cli('config', 'set', 'cisco.server', JSON.generate(servers))
    other = -> { own_tun_events(session.directory, 'tls-server-name').count { |row| row['outcome'] == 'mismatch' } }
    check(own_tun_state.last == 'connected' && other.call.zero?, 'Saving a second server disturbed the live session')
    before = connected_counts(session.directory)
    cli('server', 'switch', 'VM CSTP B')
    seconds = connected_again(session, before, logins: 1)
    check(other.call.positive?, 'The App did not sign in to the second server')
    closed = own_tun_events(session.directory, 'disconnected').size
    check(closed >= 1, 'The first session was still open after switching servers')
    { switched_after: seconds, sessions_closed: closed }
  end
end

# What the service said about the network lately, and the IPv4 default routes.
def connected_network_evidence
  routes = command('/usr/sbin/netstat', '-rn', '-f', 'inet').lines.grep(/\A(?:default|0\/1|128\.0\/1)\b/).map { |line| line.split.first(4).join(' ') }
  log = own_log_excerpt(own_helper_log, limit: 30, pattern: /network|route|reroute|路由|换网|path check|state=/)
  { default_routes: routes, service_log: log }
end

# Connected, public traffic in the tunnel and the tunnel's DNS answering, and
# all of it for longer than the five seconds between the service's own looks at
# the network: right after a change everything still seems fine. Returns how
# long it took until it stayed that way.
def connected_settled(session, seconds: 60)
  started = lifecycle_now
  good_since = nil
  seen = {}
  begin
    wait_until(seconds, 'The VPN was not working again after the network changed') do
      tunnel = own_tun_interface
      seen = { state: connected_state, public_route: own_tun_route(CONNECTED_UNLISTED).last, tunnel: tunnel }
      fine = seen[:state] == 'connected' && tunnel && seen[:public_route] == tunnel &&
             system_ipv4(OWN_TUN_NAME).map(&:to_s).include?(OWN_TUN_ANSWER)
      good_since = fine ? good_since || lifecycle_now : nil
      good_since && lifecycle_now - good_since >= 7
    end
  rescue StandardError => error
    raise VMFaults::Error.new('fail', safe_error(error.message), seen.merge(connected_counts(session.directory), connected_network_evidence))
  end
  (good_since - started).round(2)
end

# Another network, as after a Wi-Fi switch: the system settings name a
# different working router, and macOS puts its own default route back in that
# moment. The VPN and the direct list have to follow without a leak.
def case_own_tun_12(scratch)
  connected_case(scratch, 'OWN-TUN-12') do |session|
    outcome = connected_without_leaks(session) do
      moved = VMFaults.with_fault('router-switch', seconds: 90) { connected_settled(session) }
      { on_the_new_router: moved, back_on_the_old_router: connected_settled(session) }
    end
    followed = connected_with_router_dns(session) do
      cli('config', 'set', 'split.direct.rules', JSON.generate(["full:#{PROBE_HOST}"]))
      cli('split', 'direct', 'on')
      home = connected_listed_site(session, 'before moving').fetch(:router)
      away = VMFaults.with_fault('router-switch', seconds: 60) do |fault|
        connected_listed_site(session, 'second network', router: fault.applied.fetch('router'), seconds: 40)
      end
      { second_network: away.fetch(:seconds),
        back_home: connected_listed_site(session, 'back home', router: home, seconds: 40).fetch(:seconds) }
    end
    outcome.merge(direct_site_followed: followed)
  end
end

def connected_ipv6_attempts
  target = '2001:db8:ffff::1'
  Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--globoff', '-6', '--silent', '--max-time', '1',
                 "https://[#{target}]/")
  Open3.capture3('/sbin/ping6', '-n', '-c', '1', '-X', '1', target)
  UDPSocket.open(Socket::AF_INET6) { |socket| socket.send('alwaysconnect-guest-probe', 0, target, 443) }
rescue SystemCallError
  # Refused by the firewall or without a route: what the capture must confirm.
  nil
end

# A network with public IPv6, while the VPN carries IPv4 only: nothing may
# leave over IPv6 while connected, while blocked, or in between.
def case_own_tun_13(scratch)
  prepare = lambda do |session|
    protection_request(session.id, 'ipv6-up', seconds: 15)
    lifecycle_mark(session.id, 'ipv6-control.request')
    3.times { connected_ipv6_attempts }
    seen = protection_message(session.id, 'ipv6-control', seconds: 15).fetch('ipv6_probe_seen')
    raise VMFaults::Error.new('inject-failed', 'IPv6 probes did not leave the guest before connecting') unless seen
  end
  connected_case(scratch, 'OWN-TUN-13', before_connect: prepare) do |session|
    before = connected_counts(session.directory)
    reject = File.join(session.directory, 'reject-connect')
    drop = File.join(session.directory, 'drop-tunnel')
    outcome = connected_without_leaks(session) do
      2.times { connected_ipv6_attempts }
      FileUtils.touch([reject, drop])
      connected_ipv6_attempts
      connected_wait_for_hold
      File.unlink(drop)
      2.times { connected_ipv6_attempts }
      wait_until(20, 'The App did not keep trying to reconnect') do
        own_tun_events(session.directory, 'connect-rejected').any?
      end
      File.unlink(reject)
      back = connected_again(session, before)
      connected_ipv6_attempts
      { back_after: back }
    end
    check(outcome.dig(:capture, 'ipv6_probe_packets').zero?, 'IPv6 traffic left the guest outside the VPN')
    outcome
  end
end

def connected_wait_for_hold
  wait_until(20, 'The App did not report a hold after the VPN dropped') do
    status = cli_json('status')
    status.dig('connection', 'state') == 'reconnecting' && status.dig('drop_protection', 'holding') == true
  end
end

# The network and the settings keep changing while a real session is down.
# DROP-06, DROP-07 and DROP-16 do this on a first login that never connected,
# which runs different code in the service.
def case_own_tun_14(scratch)
  connected_case(scratch, 'OWN-TUN-14') do |session|
    before = connected_counts(session.directory)
    reject = File.join(session.directory, 'reject-connect')
    drop = File.join(session.directory, 'drop-tunnel')
    outcome = connected_without_leaks(session) do
      FileUtils.touch([reject, drop])
      connected_wait_for_hold
      File.unlink(drop)
      VMFaults.with_fault('dns-servers', seconds: 25, parameters: ['192.0.2.53']) do
        2.times { protection_no_dns('192.0.2.53') }
        connected_wait_for_hold
      end
      cli('config', 'set', 'split.direct.rules', JSON.generate(['full:vm-direct-switch.example']))
      %w[on off on].each { |state| cli('split', 'direct', state) }
      connected_wait_for_hold
      VMFaults.with_fault('no-address', seconds: 8) do |fault|
        check(fault.applied.fetch('ipv4_present') == false, 'The guest kept its address')
        fault.wait
      end
      connected_wait_for_hold
      File.unlink(reject)
      { back_after: connected_again(session, before) }
    end
    check(outcome.dig(:capture, 'new_dns_packets').zero?, 'A query to the new DNS server left the guest')
    outcome
  end
end

# A slow, lossy network is not a broken one: the VPN stays up.
def case_own_tun_15(scratch)
  connected_case(scratch, 'OWN-TUN-15') do |session|
    before = connected_counts(session.directory)
    answers = 0
    link = VMFaults.with_fault('slow', seconds: 55, parameters: [300, 0.05]) do |fault|
      finish = lifecycle_now + 30
      while lifecycle_now < finish
        check(connected_state == 'connected', 'The App dropped the VPN on a slow network')
        answers += 1 if system_ipv4(OWN_TUN_NAME).map(&:to_s).include?(OWN_TUN_ANSWER)
        sleep 1.0
      end
      fault.applied
    end
    after = connected_counts(session.directory)
    check(after == before, 'The VPN reconnected or signed in again on a slow network')
    check(answers >= 5, "Only #{answers} lookups through the tunnel were answered on a slow network")
    { seconds: 30, average_rtt_ms: link['average_rtt_ms'], loss: link['loss'], tunnel_lookups_answered: answers }
  end
end

# The gateway wants more than the password (DESIGN §126). The host side answers
# in the App's own bubble and panel (connected_cases.py).
CONNECTED_CODES = %w[246810 135790].freeze

def connected_second_step(session, kind)
  File.write(File.join(session.directory, 'second-factor'), kind)
end

# The App asks, a script that waits is told a person is needed, and nobody is
# sent to the phone.
def connected_question(session, number, asked:, before_mark: nil)
  wait_until(40, "The gateway never asked its question #{number}") do
    own_tun_events(session.directory, 'second-step').size >= asked
  end
  wait_until(12, "The App did not say that question #{number} waits for the user") do
    status = cli_json('status')
    check(status.dig('connection', 'state') != 'awaiting_approval', 'A question for a code was reported as a request on the phone')
    status['waiting'] == 'code'
  end
  before_mark&.call
  lifecycle_mark(session.id, "question-#{number}")
  lifecycle_wait(session.id, "answered-#{number}", 60)
end

# Neither the codes nor the gateway's words belong in anything that is kept.
def connected_no_trace(scratch, words)
  %w[helper relay app].each do |source|
    lines = cli_json('logs', '--source', source, '--since', '10m').fetch('result').fetch('lines')
    check((CONNECTED_CODES + words).none? { |text| lines.any? { |line| line.include?(text) } },
          "The #{source} log has a code or the gateway's question in it")
  end
  report = cli_case_export_diagnostics(File.join(scratch, 'second-step-diagnostics.txt'))
  check((CONNECTED_CODES + words).none? { |text| report.include?(text) }, 'The diagnostic export has a code or the question in it')
end

# A code after the password: refused once, then right.
def case_own_tun_20(scratch)
  id = 'OWN-TUN-20'
  refused_after = nil
  answer = lambda do |session|
    connected_question(session, 1, asked: 1)
    started = lifecycle_now
    wait_until(20, 'A refused code did not end the login') do
      status = cli_json('status')
      status.dig('connection', 'state') == 'disconnected' && status['last_error'].to_s.include?('二次验证没有通过')
    end
    refused_after = (lifecycle_now - started).round(2)
    logins = own_tun_events(session.directory, 'login-username-form').size
    lifecycle_mark(id, 'refused')
    lifecycle_wait(id, 'refusal-seen', 60)
    sleep 8
    check(own_tun_events(session.directory, 'login-username-form').size == logins, 'The App logged in again by itself after a refused code')

    cli('connect')
    cli_case_failure('wait', '--until', 'connected', '--timeout', '8', exit_code: 5, codes: ['needs_human'])
    connected_question(session, 2, asked: 2)
  end
  connected_case(scratch, id, before_connect: ->(session) { connected_second_step(session, 'code') },
                 during_login: answer) do |session|
    answers = own_tun_events(session.directory, 'second-answer').map { |event| event.fetch('matches') }
    check(answers == [false, true], "The gateway got other answers than the two that were typed: #{answers}")
    check(connected_counts(session.directory).fetch('login-complete') == 1, 'One right code took more than one login')
    lifecycle_mark(id, 'connected')
    lifecycle_wait(id, 'question-gone', 40)
    connected_no_trace(scratch, %w[动态口令 工作台])
    { refused_after: refused_after, answers: answers }
  end
end

# A choice of ways first: a text message with a code, then a request on the
# phone; and a code in the password's own form.
def case_own_tun_21(scratch)
  id = 'OWN-TUN-21'
  texted = lambda do |session|
    connected_question(session, 1, asked: 1)
    connected_question(session, 2, asked: 2)
  end
  again = lambda do |session, kind|
    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
    connected_second_step(session, kind)
    cli('connect')
  end
  connected_case(scratch, id, before_connect: ->(session) { connected_second_step(session, 'menu') },
                 during_login: texted) do |session|
    check(connected_counts(session.directory).fetch('login-complete') == 1, 'The code from the text message took more than one login')

    hold = File.join(session.directory, 'hold-approval')
    FileUtils.touch(hold)
    again.call(session, 'menu')
    connected_question(session, 3, asked: 3)
    wait_until(15, 'The gateway never got the choice of the phone') { own_tun_events(session.directory, 'approval-pending').any? }
    # Longer than it takes to call an unanswered password a request on the phone.
    sleep 5
    status = cli_json('status')
    check(%w[connecting authenticating].include?(status.dig('connection', 'state')) && status['waiting'].nil?,
          'Waiting for the gateway after an answer was reported as something else')
    lifecycle_mark(id, 'phone-chosen')
    lifecycle_wait(id, 'phone-bubble', 40)
    File.unlink(hold)
    own_tun_connected(session.directory, connects: 2)

    again.call(session, 'beside')
    wait_until(40, 'The App did not ask for the code beside the password') { cli_json('status')['waiting'] == 'code' }
    lifecycle_mark(id, 'question-4')
    lifecycle_wait(id, 'answered-4', 60)
    own_tun_connected(session.directory, connects: 3)
    counts = connected_counts(session.directory)
    check(counts.fetch('login-complete') == 3, 'Three connections took another number of logins')
    connected_no_trace(scratch, ['Choose how to verify', 'text message'])
    { logins: counts.fetch('login-complete'), second_answers: own_tun_events(session.directory, 'second-answer').size }
  end
end

def connected_login_paused(message)
  wait_until(10, message) { cli_json('status').dig('drop_protection', 'holding') == true }
end

# The user clicks 连接 in the panel, reads it while the phone is asked and
# closes it: the bubble has to take over (DESIGN §132). The first login only
# gets the system's keychain prompts out of the way: one closes the panel.
def case_own_tun_22(scratch)
  id = 'OWN-TUN-22'
  connected_case(scratch, id, protect_first: true) do |session|
    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
    hold = File.join(session.directory, 'hold-approval')
    FileUtils.touch(hold)
    lifecycle_mark(id, 'ready-to-connect')
    lifecycle_wait(id, 'panel-open', 40)
    cli('connect')
    wait_until(40, 'The gateway never received the password') do
      own_tun_events(session.directory, 'approval-pending').any?
    end
    wait_until(12, 'The App did not say it was waiting for the phone') { cli_json('status')['waiting'] == 'phone' }
    connected_login_paused('The network was not closed while the login waited')
    lifecycle_mark(id, 'waiting-for-phone')
    lifecycle_wait(id, 'card-checked', 140)
    File.unlink(hold)
    own_tun_connected(session.directory, connects: 2)
    logins = connected_counts(session.directory).fetch('login-complete')
    check(logins == 2, "Reading the panel and the bubble took #{logins - 1} logins")
    { logins: logins }
  end
end

# A wrong code on the very first login, with the network closed for it: the
# card's 重新登录 has to reach the gateway without opening the network.
def case_own_tun_23(scratch)
  id = 'OWN-TUN-23'
  answer = lambda do |session|
    connected_question(session, 1, asked: 1)
    wait_until(20, 'A refused code did not end the login') do
      status = cli_json('status')
      status.dig('connection', 'state') == 'disconnected' && status['last_error'].to_s.include?('二次验证没有通过')
    end
    connected_login_paused('The network opened after a refused code')
    lifecycle_mark(id, 'refused')
    lifecycle_wait(id, 'login-again', 60)
    connected_question(session, 2, asked: 2,
                       before_mark: -> { connected_login_paused('The second login opened the network') })
  end
  connected_case(scratch, id, protect_first: true, before_connect: ->(session) { connected_second_step(session, 'code') },
                 during_login: answer) do |session|
    answers = own_tun_events(session.directory, 'second-answer').map { |event| event.fetch('matches') }
    check(answers == [false, true], "The gateway got other answers than the two that were typed: #{answers}")
    lifecycle_mark(id, 'connected')
    lifecycle_wait(id, 'question-gone', 40)
    { answers: answers }
  end
end

# The gateway keeps the password's answer back until the phone approves. The
# App has to say so, and it must not say so for a login that needs no phone.
# The host reads the bubble under the menu bar icon.
def case_own_tun_16(scratch)
  id = 'OWN-TUN-16'
  waited = nil
  prepare = ->(session) { FileUtils.touch(File.join(session.directory, 'hold-approval')) }
  approve = lambda do |session|
    wait_until(40, 'The gateway never received the password') do
      own_tun_events(session.directory, 'approval-pending').any?
    end
    started = lifecycle_now
    wait_until(12, 'The App did not say it was waiting for the phone') do
      status = cli_json('status')
      status.dig('connection', 'state') == 'awaiting_approval' && status['waiting'] == 'phone'
    end
    waited = (lifecycle_now - started).round(2)
    # A script that waits is told that a person is needed, not just "timeout".
    cli_case_failure('wait', '--until', 'connected', '--timeout', '1', exit_code: 5, codes: ['needs_human'])
    lifecycle_mark(id, 'waiting-for-phone')
    lifecycle_wait(id, 'bubble-seen', 40)
    File.unlink(File.join(session.directory, 'hold-approval'))
  end
  connected_case(scratch, id, before_connect: prepare, during_login: approve) do |session|
    counts = connected_counts(session.directory)
    check(counts.fetch('login-complete') == 1, 'One approval took more than one login')
    lifecycle_mark(id, 'approved')
    lifecycle_wait(id, 'bubble-gone', 40)

    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
    lifecycle_mark(id, 'no-phone-needed')
    lifecycle_wait(id, 'watching', 20)
    cli('connect')
    states = []
    wait_until(40, 'The second login did not connect') do
      states |= [connected_state]
      states.last == 'connected' || connected_state == 'connected'
    end
    check(!states.include?('awaiting_approval'), 'A login that needed no phone was reported as waiting for it')
    lifecycle_mark(id, 'connected-without-phone')
    lifecycle_wait(id, 'no-bubble', 30)
    { reported_after: waited, logins: counts.fetch('login-complete'), states_without_phone: states.compact }
  end
end

# usernet.SECOND_HOP: a device one router further than the Mac's own network.
# It leads to the relay in front of the staged gateway, so it answers TCP.
LAN_SECOND_HOP = '192.168.200.1'.freeze
LAN_COMPANY = '10.1.2.3'.freeze

def connected_second_hop?(session)
  guest_tcp(LAN_SECOND_HOP, session.options.fetch('port'), 2, &:close)
  true
rescue SystemCallError
  false
end

def connected_router?(session)
  own_tun_route(session.router).last == 'en0' &&
    Open3.capture3('/sbin/ping', '-n', '-c', '1', '-W', '700', session.router).last.success?
end

# 本地局域网直连 closes and opens the home network at once. The staged gateway
# sits on that network, so a live tunnel shows that it has a rule of its own.
def connected_lan_switch(session, state)
  check(connected_router?(session), "#{state}: the home network was unreachable")
  { 'off' => 'stayed open', 'on' => 'stayed closed' }.to_h do |value, wrong|
    started = lifecycle_now
    cli('config', 'set', 'general.auto_lan', value)
    wait_until(5, "#{state}: the home network #{wrong} after its switch went #{value}") { connected_router?(session) == (value == 'on') }
    seconds = (lifecycle_now - started).round(2)
    own_tun_dns(session.directory, session.options) if state == 'connected'
    [value, seconds]
  end
end

# The home network with the VPN up and while it is down. Then a gateway that
# keeps all of 192.168 out of the VPN: the modem's page opens by the router,
# even though that range contains the Mac's own network, while the company's
# networks and a public range stay in the VPN. The direct list is not in use.
def case_own_tun_17(scratch)
  connected_case(scratch, 'OWN-TUN-17') do |session|
    reject, drop = %w[reject-connect drop-tunnel].map { |name| File.join(session.directory, name) }
    # Drops the tunnel, runs the block while the network is held, comes back.
    held = lambda do |&check_held|
      before = connected_counts(session.directory)
      FileUtils.touch([reject, drop])
      connected_wait_for_hold
      File.unlink(drop)
      result = check_held.call
      File.unlink(reject)
      connected_again(session, before)
      result
    end
    connected = connected_lan_switch(session, 'connected')
    blocked = held.call { connected_lan_switch(session, 'blocked') }
    check(own_tun_route(LAN_SECOND_HOP).last == own_tun_interface,
          'A network the gateway did not exclude left the VPN')

    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
    FileUtils.touch(File.join(session.directory, 'split-exclude'))
    connects = connected_counts(session.directory).fetch('connected')
    cli('connect')
    own_tun_connected(session.directory, connects: connects + 1)
    started = lifecycle_now
    wait_until(10, 'The network the gateway excluded did not go by the local router') do
      own_tun_route(LAN_SECOND_HOP) == [session.router, 'en0'] && connected_second_hop?(session)
    end
    excluded = (lifecycle_now - started).round(2)
    [LAN_COMPANY, CONNECTED_UNLISTED].each do |address|
      check(own_tun_route(address).last == own_tun_interface, "#{address} left the VPN")
    end
    held.call do
      check(own_tun_route(LAN_SECOND_HOP) == [session.router, 'en0'] && connected_second_hop?(session),
            'The device behind the router was unreachable while the VPN was down')
    end
    check(own_tun_route(LAN_SECOND_HOP) == [session.router, 'en0'] && connected_second_hop?(session),
          'The device behind the router was unreachable after reconnecting')

    cli('disconnect')
    cli('wait', '--until', 'direct', '--timeout', '20')
    left = command('/usr/sbin/netstat', '-rn', '-f', 'inet').lines.grep(%r{\A192\.168(?:\.0){0,2}(?:/16)?\s})
    journals = protection_request(session.id, 'own-clean').fetch('route_journals')
    check(left.empty? && journals.empty?, "Disconnecting left #{left.size} routes and #{journals.join(', ')}")
    { switch_while_connected: connected, switch_while_blocked: blocked, excluded_after: excluded }
  end
end

# The protected site inside the tunnel, by the address its rule's DNS gave.
def connected_protected_site(session, detail: nil)
  before = own_tun_events(session.directory, 'exit-business').size
  _, err, https = Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--ipv4', '--silent', '--show-error',
                                 '--fail', '--max-time', '7', '--cacert', File.join(session.directory, 'ca.pem'),
                                 '--resolve', "#{PROXY_HOST}:443:#{DNS_TUNNEL_ANSWER}", "https://#{PROXY_HOST}/")
  delta = own_tun_events(session.directory, 'exit-business').size - before
  detail&.replace(exit: https.exitstatus, business_delta: delta, stderr: err.to_s.strip[0, 200])
  [https.success?, delta]
end

# What the background service holds, for a before and after comparison.
def connected_service_cost
  rows = command('/bin/ps', '-axo', 'rss=,time=,comm=').lines.map(&:split)
  row = rows.find { |_, _, name| name&.end_with?('/com.alwaysconnect.app.helper') }
  row && { resident_kb: row[0].to_i, cpu_time: row[1] }
end

# A gateway that asks for no client certificate: openconnect goes there itself,
# without the App's relay. The direct list, the proxies and exit protection
# were all left out of such a login, and exit protection still said active
# (DESIGN §133).
def case_own_tun_24(scratch)
  with_proxy_fixture(scratch) do
    connected_case(scratch, 'OWN-TUN-24') do |session|
      seen = { service: connected_service_cost }
      check(own_tun_route(session.address.to_s).last == session.tunnel && protection_https(session.address) != 0,
            'The public site did not use the VPN before it was listed')
      vm_proxy_on
      seen[:proxy_interface] = own_tun_proxy(scratch, session.tunnel)
      vm_proxy_off
      connected_with_router_dns(session) do
        cli('config', 'set', 'split.direct.rules', JSON.generate(["full:#{PROBE_HOST}"]))
        cli('split', 'direct', 'on')
        seen[:listed_after] = connected_listed_site(session, 'first use').fetch(:seconds)
        own_tun_dns(session.directory, session.options)

        # Drop protection came on after this login. Exit protection starts the
        # login over behind it and must keep the session: no second approval.
        # Record `before` BEFORE staging the enabled rule so that if setting
        # the rule activates egress immediately, the reconnect is counted once
        # rather than racing ahead of `before`.
        FileUtils.touch(File.join(session.directory, 'serve-doh'))
        rule = vm_egress_fixture_rule('VM direct login', [PROXY_RULE]).merge(dns: VM_DNS_HTTPS)
        before = connected_counts(session.directory)
        vm_egress_set_rules(rule)
        cli('egress', 'set', 'on') unless vm_egress_status['on'] == true
        seen[:protected_after] = connected_again(session, before)
        wait_until(15, 'Exit protection did not become active') { vm_egress_status['active'] == true }
        wait_until(15, 'The App did not report sites answering after exit protection reconnect') do
          cli_json('status')['network'] == 'ok'
        end
        seen[:network_after_egress] = 'ok'
        seen[:answered_after] = dns_tunnel_answered(session.directory, 'turning exit protection on')
        last_curl = {}
        wait_until(15, 'The protected site did not open from an allowed country') do
          connected_protected_site(session, detail: last_curl) == [true, 1] && vm_egress_status.fetch('level') == 'ok'
        end
        vm_egress_set_rules(rule.merge(countries: [VM_EGRESS_WRONG_COUNTRY]))
        wait_until(15, 'The protected site stayed open from a country that is not allowed') do
          connected_protected_site(session, detail: last_curl) == [false, 0]
        end
        vm_egress_set_rules(rule)

        before = connected_counts(session.directory)
        drop = File.join(session.directory, 'drop-tunnel')
        FileUtils.touch(drop)
        wait_until(12, 'The gateway did not drop the tunnel') do
          own_tun_events(session.directory, 'tunnel-dropped').any?
        end
        FileUtils.rm_f(drop)
        seen[:back_after] = connected_again(session, before)
        connected_listed_site(session, 'after the reconnect')
        dns_tunnel_answered(session.directory, 'the reconnect')
        check(vm_egress_status['active'] == true, 'Exit protection was gone after the reconnect')

        # Left on, it would go on protecting without the VPN (DESIGN §71).
        before = connected_counts(session.directory)
        cli('egress', 'set', 'off')
        seen[:unprotected_after] = connected_again(session, before)
      end
      seen
    rescue StandardError => error
      status = error.is_a?(VMFaults::Error) ? error.status : 'fail'
      extra = (own_tun_egress_failure_evidence(session.directory, last_curl: last_curl) rescue {})
      raise VMFaults::Error.new(status, safe_error(error.message), (seen || {}).merge(extra))
    end
  end
end

def connected_timed_capture(*args, limit:)
  started = lifecycle_now
  out, err, code = VMFaults.capture(*args, limit: limit)
  { ok: code == 0, exit: code, out: out, err: err, seconds: (lifecycle_now - started).round(3), timed_out: false }
rescue VMFaults::Error => error
  { ok: false, exit: nil, out: '', err: error.message, seconds: (lifecycle_now - started).round(3), timed_out: true }
end

# Two physical interfaces on the same subnet and router, with the system
# preferring the second interface (DESIGN §134). New direct host routes land on
# the second interface; before the fix, the 60-second check disagreed with the
# kernel, rewrote routes continuously, stalled tunnel DNS and status/disconnect,
# and broke direct sites.
def case_own_tun_25(scratch)
  connected_case(scratch, 'OWN-TUN-25') do |session|
    new_direct_hosts = %w[example.com one.one.one.one]
    all_direct_rules = ([PROBE_HOST] + new_direct_hosts).map { |host| "full:#{host}" }
    observed = {}
    failures = []

    connected_with_router_dns(session, seconds: 220) do
      cli('config', 'set', 'split.direct.rules', JSON.generate(all_direct_rules))
      cli('split', 'direct', 'on')
      observed[:initial_direct] = connected_listed_site(session, 'before second interface')
      own_tun_dns(session.directory, session.options)

      log_started_at = Time.now.utc.strftime('%Y-%m-%dT%H:%M:%SZ')
      log_baseline = own_helper_log

      VMFaults.with_fault('second-interface', seconds: 185) do |fault|
        second_if = fault.applied.fetch('interface')
        observed[:fault_applied] = fault.applied

        # If the product follows the preferred-interface switch with a brief
        # reconnect, let it settle before resolving new direct domains.
        settle_started = lifecycle_now
        begin
          wait_until(20, 'The VPN did not settle after adding the second interface') do
            st = connected_timed_capture(CLI, '--json', 'status', limit: 4)
            state = st[:ok] ? (JSON.parse(st[:out]).dig('connection', 'state') rescue nil) : nil
            state == 'connected' && !own_tun_interface.nil?
          end
          observed[:settled_after_switch_s] = (lifecycle_now - settle_started).round(2)
        rescue StandardError => err
          observed[:settled_after_switch_s] = (lifecycle_now - settle_started).round(2)
          failures << safe_error(err.message)
        end

        # Resolve at least 2 new direct domains so their host routes land on the second interface.
        new_routes = {}
        new_direct_hosts.each do |host|
          deadline = lifecycle_now + 10
          entry = nil
          loop do
            res = connected_timed_capture('/usr/bin/dscacheutil', '-q', 'host', '-a', 'name', host, limit: 6)
            ips = res[:out].scan(/^ip_address: (\S+)/).flatten.select { |ip| IPAddr.new(ip).ipv4? rescue false }
            route = ips.first ? own_tun_route(ips.first) : []
            entry = { resolved: !ips.empty?, ip: ips.first, gateway: route[0], interface: route[1],
                      seconds: res[:seconds], timed_out: res[:timed_out] }
            break if entry[:interface] == second_if || lifecycle_now >= deadline

            sleep 0.3
          end
          new_routes[host] = entry
        end
        observed[:new_direct_routes] = new_routes
        landed = new_routes.values.count { |row| row[:interface] == second_if }
        observed[:new_direct_routes_on_second_if] = landed
        if landed < 2
          failures << "Expected at least 2 new direct routes on #{second_if}, got #{landed} (#{new_routes.transform_values { |r| r[:interface] }})"
        end

        # Hold >= 75s across a full 60-second route check cycle (+15s margin).
        hold_seconds = 75
        started = lifecycle_now
        finish = started + hold_seconds
        dns_samples = 0
        dns_failures = []
        dns_max_s = 0.0
        status_samples = 0
        status_failures = []
        status_max_s = 0.0
        direct_samples = 0
        direct_failures = []
        iteration = 0

        while lifecycle_now < finish
          iteration += 1
          elapsed_so_far = (lifecycle_now - started).round(1)

          # 1. Resolve tunnel domain within 2s.
          dns_res = connected_timed_capture('/usr/bin/dscacheutil', '-q', 'host', '-a', 'name', OWN_TUN_NAME, limit: 6)
          dns_samples += 1
          dns_max_s = [dns_max_s, dns_res[:seconds]].max
          dns_ips = dns_res[:out].scan(/^ip_address: (\S+)/).flatten
          if !dns_res[:ok] || !dns_ips.include?(OWN_TUN_ANSWER) || dns_res[:seconds] > 2.0
            dns_failures << { at_s: elapsed_so_far, seconds: dns_res[:seconds], timed_out: dns_res[:timed_out],
                              matched: dns_ips.include?(OWN_TUN_ANSWER) }
          end

          # 2. Check alwaysconnect --json status within 2s.
          st_res = connected_timed_capture(CLI, '--json', 'status', limit: 6)
          status_samples += 1
          status_max_s = [status_max_s, st_res[:seconds]].max
          parsed_status = begin
            st_res[:ok] ? JSON.parse(st_res[:out]) : nil
          rescue JSON::ParserError
            nil
          end
          if !parsed_status || st_res[:seconds] > 2.0
            status_failures << { at_s: elapsed_so_far, seconds: st_res[:seconds], timed_out: st_res[:timed_out],
                                 exit: st_res[:exit] }
          end

          # 3. Every ~15s (every 3rd loop), verify direct website opens.
          if (iteration % 3) == 1
            https_res = connected_timed_capture('/usr/bin/curl', '--disable', '--noproxy', '*', '--ipv4',
                                                '--silent', '--show-error', '--fail', '--max-time', '5',
                                                '--output', File::NULL, PROBE, limit: 7)
            direct_samples += 1
            unless https_res[:ok]
              direct_failures << { at_s: elapsed_so_far, seconds: https_res[:seconds], exit: https_res[:exit],
                                   timed_out: https_res[:timed_out] }
            end
          end

          remaining = finish - lifecycle_now
          sleep([3.0, remaining].min) if remaining.positive?
        end

        observed[:hold_seconds] = (lifecycle_now - started).round(2)
        observed[:tunnel_dns] = { samples: dns_samples, failures: dns_failures.size, max_seconds: dns_max_s.round(3),
                                  first_failure: dns_failures.first, last_failure: dns_failures.last }
        observed[:status_checks] = { samples: status_samples, failures: status_failures.size, max_seconds: status_max_s.round(3),
                                     first_failure: status_failures.first, last_failure: status_failures.last }
        observed[:direct_site] = { samples: direct_samples, failures: direct_failures.size,
                                   first_failure: direct_failures.first, last_failure: direct_failures.last }

        unless dns_failures.empty?
          first_f = dns_failures.first
          failures << "Tunnel DNS failed or exceeded 2s in #{dns_failures.size}/#{dns_samples} checks (max #{dns_max_s.round(2)}s; first at t=#{first_f[:at_s]}s took #{first_f[:seconds]}s)"
        end
        unless status_failures.empty?
          first_f = status_failures.first
          failures << "alwaysconnect --json status failed or exceeded 2s in #{status_failures.size}/#{status_samples} checks (max #{status_max_s.round(2)}s; first at t=#{first_f[:at_s]}s took #{first_f[:seconds]}s)"
        end
        unless direct_failures.empty?
          first_f = direct_failures.first
          failures << "Direct site #{PROBE_HOST} failed to open in #{direct_failures.size}/#{direct_samples} checks (first at t=#{first_f[:at_s]}s exit=#{first_f[:exit]})"
        end

        # 4. Count [route] change lines in background service log during the window.
        log_res = connected_timed_capture(CLI, '--json', 'logs', '--source', 'helper', '--since', '300s', limit: 12)
        if log_res[:ok]
          lines = JSON.parse(log_res[:out]).fetch('result').fetch('lines')
          window_lines = begin
            own_lines_after(log_baseline, lines)
          rescue StandardError
            lines.select do |line|
              stamp = line[/\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ/]
              stamp && stamp >= log_started_at
            end
          end
          route_changes = window_lines.count { |line| line.include?('[route] change') }
          observed[:route_change_lines] = route_changes
          observed[:helper_log_sample] = window_lines.grep(/\[route\]|drift|repoint|physical|network/i).last(15)
                                                     .map { |line| line.gsub(/\b(?:\d{1,3}\.){3}\d{1,3}\b/, 'ADDR')[0, 200] }
          if route_changes > 40
            failures << "Background service logged #{route_changes} '[route] change' lines during the hold (limit 40)"
          end
        else
          observed[:route_change_lines] = nil
          failures << "Could not read background service log (timed_out=#{log_res[:timed_out]}, exit=#{log_res[:exit]})"
        end

        # 5. Disconnect within 5s, restore direct network, and immediately reconnect.
        disc_started = lifecycle_now
        disc_res = connected_timed_capture(CLI, 'disconnect', limit: 15)
        direct_ok = false
        if disc_res[:ok]
          wait_deadline = disc_started + 15.0
          while lifecycle_now < wait_deadline
            st = connected_timed_capture(CLI, '--json', 'status', limit: 3)
            state = begin
              st[:ok] ? JSON.parse(st[:out]).dig('connection', 'state') : nil
            rescue JSON::ParserError
              nil
            end
            if state == 'disconnected' && !own_tun_interface &&
               connected_timed_capture('/usr/bin/curl', '--disable', '--noproxy', '*', '--ipv4',
                                       '--silent', '--fail', '--max-time', '3', '--output', File::NULL, PROBE, limit: 4)[:ok]
              direct_ok = true
              break
            end
            sleep 0.2
          end
        end
        disc_seconds = (lifecycle_now - disc_started).round(3)
        observed[:disconnect] = { command_ok: disc_res[:ok], command_seconds: disc_res[:seconds],
                                  timed_out: disc_res[:timed_out], direct_restored: direct_ok,
                                  total_seconds: disc_seconds }
        if !disc_res[:ok] || !direct_ok || disc_seconds > 5.0
          failures << "Disconnect and direct-network restore took #{disc_seconds}s (limit 5s; command_ok=#{disc_res[:ok]}, direct_restored=#{direct_ok})"
        end

        # The login's gateway pass rule no longer binds a single interface (§135.1),
        # so verify gateway packets leave on the second card and are passed (not
        # blocked) by the login rules. Hold the host mock gateway closed briefly
        # so `kind=login` stays loaded while tcpdump samples packets on bridge1,
        # then reopen the gateway and let the protected login finish cleanly.
        before_reconnect = connected_counts(session.directory)
        reconn_started = lifecycle_now
        gw_down = File.join(session.directory, 'gateway-down')
        login_card = nil
        reconn_ok = false
        reconn_error = nil
        begin
          FileUtils.touch(gw_down)
          reconn_cmd = connected_timed_capture(CLI, 'connect', limit: 15)
          if reconn_cmd[:ok]
            begin
              wait_until(25, "No unblocked login packet left on #{second_if} for the gateway") do
                login_card = protection_request(session.id, "login-card-#{(login_card&.fetch('attempt') || 0) + 1}")
                login_card.fetch('packets') >= 3 && login_card.fetch('second_interface_packets') >= 1
              end
            rescue StandardError => err
              failures << safe_error(err.message)
            end
          else
            reconn_error = "connect exited #{reconn_cmd[:exit]} (timed_out=#{reconn_cmd[:timed_out]})"
          end
        ensure
          FileUtils.rm_f(gw_down)
        end
        observed[:login_card] = login_card
        rule_card = login_card&.fetch('rule_interface', nil)
        unless login_card&.fetch('interface') == second_if &&
               login_card&.fetch('second_interface_packets').to_i >= 1 &&
               login_card&.fetch('packets').to_i >= 3 &&
               (rule_card.nil? || rule_card == second_if)
          failures << "Expected unblocked gateway packets on #{second_if} (got #{login_card.inspect})"
        end

        # Immediate protected reconnect completes on the second card without
        # turning drop protection off.
        if reconn_error.nil?
          begin
            own_tun_connected(session.directory, connects: before_reconnect.fetch('connected') + 1)
            wait_until(8, 'Drop protection did not stay on after reconnect') do
              cli_json('status').dig('drop_protection', 'on') == true && connected_state == 'connected'
            end
            own_tun_dns(session.directory, session.options)
            reconn_ok = true
          rescue StandardError => err
            reconn_error = safe_error(err.message)
          end
        end
        observed[:reconnect] = { ok: reconn_ok, seconds: (lifecycle_now - reconn_started).round(2), error: reconn_error }
        unless reconn_ok
          failures << "Immediate reconnect after disconnect failed: #{reconn_error}"
        end
      end
    end

    unless failures.empty?
      raise VMFaults::Error.new('fail', failures.join('; '), observed)
    end
    observed
  end
end

# Seconds until status gives this verdict on whether sites answer (§134.5).
def connected_network(verdict, seconds, message)
  started = lifecycle_now
  wait_until(seconds, message) { cli_json('status')['network'] == verdict }
  (lifecycle_now - started).round(2)
end

# Cisco stays logged in and nothing answers any more, as on 2026-12-29: status,
# the panel and one bubble under the icon have to say so, without a check
# running while all is well. A session that has worked is never ended by the App
# (DESIGN §134.5). Then the bubble's own button connects again.
def case_own_tun_26(scratch)
  connected_case(scratch, 'OWN-TUN-26') do |session|
    mute = File.join(session.directory, 'dns-down')
    observed = { online_after: connected_network('ok', 25, 'status did not say that sites answer') }
    # Back from a drop it is a session that has worked before.
    before = connected_counts(session.directory)
    protection_request(session.id, 'kill-openconnect-1')
    connected_again(session, before)
    connected_network('ok', 25, 'status did not say that sites answer after the drop')

    asked = own_tun_events(session.directory, 'web-request').size
    sleep 25
    check(own_tun_events(session.directory, 'web-request').size == asked, 'The App kept probing a network that works')

    # What programs do: ask for names. Nothing else tells the App.
    cut_off = lambda do |label|
      FileUtils.touch(mute)
      lookups = 4.times.map { |n| Thread.new { VMFaults.capture('/usr/bin/dscacheutil', '-q', 'host', '-a', 'name', "#{label}#{n}.example.net", limit: 20) rescue nil } }
      connected_network('down', 45, 'status did not say that no site answers')
    ensure
      lookups&.each(&:join)
    end
    started = lifecycle_now
    observed[:noticed_after] = cut_off.call('quiet')
    lifecycle_mark(session.id, 'cut-off')
    lifecycle_wait(session.id, 'bubble-seen', 45)
    sleep [35 - (lifecycle_now - started), 0].max
    check(connected_state == 'connected', 'The App ended a session that had worked before')
    FileUtils.rm(mute)
    observed[:recovered_after] = connected_network('ok', 45, 'status did not say that sites answer again')
    lifecycle_mark(session.id, 'online-again')
    lifecycle_wait(session.id, 'bubble-gone', 30)

    before = connected_counts(session.directory)
    cut_off.call('again')
    lifecycle_mark(session.id, 'cut-off-again')
    wait_until(45, '「重新连接」 did not end the tunnel that carried nothing') { connected_state != 'connected' }
    FileUtils.rm(mute)
    own_tun_connected(session.directory, connects: before.fetch('connected') + 1)
    observed[:online_after_reconnect] = connected_network('ok', 25, 'status did not say that sites answer after reconnecting')
    observed
  end
end

# The ports the App listens on: the certificate relay's while a session needs it.
def connected_app_ports
  out, _, code = VMFaults.capture('/usr/sbin/lsof', '-nP', '-a', '-p', protection_app_pid.to_s, '-iTCP', '-sTCP:LISTEN', '-Fn')
  code.zero? ? out.scan(/^n\S*:(\d+)$/).flatten.uniq.sort : []
end

# The background service stops answering (DESIGN §134.4). Disconnecting used to
# leave the relay's port taken until the App was closed, so the next login died
# with "port in use". The App has to let go on its own, and once the service is
# replaced the next login has to work.
def case_own_tun_27(scratch)
  connected_case(scratch, 'OWN-TUN-27') do |session|
    ports = connected_app_ports
    check(ports.any?, 'The App did not listen for OpenConnect while connected')
    before = connected_counts(session.directory)
    protection_request(session.id, 'freeze-helper')
    started = lifecycle_now
    cli('disconnect')
    slowest = 0
    wait_until(20, "The relay's port stayed taken after a disconnect nobody answered") do
      asked = lifecycle_now
      cli_json('status')
      slowest = [slowest, lifecycle_now - asked].max
      (connected_app_ports & ports).empty?
    end
    freed = (lifecycle_now - started).round(2)
    check(slowest < 4, "status took #{slowest.round(1)} seconds with a silent background service")
    protection_request(session.id, 'restart-helper', seconds: 34)
    # Nobody asks again: the App still owes the user this disconnect.
    cli('wait', '--until', 'direct', '--timeout', '40')
    sleep 4
    check(own_tun_state.last == 'disconnected' && connected_counts(session.directory) == before,
          'The App connected again although the user had disconnected')
    cli('connect')
    own_tun_connected(session.directory, connects: before.fetch('connected') + 1)
    own_tun_dns(session.directory, session.options)
    { relay_ports: ports.size, freed_after: freed, slowest_status: slowest.round(2), connected_again: true }
  end
end

# R2-12A/B (DESIGN §153.1): connected with drop protection on, clicking the
# panel's 「恢复网络」 must succeed without false failure, without flashing
# 「安装后台服务」 during the bootout window, without auto-reconnecting VPN,
# and leaving the reloaded background service able to connect again.
def case_own_tun_31(scratch)
  connected_case(scratch, 'OWN-TUN-31') do |session|
    before = connected_counts(session.directory)
    before_events = obs_section(obs_export(scratch, 'before-reset.txt'), 'events')
    before_ok = before_events.lines.grep(/ restore-complete\b/).size
    before_fail = before_events.lines.grep(/ restore-failed\b/).size

    lifecycle_mark(session.id, 'connected-ready')
    lifecycle_wait(session.id, 'password-approved', 90)

    wait_until(45, 'Panel network reset did not record restore-complete') do
      events = obs_section(obs_export(scratch, 'after-reset.txt'), 'events')
      failed_now = events.lines.grep(/ restore-failed\b/).size
      check(failed_now == before_fail, 'Panel network reset recorded restore-failed (false failure)')
      events.lines.grep(/ restore-complete\b/).size > before_ok
    end
    lifecycle_mark(session.id, 'reset-observed')
    lifecycle_wait(session.id, 'panel-verified', 30)

    helper_log_lines = nil
    wait_until(15, 'Status did not settle to direct with available background service') do
      status = cli_json('status')
      next false unless status.dig('connection', 'state') == 'disconnected' &&
                        status.dig('drop_protection', 'holding') == false &&
                        status.dig('helper', 'installed') == true &&
                        status.dig('helper', 'matches_bundle') == true &&
                        status.dig('helper', 'updating') == false

      lines = cli_json('logs', '--source', 'helper', '--since', '2m').dig('result', 'lines')
      next false unless lines.is_a?(Array) && !lines.empty?

      helper_log_lines = lines.size
      true
    end
    released = protection_request(session.id, 'released-0', seconds: 8)
    check(released.fetch('rules').zero?, 'Protection rules remained after panel network reset')
    check(protection_https(session.address).zero?, 'Direct HTTPS failed after panel network reset')
    sleep 6
    check(connected_state == 'disconnected' && connected_counts(session.directory) == before,
          'The App auto-reconnected VPN after panel network reset')

    cli('connect')
    own_tun_connected(session.directory, connects: before.fetch('connected') + 1)
    own_tun_dns(session.directory, session.options)
    {
      recovered_to_direct: true,
      auto_reconnected: false,
      helper_log_lines: helper_log_lines,
      reconnected_after_reset: true,
      gateway_connects: connected_counts(session.directory).fetch('connected'),
    }
  end
end
