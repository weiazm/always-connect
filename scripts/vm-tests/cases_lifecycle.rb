# Loaded by guest.rb after the common helpers. Host actions rendezvous in the
# registered case's shared output directory. Fixtures and snapshots stay private.

LIFECYCLE_OUTPUT = '/Volumes/My Shared Files/output'.freeze
LIFECYCLE_RECOVERY_CONTROL = 'https://www.apple.com/'.freeze
LIFECYCLE_CURL_NETWORK_FAILURES = [7, 28, 35, 52, 55, 56].freeze

def lifecycle_case_dir(id)
  File.join(LIFECYCLE_OUTPUT, id)
end

def lifecycle_mark(id, name, observed = {})
  path = File.join(lifecycle_case_dir(id), name)
  File.write("#{path}.partial", JSON.generate(observed))
  File.rename("#{path}.partial", path)
end

def lifecycle_wait(id, name, seconds)
  directory = lifecycle_case_dir(id)
  wait_until(seconds, "#{id}: missing #{name}") do
    failed = File.join(directory, 'orchestration-failed')
    check(!File.file?(failed), "#{id}: host observation stopped. #{File.read(failed, encoding: 'UTF-8') if File.file?(failed)}".strip)
    File.file?(File.join(directory, name))
  end
end

def lifecycle_require_host(id)
  check(File.file?(File.join(lifecycle_case_dir(id), 'orchestrated')), "#{id} requires its host case")
end

def lifecycle_now
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def lifecycle_status
  status = cli_json('status')
  { connection: status.fetch('connection').fetch('state'), holding: status.fetch('drop_protection').fetch('holding'),
    proxy_on: status.fetch('split').fetch('proxy'), proxy_running: status.fetch('split').fetch('proxy_running'),
    egress_on: status.fetch('egress').fetch('on'), egress_active: status.fetch('egress').fetch('active') }
end

def lifecycle_snapshot(scratch)
  path = File.join(scratch, 'original-settings.json')
  cli('config', 'export', path, '--snapshot')
  yield
ensure
  cli('config', 'import', path, '--snapshot') if path && File.file?(path)
end

def lifecycle_guarded_hold(id)
  check(online?, 'Public HTTPS baseline unavailable')
  cli('drop-protection', 'on')
  check(cli_json('status').fetch('drop_protection').fetch('on') == true, 'Drop protection was not enabled')
  # fallback-hold selects the fixture gateway, checks holding and probes HTTPS
  # before publishing fallback-offline. It never manually releases the hold.
  _, stderr, status = Open3.capture3(CLI, 'run', '--timeout', '30', '--max-offline', '15', '--',
                                    RUBY, File.join(__dir__, 'guest.rb'), 'fallback-hold', lifecycle_case_dir(id))
  check(status.success?, "The guarded hold exited #{status.exitstatus}. #{safe_error(stderr)}")
  check(File.read(File.join(lifecycle_case_dir(id), 'fallback-offline')).strip == '1', 'The hold was not observed')
end

def case_fb_01(scratch)
  lifecycle_require_host('FB-01')
  lifecycle_snapshot(scratch) do
    lifecycle_guarded_hold('FB-01')
    wait_until(65, 'Public HTTPS was not restored by the independent fallback') { online? }
    restored_at = Time.now.to_i
    # The host opens the App only after independently verifying the reset.
    lifecycle_wait('FB-01', 'app-reopened', 90)
    { guarded_child_exit: 0, holding_https_failed: true, https_restored_at: restored_at }
  end
end

def case_fb_03(_scratch)
  id = 'FB-03'
  lifecycle_require_host(id)
  child = <<~'RUBY_CODE'
    directory = ARGV.fetch(0)
    File.write(File.join(directory, 'registered-child'), "ready\n")
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 40
    until File.file?(File.join(directory, 'finish-child'))
      exit 1 if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
      sleep 0.1
    end
  RUBY_CODE
  cli('run', '--timeout', '50', '--max-offline', '15', '--', RUBY, '-e', child, lifecycle_case_dir(id))
  { normal_run_exit: 0 }
end

def case_fb_04(_scratch)
  lifecycle_require_host('FB-04')
  # fallback_abandon uses a fixed five-second offline allowance. run adds that
  # allowance to --timeout when it registers the absolute deadline.
  fallback_abandon(File.join(lifecycle_case_dir('FB-04'), 'abandoned-child'), '145')
  { abandoned_run_signal: 'KILL' }
end

def case_drop_12(_scratch)
  lifecycle_require_host('DROP-12')
  lifecycle_guarded_hold('DROP-12')
  raise 'The guest did not reboot while the hold was active'
end

def lifecycle_fixture_https(scratch, host, address)
  body, _, status = proxy_curl(scratch, '--ipv4', '--resolve', "#{host}:443:#{address}", host: host)
  check(status.success? && body.strip == PROXY_ORIGIN, "The HTTPS fixture did not answer (curl #{status.exitstatus})")
  status.exitstatus
end

def lifecycle_protected_address(host)
  wait_until(10, 'The protected target did not receive a synthetic IPv4 address') do
    system_ipv4(host).find { |ip| SYNTHETIC.include?(ip) }
  end
end

def lifecycle_assert_denied(scratch, host)
  address = lifecycle_protected_address(host)
  _, _, result = proxy_curl(scratch, '--ipv4', '--resolve', "#{host}:443:#{address}", host: host)
  check(LIFECYCLE_CURL_NETWORK_FAILURES.include?(result.exitstatus),
        "Protected HTTPS did not fail at transport (curl #{result.exitstatus})")
  wait_until(12, 'The running protection did not report blocking the configured rule') do
    egress = cli_json('status').fetch('egress')
    egress.fetch('active') == true && egress.fetch('alerts').size == 1
  end
  { curl_exit: result.exitstatus, synthetic_dns: true, blocking_alerts: 1 }
end

def lifecycle_guarded_egress(scratch, id)
  lifecycle_require_host(id)
  return yield if ENV['ALWAYSCONNECT_VM_LIFECYCLE_CHILD'] == id

  report = File.join(scratch, 'guarded-result.json')
  cli('run', '--timeout', '190', '--max-offline', '25', '--', '/usr/bin/env',
      "ALWAYSCONNECT_VM_LIFECYCLE_CHILD=#{id}", RUBY, File.join(__dir__, 'guest.rb'), 'case', report, id)
  result = JSON.parse(File.read(report))
  check(result.fetch('status') == 'pass', "#{id}: no guarded pass evidence")
  result.fetch('observed')
rescue RuntimeError => error
  result = JSON.parse(File.read(report)) if report && File.file?(report)
  raise error unless result && result['status'] == 'fail'

  raise result.fetch('notes', error.message)
end

# The stock HTTPS fixture reports Canada as its exit.
def lifecycle_allowed_rule
  { name: 'VM allowed rule', rules: [PROXY_RULE], countries: ['CA'], enabled: true, when_unverified: 'block' }
end

def lifecycle_with_egress(scratch, target:, countries:)
  sites = [PROXY_RULE]
  sites << "full:#{target}" if target == 'example.com'
  with_proxy_fixture(scratch, sites: sites) do
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
    control = lifecycle_protected_address(PROXY_HOST)
    lifecycle_fixture_https(scratch, PROXY_HOST, control)
    if target == 'example.com'
      lifecycle_fixture_https(scratch, target, lifecycle_protected_address(target))
    else
      check(online?, 'The direct protected target did not answer before protection was enabled')
    end
    cli('drop-protection', 'on')
    # The second rule's site is let through only after its exit was checked,
    # so it tells a working check from one that blocks everything.
    rules = [{ name: 'VM lifecycle rule', rules: ["full:#{target}"], countries: countries,
               enabled: true, when_unverified: 'block' }, lifecycle_allowed_rule]
    cli('config', 'set', 'egress.rule', JSON.generate(rules))
    before = wait_until(12, 'Only-proxy mode and protection did not become active together') do
      observed = lifecycle_status
      observed if observed[:connection] == 'disconnected' && observed[:holding] == false &&
                  observed.values_at(:proxy_on, :proxy_running, :egress_on, :egress_active).all?(true)
    end
    check(setting('local.egress_enabled') == true, 'Exit protection was not saved as enabled')
    yield before.merge(protected_https: lifecycle_assert_denied(scratch, target),
                       checked_https_exit: lifecycle_fixture_https(scratch, PROXY_HOST, control)), control
  ensure
    cli('config', 'set', 'egress.rule', '[]')
  end
end

def case_egr_12(scratch)
  id = 'EGR-12'
  lifecycle_guarded_egress(scratch, id) do
    lifecycle_with_egress(scratch, target: 'example.com', countries: ['US']) do |before, _|
      lifecycle_mark(id, 'ready', before)
      lifecycle_wait(id, 'restart', 45)
      started = lifecycle_now
      samples = []
      saw_inactive = false
      while (elapsed = lifecycle_now - started) < 30
        egress = cli_json('status').fetch('egress')
        break if lifecycle_now - started >= 30

        active = egress.fetch('active')
        check(egress.fetch('on') == true && [true, false].include?(active), 'Exit protection intent changed during restart')
        samples << { seconds: elapsed.round(2), active: active }
        saw_inactive = true if active == false
        break if saw_inactive && active == true

        delay = started + elapsed.floor + 1 - lifecycle_now
        sleep delay if delay.positive?
      end
      lifecycle_mark(id, 'status-samples', samples)
      check(saw_inactive && samples.last[:active] == true, 'No inactive-to-active transition was observed in 30 seconds')
      protected = lifecycle_assert_denied(scratch, 'example.com')
      checked = lifecycle_fixture_https(scratch, PROXY_HOST, lifecycle_protected_address(PROXY_HOST))
      { before: before, samples: samples, protected_https: protected, checked_https_exit: checked }
    end
  end
end

def lifecycle_recover(id)
  lifecycle_wait(id, 'recover', 30)
  cli('recover')
  paused = wait_until(15, 'Recover did not pause the configured and actual protection and proxy') do
    status = lifecycle_status
    status if status[:connection] == 'disconnected' && status.values_at(:holding, :proxy_on, :proxy_running,
                                                                       :egress_on, :egress_active).all?(false) &&
              setting('local.egress_enabled') == false && setting('local.proxies_paused') == true
  end
  _, _, https = https_probe('--ipv4')
  check(https.success?, 'Recover did not restore public HTTPS')
  observed = paused.merge(egress_enabled_setting: false, proxies_paused_setting: true, public_https_exit: https.exitstatus)
  lifecycle_mark(id, 'recovered', observed)
  lifecycle_wait(id, 'panel-verified', 60)
  observed
end

def case_egr_13(scratch)
  id = 'EGR-13'
  lifecycle_guarded_egress(scratch, id) do
    lifecycle_with_egress(scratch, target: PROBE_HOST, countries: ['AQ']) do |before, _|
      lifecycle_mark(id, 'ready', before)
      recovered = lifecycle_recover(id)
      cli('egress', 'set', 'on')
      wait_until(15, 'Exit protection did not re-arm after egress set on') do
        status = lifecycle_status
        status[:egress_on] == true && status[:egress_active] == true && status[:proxy_on] == false &&
          setting('local.egress_enabled') == true
      end
      protected = lifecycle_assert_denied(scratch, PROBE_HOST)
      _, _, control = Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--ipv4',
                                    '--silent', '--fail', '--max-time', '6', LIFECYCLE_RECOVERY_CONTROL)
      check(control.success?, 'An unaffected public HTTPS site did not answer')
      cli('split', 'proxy', 'on')
      wait_until(12, 'The proxy did not start again after recovery') { proxy_running? }
      checked = lifecycle_fixture_https(scratch, PROXY_HOST, lifecycle_protected_address(PROXY_HOST))
      { before: before, recovered: recovered, protected_https: protected, unaffected_https_exit: control.exitstatus,
        checked_https_exit: checked }
    end
  end
end

def case_rcv_01(scratch)
  id = 'RCV-01'
  lifecycle_guarded_egress(scratch, id) do
    lifecycle_with_egress(scratch, target: PROBE_HOST, countries: ['AQ']) do |before, control|
      lifecycle_mark(id, 'ready', before)
      recovered = lifecycle_recover(id)
      requests = File.join(scratch, 'proxy-requests.jsonl')
      before_requests = File.file?(requests) ? File.foreach(requests).count : 0
      body, stderr, stale = proxy_curl(scratch, '--show-error', '--ipv4', '--resolve', "#{PROXY_HOST}:443:#{control}")
      after_requests = File.file?(requests) ? File.foreach(requests).count : 0
      # What the App owns. How curl then fails is up to the network behind the
      # host: another proxy there may answer for the same reserved range.
      left = { origin_answered: body.strip == PROXY_ORIGIN,
               new_proxy_requests: after_requests - before_requests,
               via_proxy_tun: !vm_proxy_route_tun(control).nil?,
               proxy_tun_present: vm_proxy_tun_present? }
      lifecycle_mark(id, 'route-observation.json',
                     left.merge(curl_exit: stale.exitstatus, curl_signal: stale.termsig, curl_error: safe_error(stderr)))
      check(left.values.all? { |value| [false, 0].include?(value) }, 'The old synthetic address still used the proxy')
      # Folded from RCV-03: running recover again when already clean must be idempotent
      # and preserve both App settings and guest network configuration.
      idle_before = lifecycle_status
      idle_snapshot = cli_case_snapshot(scratch, 'before-idle-recover')
      lifecycle_mark(id, 'idle-recover-ready')
      lifecycle_wait(id, 'idle-recover', 30)
      cli('recover')
      idle_after = lifecycle_status
      idle_after_snapshot = cli_case_snapshot(scratch, 'after-idle-recover')
      lifecycle_mark(id, 'idle-recovered')
      lifecycle_wait(id, 'idle-network-observed', 30)
      check(idle_after == idle_before, "Idle Recover changed CLI status (#{idle_before} -> #{idle_after})")
      check(File.read(idle_after_snapshot) == File.read(idle_snapshot), 'Idle Recover altered saved settings')
      { before: before, recovered: recovered, old_proxy_https_exit: stale.exitstatus,
        idle_recover_idempotent: true }.merge(left)
    end
  end
end
