# Loaded by guest.rb only for the standalone, observational TUN-05 entry.
require_relative 'faults'
require_relative 'cases_proxy'

def tun_crash_idle?
  status = cli_json('status')
  status.dig('connection', 'state') == 'disconnected' &&
    status.fetch('split').values_at('proxy', 'proxy_running') == [false, false]
end

def tun_crash_measurement
  VMFaults.guest_account
  VMFaults.require_tun_crash_isolation!
  version = verify_install
  before = VMFaults.tun_crash_route
  report = { target: "#{VMFaults::TUN_CRASH_TARGET}/32", version: version,
             threshold: 'undecided', idle_route: before }
  unless tun_crash_idle? && !before[:exact_host]
    raise VMFaults::Error.new('blocked', 'Start with the guest disconnected, proxy inactive and test address unclaimed')
  end

  Dir.mktmpdir('alwaysconnect-tun-crash-') do |scratch|
    with_proxy_fixture_peers(scratch) do |ports|
      # Keep the local TLS peer outside the guarded child so it can answer the
      # signed run's rollback probe. The independent root fallback is unchanged.
      origin = "https://127.0.0.1:#{Integer(ports.fetch('tls'))}/"
      env = { 'CURL_CA_BUNDLE' => File.join(scratch, 'fixture-cert.pem') }
      _, _, probe = Open3.capture3(env, '/usr/bin/curl', '-q', '--noproxy', '*', '--silent',
                                  '--head', '--max-time', '3', '--', origin)
      raise VMFaults::Error.new('blocked', 'The loopback TLS rollback probe is unavailable') unless probe.success?

      original = File.join(scratch, 'original.json')
      cli('config', 'export', original, '--snapshot')
      settings = JSON.parse(File.read(original)).fetch('settings')
      unless Array(settings['proxyRoutes']).empty?
        raise VMFaults::Error.new('blocked', 'The guest must start without configured proxies')
      end
      output, errors, run = Open3.capture3(env, APP_EXECUTABLE, 'ctl', 'run', '--probe', origin,
                                          '--timeout', '90', '--max-offline', '25', '--require-host-network-restore',
                                          '--', RUBY, File.join(__dir__, 'guest.rb'), 'measure-tun-crash-child', scratch)
      report[:guard_exit] = run.exitstatus
      begin
        report[:measurement] = JSON.parse(output)
      rescue JSON::ParserError
        report[:notes] = 'No structured observation from the guarded child'
      end
      begin
        receipt = vm_fault_run_report(run.exitstatus, errors, 0, true)
        VMFaults.require_tun_crash_isolation!
        check(receipt.fetch(:remaining).empty?, 'The guest network receipt reported residue')
        wait_until(10, 'The guest route or proxy state did not return to baseline') do
          report[:rolled_back_route] = VMFaults.tun_crash_route
          report[:rolled_back_route] == before && tun_crash_idle?
        end
        restored = File.join(scratch, 'restored.json')
        cli('config', 'export', restored, '--snapshot')
        check(JSON.parse(File.read(original)) == JSON.parse(File.read(restored)),
              'The signed guest settings snapshot did not return to baseline')
        report[:rollback_verified] = true
      rescue StandardError => error
        report[:status] = 'cleanup-unverified'
        report[:notes] = safe_error(error.message)
        return report
      end
      report[:status] = report.dig(:measurement, 'status') || 'execution-failed'
    end
  end
  report
rescue VMFaults::Error => error
  (report || {}).merge(status: error.status, notes: safe_error(error.message))
rescue StandardError => error
  (report || {}).merge(status: 'execution-failed', notes: safe_error(error.message))
end

def tun_crash_measurement_child(scratch)
  check(VMFaults.inspect_guest('tun-crash-ready').fetch('guarded'), 'No signed guest recovery registration')
  port = Integer(JSON.parse(File.read(File.join(scratch, 'fixture.json'))).fetch('proxy'))
  vm_proxy_settings(scratch) do |settings|
    check(Array(settings['proxyRoutes']).empty?, 'The guest must start without configured proxies')
    settings['proxyRoutes'] = [{ id: SecureRandom.uuid, name: PROXY_NAME, kind: 'socks5',
                                 host: '127.0.0.1', port: port, enabled: true,
                                 sites: ["#{VMFaults::TUN_CRASH_TARGET}/32"] }]
    settings['proxiesPaused'] = true
  end
  cli('split', 'proxy', 'on')
  cutoff = VMFaults.now + 12
  loop do
    break if VMFaults.tun_crash_route[:state] == 'utun-host'

    if VMFaults.now >= cutoff
      raise VMFaults::Error.new('blocked', 'The candidate did not install an exact utun route for the test address')
    end
    sleep 0.1
  end
  observation = VMFaults.with_fault('tun-crash', seconds: VMFaults::TUN_CRASH_HOLD, &:applied)
  { status: 'observation', observed: observation }
rescue VMFaults::Error => error
  { status: error.status, notes: safe_error(error.message), observed: error.observed }
rescue StandardError => error
  { status: 'execution-failed', notes: safe_error(error.message) }
end
