# Guest smoke cases. The runner supplies a fresh scratch directory for each case.
# Run the proxy and exit-protection cases under the guest network rollback guard.

public def case_cli_01(_scratch)
  catalog = File.expand_path('../../docs/cli-actions.txt', __dir__)
  expected = File.readlines(catalog).reject { |line| line.strip.empty? }.map { |line| line.split("\t", 2).first }
  actions = cli_json('actions').fetch('result').fetch('actions').map { |action| action.fetch('id') }
  check(!expected.empty? && actions.sort == expected.sort, 'CLI action catalogue differs from docs/cli-actions.txt')

  state = cli_json('status').dig('connection', 'state')
  check(state == 'disconnected', "Expected a disconnected guest, got #{state.inspect}")
  cli('wait', '--until', 'disconnected', '--timeout', '2')

  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  event = nil
  elapsed = nil
  Open3.popen2(CLI, '--json', 'watch', err: File::NULL) do |input, output, process|
    input.close
    begin
      line = Timeout.timeout(6) { output.gets }
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
      check(line && elapsed <= 6, 'No initial watch message within six seconds')
      event = JSON.parse(line).fetch('event')
      check(event == 'status', "First watch event was #{event.inspect}")
    rescue Timeout::Error
      raise 'No initial watch message within six seconds'
    ensure
      begin
        Process.kill('KILL', process.pid) if process.alive?
      rescue Errno::ESRCH
        # The client already exited.
      end
    end
  end
  { action_count: actions.length, connection_state: state, wait_exit: 0,
    watch_event: event, watch_ms: (elapsed * 1000).round }
end

public def case_cli_02(scratch)
  version = cli('version').strip
  check(version.match?(/\A\d+\.\d+\.\d+\z/), 'The CLI did not report a version number')
  command('/usr/bin/codesign', '--verify', '--strict', '--deep', APP)
  app_version = command('/usr/libexec/PlistBuddy', '-c', 'Print CFBundleShortVersionString',
                        File.join(APP, 'Contents', 'Info.plist')).strip
  helper_matches = cli_json('status').dig('helper', 'matches_bundle')
  check(helper_matches == true, 'The installed background service does not match the App bundle')
  report = File.join(scratch, 'version-diagnostics.txt')
  cli('diag', 'export', report)
  helper_version = File.read(report)[/^后台服务版本：([^\n]+)$/, 1]
  check(version == app_version && version == helper_version, 'The CLI, installed App, and background service versions differ')
  # The host compares this version with the staged archive's version.
  { cli_version: version, app_version: app_version, helper_version: helper_version,
    codesign_exit: 0, helper_matches_bundle: helper_matches }
end

public def case_cli_04(scratch)
  marker = File.join(scratch, 'should-not-run')
  check(!File.exist?(marker), 'The run marker already exists')
  begin
    quit_app
    status = cli_json('status', expect: 3)
    check(status['ok'] == false && status.dig('error', 'code') == 'unavailable', 'status did not report an unavailable App')
    command(CLI, 'run', '--', '/usr/bin/touch', marker, expect: 3)
    check(!File.exist?(marker), 'The guarded child ran with the App closed')
  ensure
    open_app
    wait_until(25, 'The App did not reopen') { Open3.capture3(CLI, '--json', 'status').last.success? }
  end
  state = cli_json('status').dig('connection', 'state')
  check(state == 'disconnected', 'status did not return to disconnected after reopening the App')
  { status_exit_while_closed: 3, status_error_while_closed: 'unavailable', run_exit_while_closed: 3,
    child_marker_exists: false, reopened_connection_state: state }
end

def smoke_run_snapshots
  Dir.glob(File.join(CONTROL_DIR, 'alwaysconnect-run-*'))
end

public def case_run_01(_scratch)
  command(CLI, 'run', '--timeout', '8', '--max-offline', '12', '--', '/usr/bin/true')
  remaining = smoke_run_snapshots.length
  check(remaining.zero?, 'The minimal run left a rollback snapshot')
  check(online?, 'Public HTTPS is unavailable after the minimal run')
  # The host verifies absence of the root-private fallback deadline inside the guest.
  { run_exit: 0, snapshots_remaining: remaining, public_https: true }
end

public def case_run_02(scratch)
  saved = setting('general.approval_card')
  check([true, false].include?(saved), 'approval_card did not return a boolean')
  replacement = !saved
  child = <<~'RUBY'
    require 'json'
    cli, directory, replacement, exit_code, evidence = ARGV
    snapshots = Dir.glob(File.join(directory, 'alwaysconnect-run-*', 'snapshot.json'))
    abort 'Expected exactly one live rollback snapshot' unless snapshots.size == 1
    snapshot = File.lstat(snapshots.first)
    mode = snapshot.mode & 0o7777
    abort 'The rollback snapshot is not a private regular file' unless snapshot.file? && snapshot.uid == Process.uid && mode == 0o600
    abort 'approval_card write failed' unless system(cli, 'config', 'set', 'general.approval_card', replacement, out: File::NULL)
    output = IO.popen([cli, '--json', 'config', 'get', 'general.approval_card'], &:read)
    changed = JSON.parse(output).dig('result', 'value')
    abort 'approval_card did not change' unless $?.success? && changed == (replacement == 'on')
    File.write(evidence, JSON.generate(snapshot_count: snapshots.size, owner_matches_user: snapshot.uid == Process.uid,
                                       snapshot_mode: format('%04o', mode), changed_value: changed))
    exit Integer(exit_code)
  RUBY

  runs = [0, 23].map do |code|
    evidence = File.join(scratch, "run-#{code}.json")
    cli('run', '--timeout', '15', '--max-offline', '25', '--', RUBY, '-e', child,
        CLI, CONTROL_DIR, replacement ? 'on' : 'off', code.to_s, evidence, expect: code)
    observed = JSON.parse(File.read(evidence))
    remaining = smoke_run_snapshots.length
    check(remaining.zero?, "run exit #{code} left a rollback snapshot")
    restored = setting('general.approval_card')
    check(restored == saved, "run exit #{code} did not restore approval_card")
    observed.merge(run_exit: code, snapshots_remaining: remaining, restored_value: restored)
  end
  { original_value: saved, runs: runs }
end

public def case_run_05(scratch)
  started = File.join(scratch, 'first-started')
  blocked = File.join(scratch, 'second-started')
  first = Thread.new do
    cli('run', '--timeout', '20', '--max-offline', '25', '--', '/bin/sh', '-c',
        '/usr/bin/touch "$1" && exec /bin/sleep 10', 'sh', started)
  end
  first.report_on_exception = false
  begin
    wait_until(8, 'The first guarded child did not start') do
      first.value unless first.alive?
      File.file?(started)
    end
    check(first.alive?, 'The first run ended before the competing run started')
    before = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    _, stderr, second = Open3.capture3(CLI, 'run', '--', '/usr/bin/touch', blocked)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - before
    check(second.exitstatus == 1 && stderr.include?('另一个命令行测试正在执行'), 'The second run did not report a held run lock')
    check(elapsed <= 2 && first.alive?, 'The second run did not fail promptly while the first run was active')
    check(!File.exist?(blocked), 'The second guarded child executed')
  ensure
    first.value
  end
  { first_exit: 0, second_exit: second.exitstatus, second_ms: (elapsed * 1000).round,
    second_marker_exists: false }
end

public def case_svc_01(scratch)
  status = cli_json('status')
  helper = status.fetch('helper')
  state = status.dig('connection', 'state')
  check(helper['installed'] == true && helper['matches_bundle'] == true, 'The installed background service does not match the App')
  check(state == 'disconnected', "Expected a disconnected guest, got #{state.inspect}")
  versions = smoke_checkup_rows.select { |row| row['id'] == 'helper.version' }
  check(versions.size == 1 && versions.first['passed'], 'Checkup did not pass helper.version')
  report = File.join(scratch, 'service-diagnostics.txt')
  cli('diag', 'export', report)
  available = File.readlines(report, chomp: true).any? { |line| line.strip == '后台服务可用：是' }
  check(available, 'Diagnostics did not report an available background service')
  # The host supplies evidence for the archive verification and authorized installation.
  { helper_installed: helper['installed'], helper_matches_bundle: helper['matches_bundle'],
    connection_state: state, helper_version_passed: versions.first['passed'], diagnostics_helper_available: available }
end

def smoke_checkup_rows
  rows = cli_json('checkup').fetch('result').fetch('items')
  check(rows.is_a?(Array) && !rows.empty? && rows.all? { |row|
    row['id'].is_a?(String) && !row['id'].empty? && [true, false].include?(row['passed']) &&
      [true, false].include?(row['informational']) && [true, false].include?(row['warning'])
  }, 'Checkup returned no usable rows')
  rows
end

def smoke_router_probes
  router, _, status = Open3.capture3('/usr/sbin/ipconfig', 'getoption', 'en0', 'router')
  return 'no DHCP router' unless status.success? && router.strip.match?(/\A(?:[0-9]{1,3}\.){3}[0-9]{1,3}\z/)

  gateway = router.strip
  probes = [
    ['ping', '/sbin/ping', '-c', '1', '-t', '2', gateway],
    *%w[80 443 53].map { |port| ["tcp_#{port}", '/usr/bin/nc', '-z', '-G', '2', gateway, port] },
    ['dns_udp', '/usr/bin/dig', '+time=2', '+tries=1', '+norecurse', "@#{gateway}", '.', 'NS']
  ]
  probes.map do |name, *args|
    reply, _, probe = Open3.capture3(*args)
    answered = probe.success? && (name != 'dns_udp' || reply.include?('status:'))
    "#{name}=#{answered ? 'answered' : 'no reply'}"
  end.join(', ')
end

def smoke_with_site_catalog
  directory = File.expand_path('~/Library/Application Support/AlwaysConnect/GeoData')
  parent = File.dirname(directory)
  FileUtils.mkdir_p(parent)
  Dir.mktmpdir('vm-idle-checkup-', parent) do |scratch|
    saved = File.join(scratch, 'original')
    File.rename(directory, saved) if File.exist?(directory)
    begin
      Dir.mkdir(directory, 0o700)
      catalogue = "[vm-smoke]\nf:vm-proxy.example\n"
      File.write(File.join(directory, 'geosite.txt'), catalogue)
      File.write(File.join(directory, 'version'), "vm-smoke\n#{Digest::SHA256.hexdigest(catalogue)}\n")
      yield
    ensure
      FileUtils.remove_entry(directory) if File.exist?(directory)
      File.rename(saved, directory) if File.exist?(saved)
    end
  end
end

SMOKE_IDLE_ROWS = %w[connection.lan connection.neighbors connection.quality geodata.version helper.version router.reachable].freeze

def smoke_idle_checkup
  status = cli_json('status')
  state = status.dig('connection', 'state')
  proxy = status.dig('split', 'proxy')
  running = status.dig('split', 'proxy_running')
  check(state == 'disconnected' && proxy == false && running == false, 'Idle checkup requires a disconnected guest with proxy off')
  rows = smoke_checkup_rows
  required = rows.reject { |row| row['informational'] }
  # The App leaves out what it could not read, so the rows are named here.
  missing = SMOKE_IDLE_ROWS - required.map { |row| row['id'] }
  check(missing.empty?, "The idle checkup had no result for #{missing.join(', ')}")
  failed = required.reject { |row| row['passed'] }
  unless failed.empty?
    ids = failed.map { |row| row['id'] }
    router = ids.include?('connection.lan') ? ". Guest router: #{smoke_router_probes}" : ''
    raise "Idle checkup failed #{ids.join(', ')}#{router}"
  end
  { connection_state: state, proxy_running: running, passed_ids: required.map { |row| row['id'] },
    informational_count: rows.size - required.size }
end

public def case_diag_01(scratch)
  original = cli_case_snapshot(scratch, 'idle-settings')
  settings = JSON.parse(File.read(original)).fetch('settings')
  # The idle guest has no client identity and uses an offline test catalogue.
  settings.merge!('clientCertificate' => 'none', 'siteListsAutoUpdate' => false)
  smoke_with_site_catalog do
    cli_case_with_preferences(settings) { smoke_idle_checkup }
  end
end

public def case_sec_01(scratch)
  client = File.join(scratch, 'ad-hoc-client')
  FileUtils.cp(APP_EXECUTABLE, client)
  command('/usr/bin/codesign', '--force', '--sign', '-', '--identifier', 'com.alwaysconnect.app', client)
  # Again and again: the App may hang up before the request is written, and
  # the client then once reported a dead channel instead of the refusal.
  attempts = 20
  attempts.times do |n|
    output, _, status = Open3.capture3(client, 'ctl', '--json', 'status')
    reply = JSON.parse(output)
    check(status.exitstatus == 4 && reply['ok'] == false && reply.dig('error', 'code') == 'rejected',
          "Attempt #{n + 1} did not receive a peer rejection but #{reply['error']}")
  end
  { exit: 4, error: 'rejected', attempts: attempts }
end

SMOKE_TRACE_COUNTRY = 'US'.freeze
SMOKE_DIRECT_ADDRESS = '203.0.113.31'.freeze
SMOKE_DIRECT_ORIGIN = 'alwaysconnect-guest-direct-origin'.freeze

def smoke_counted_proxy(directory, context, egress_udp_origin: nil)
  origin = TCPServer.new('127.0.0.1', 0)
  proxy = TCPServer.new('127.0.0.1', 0)
  origin_port = origin.local_address.ip_port
  origin_worker = serve(origin) do |peer|
    tls = OpenSSL::SSL::SSLSocket.new(peer, context)
    tls.accept
    counted_origin_reply(tls, directory, marker: MARKER, default_country: SMOKE_TRACE_COUNTRY)
  ensure
    tls&.close
  end
  proxy_worker = serve(proxy) do |peer|
    socks_request(peer, origin_port, directory, egress_udp_origin: egress_udp_origin)
  end
  [proxy.local_address.ip_port, [origin_worker, proxy_worker]]
end

def smoke_serve_fixture(scratch)
  # Share the stock SOCKS transport and certificate, with a counting HTTPS origin per proxy.
  context = certificate_context(scratch)
  if File.file?(File.join(scratch, 'egress-udp-origin'))
    egress_udp_origin = Addrinfo.udp(ADDRESS, 443)
  end
  port, workers = smoke_counted_proxy(scratch, context, egress_udp_origin: egress_udp_origin)
  ports = { proxy: port }
  second = File.join(scratch, 'second-socks')
  if File.directory?(second)
    ports[:second_proxy], second_workers = smoke_counted_proxy(second, context)
    workers.concat(second_workers)
  end
  ready = File.join(scratch, 'smoke-fixture.json')
  File.write(ready + '.partial', JSON.generate(ports))
  File.rename(ready + '.partial', ready)
  workers.each(&:join)
end

def smoke_with_fixture(scratch, sites: [PROXY_RULE])
  ready = File.join(scratch, 'smoke-fixture.json')
  log = File.join(scratch, 'smoke-fixture.log')
  pid = Process.spawn(RUBY, __FILE__, 'serve-fixture', scratch, out: log, err: log)
  wait_until(8, 'The smoke fixture did not start') { File.file?(ready) }
  fixture = JSON.parse(File.read(ready))
  settings = File.join(scratch, 'smoke-fixture-settings.json')
  cli('config', 'export', settings, '--snapshot')
  snapshot = JSON.parse(File.read(settings))
  routes = [['proxy', PROXY_NAME]]
  routes << ['second_proxy', 'VM SOCKS5 second'] if fixture.key?('second_proxy')
  proxy_routes = routes.map do |key, name|
    { id: SecureRandom.uuid, name: name, kind: 'socks5', host: '127.0.0.1',
      port: fixture.fetch(key), sites: sites, enabled: true }
  end
  snapshot.fetch('settings').merge!(
    'proxyRoutes' => proxy_routes,
    'proxiesPaused' => true,
    'egressPausedRules' => nil
  )
  File.write(settings, JSON.generate(snapshot))
  cli('config', 'import', settings, '--snapshot')
  yield fixture
ensure
  if pid
    begin
      Process.kill('TERM', pid)
    rescue Errno::ESRCH
      # The fixture already exited.
    ensure
      Process.wait(pid)
    end
  end
end

def smoke_proxy_request(scratch, *args, expected: PROXY_ORIGIN, host: PROXY_HOST)
  body, _, status = proxy_curl(scratch, '--ipv4', *args, host: host)
  check(status.success? && body.strip == expected, "Expected the fixture origin response (curl #{status.exitstatus})")
  status.exitstatus
end

def smoke_origin_events(scratch, kind = nil, host: PROXY_HOST)
  path = File.join(scratch, 'origin-events.jsonl')
  return [] unless File.file?(path)

  File.readlines(path).select { |line| line.end_with?("\n") }.map { |line| JSON.parse(line) }
      .select { |event| event['host'] == host && (kind.nil? || event['kind'] == kind) }
end

def smoke_with_only_proxy(scratch, protect: false, sites: [PROXY_RULE], rules: nil, prefetch: nil)
  check(cli_json('status').dig('connection', 'state') == 'disconnected', 'Only-proxy mode requires the VPN to be disconnected')
  smoke_with_fixture(scratch, sites: sites) do |fixture|
    if protect
      rules ||= [{ name: 'VM smoke exit rule', rules: [PROXY_RULE], countries: [SMOKE_TRACE_COUNTRY],
                   enabled: false, when_unverified: 'block' }]
      cli('drop-protection', 'on')
    end
    rules ||= []
    cli('config', 'set', 'egress.rule', JSON.generate(rules))
    cli('config', 'set', 'local.egress_prefetch', prefetch.to_s) unless prefetch.nil?
    cli('split', 'proxy', 'on')
    wait_until(12, 'Only-proxy mode did not start') do
      status = cli_json('status')
      status.dig('connection', 'state') == 'disconnected' && status.dig('split', 'proxy_running') == true
    end
    if protect
      cli('egress', 'set', 'on')
      wait_until(12, 'Exit protection did not activate') { cli_json('status').dig('egress', 'active') == true }
    end
    yield address_after_rule_change(PROXY_HOST, synthetic: true).to_s, fixture
  ensure
    cli('config', 'set', 'egress.rule', '[]')
  end
end

public def case_egr_01(scratch)
  smoke_with_only_proxy(scratch, protect: true) do |address|
    https_exit = smoke_proxy_request(scratch)
    status = wait_until(10, 'Exit protection did not report a normal level after HTTPS succeeded') do
      result = cli_json('egress', 'status').fetch('result')
      result if result['on'] == true && result['active'] == true && result['level'] == 'ok'
    end
    traces = smoke_origin_events(scratch, 'trace')
    business = smoke_origin_events(scratch, 'business')
    check(traces.any? { |event| event['loc'] == SMOKE_TRACE_COUNTRY } && !business.empty?,
          'The fixture did not observe both an allowed-country trace and a business request')
    paths = status.fetch('paths')
    path = paths.first
    check(paths.size == 1 && path['name'] == '代理 #1' && path['state'] == 'ok' &&
          path['country'] == SMOKE_TRACE_COUNTRY, 'Egress status did not report the expected redacted proxy route')
    rendered = JSON.generate(status)
    check(!rendered.include?(PROXY_NAME) && !rendered.include?(PROXY_HOST),
          'Egress status exposed the configured proxy name or target host')
    { https_exit: https_exit, synthetic_address: address, level: status['level'], proxy_name: path['name'],
      trace_country: SMOKE_TRACE_COUNTRY, trace_requests: traces.size, business_requests: business.size }
  end
end

def smoke_proxy_health
  rows = smoke_checkup_rows.select { |row| row['id'] == 'proxy.health' }
  check(rows.size == 1, 'Expected one proxy health row for the one configured proxy')
  rows.first
end

def smoke_verify_socks_outage(port)
  reply = Timeout.timeout(1) do
    guest_tcp('127.0.0.1', port, 1) do |peer|
      peer.write([5, 1, 0].pack('C3'))
      peer.read(2)
    end
  end
  check(reply.nil?, 'The disabled SOCKS5 fixture still negotiated a connection')
rescue Errno::ECONNREFUSED, Errno::ECONNRESET, Errno::EPIPE
  # A stopped listener or a reset greeting both confirm proxy unavailability.
end

public def case_prx_06(scratch)
  smoke_with_only_proxy(scratch) do |address, fixture|
    proxied = ['--resolve', "#{PROXY_HOST}:443:#{address}"]
    direct = ['--resolve', "#{PROXY_HOST}:443:#{SMOKE_DIRECT_ADDRESS}"]
    smoke_proxy_request(scratch, *proxied)
    healthy = smoke_proxy_health
    check(healthy['passed'] && !healthy['informational'], 'Proxy health did not pass before the outage')
    before = smoke_origin_events(scratch, 'business').size
    check(before.positive?, 'The fixture did not count the baseline business request')

    fault = File.join(scratch, 'proxy-down')
    File.write(fault, '')
    smoke_verify_socks_outage(fixture.fetch('proxy'))
    # Keep the direct origin live during the fault so a fallback can succeed visibly.
    direct_exit = smoke_proxy_request(scratch, *direct, expected: SMOKE_DIRECT_ORIGIN)
    started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    _, _, failed = proxy_curl(scratch, '--ipv4', '--max-time', '2', *proxied)
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
    check(failed.exited? && [7, 35, 52, 55, 56].include?(failed.exitstatus) && elapsed <= 2,
          "Proxy outage did not fail promptly (curl #{failed.exitstatus}, #{(elapsed * 1000).round} ms)")
    after = smoke_origin_events(scratch, 'business').size
    check(after == before, 'Business traffic reached the fixture during the outage')
    unhealthy = smoke_proxy_health
    check(!unhealthy['passed'] && !unhealthy['informational'], 'Checkup did not classify the proxy outage as a failure')

    File.unlink(fault)
    recovered_exit = smoke_proxy_request(scratch, *proxied)
    restored = smoke_proxy_health
    check(restored['passed'] && !restored['informational'] && !restored['warning'],
          'Checkup retained the proxy warning after the fixture recovered')
    recovered = smoke_origin_events(scratch, 'business').size - after
    check(recovered.positive?, 'The recovered business request did not reach the fixture')
    { outage_exit: failed.exitstatus, outage_ms: (elapsed * 1000).round, outage_origin_requests: after - before,
      direct_control_exit: direct_exit, outage_health: unhealthy, recovered_exit: recovered_exit,
      recovered_health: restored, recovered_origin_requests: recovered }
  end
end

public def case_diag_02(scratch)
  smoke_with_only_proxy(scratch, protect: true) do
    smoke_proxy_request(scratch)
    status = cli_json('status')
    state = status.dig('connection', 'state')
    check(state == 'disconnected' && status.dig('split', 'proxy_running') == true, 'Checkup requires only-proxy mode')
    rows = smoke_checkup_rows
    ids = ['connection.local', 'dns.forwarder', vm_proxy_checkup_row_id, 'egress.state']
    checked = ids.to_h do |id|
      checks = rows.select { |row| row['id'] == id }
      check(!checks.empty? && checks.all? { |row| row['passed'] && !row['informational'] }, "Checkup did not pass #{id}")
      [id, checks.size]
    end
    ordinary_addresses = system_ipv4(PROBE_HOST)
    check(!ordinary_addresses.empty? && ordinary_addresses.none? { |ip| SYNTHETIC.include?(ip) },
          'The ordinary site resolved to a proxy destination')
    before = smoke_origin_events(scratch, 'business').size
    check(before.positive?, 'The fixture did not count the protected business request')
    _, _, https = https_probe('--ipv4')
    check(https.success? && smoke_origin_events(scratch, 'business').size == before,
          'Ordinary HTTPS did not succeed on the direct path')
    { connection_state: state, proxy_running: true, passed_rows: checked, public_https_exit: https.exitstatus }
  end
end

if $PROGRAM_NAME == __FILE__
  require_relative 'guard'
  require_guest
  abort 'Expected serve-fixture <scratch>' unless ARGV.size == 2 && ARGV.first == 'serve-fixture'

  require_relative 'fixtures'
  smoke_serve_fixture(ARGV.last)
end
