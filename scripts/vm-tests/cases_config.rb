# Loaded by guest.rb. CFG-01 and CFG-10 belong in GUARDED_FIXTURE_CASES.
require 'securerandom'

CFG_CASE_PROXY = 'VM CFG A'.freeze
CFG_CASE_SERVERS = [
  { 'name' => 'VPN-A', 'address' => '192.0.2.81' }.freeze,
  { 'name' => 'VPN-B', 'address' => '192.0.2.82' }.freeze
].freeze
CFG_CASE_WRITE_ONLY = %w[
  local.hotkey local.on_demand local.on_demand_rules local.proxy_enabled local.proxy_order
].freeze
CFG_PREVIEW_FILE = 'vm-dns-preview.toml'.freeze

def cfg_case_egress(rule, country, fallback)
  [{
    'name' => 'VM CFG protection',
    'rules' => ["full:#{rule}"],
    'exceptions' => ['full:vm-cfg-exception.example'],
    'countries' => [country],
    'when_unverified' => fallback
  }]
end

def cfg_case_seed(scratch)
  # Start with concrete, restorable defaults and nonempty optional sections.
  # The guard owns the original settings. This file seeds only the fixture.
  path = cli_case_snapshot(scratch, 'cfg-fixture')
  snapshot = JSON.parse(File.binread(path))
  settings = snapshot.fetch('settings')
  settings.merge!(
    'connectionMode' => 'cisco', 'dropProtection' => true, 'autoLAN' => true,
    'approvalCard' => true, 'siteListsAutoUpdate' => false,
    'notificationAggregation' => true, 'globalHotkeyEnabled' => false,
    'onDemandEnabled' => false, 'onDemandRules' => [],
    'directPaused' => true, 'proxiesPaused' => true,
    'directSites' => [
      { 'name' => 'full:vm-cfg-direct-a.example', 'domains' => ['full:vm-cfg-direct-a.example'] },
      { 'name' => 'full:vm-cfg-direct-b.example', 'domains' => ['full:vm-cfg-direct-b.example'] },
      { 'name' => 'VM CFG group', 'domains' => ['full:vm-cfg-group.example'] }
    ],
    'directExceptions' => ['full:vm-cfg-direct-except.example'],
    'proxyRoutes' => [CFG_CASE_PROXY, 'VM CFG B'].map do |name|
      { 'id' => SecureRandom.uuid, 'name' => name, 'kind' => 'socks5',
        'host' => '127.0.0.1', 'port' => 19080, 'enabled' => false,
        'sites' => ['full:vm-cfg-proxy.example'], 'exceptions' => ['full:vm-cfg-proxy-except.example'],
        'dns' => { 'primary' => '192.0.2.53', 'doh' => false } }
    end,
    'tunnelDNS' => cli_case_dns('192.0.2.53', '198.51.100.53', ['full:vm-cfg-tunnel.example']),
    'egressProtection' => {
      'enabled' => false, 'prefetch' => 5, 'steer' => true, 'halfLife' => 2,
      'groups' => [{ 'id' => 101, 'name' => 'VM CFG protection', 'enabled' => false,
                     'sites' => ['full:vm-cfg-egress.example'],
                     'exceptions' => ['full:vm-cfg-exception.example'], 'expect' => ['US'],
                     'unverified' => 'whenWrong' }]
    },
    'egressPausedRules' => [101]
  )
  settings.delete('directGroups')
  settings.delete('directCustom')
  snapshot.fetch('profile').merge!(
    'servers' => CFG_CASE_SERVERS.map { |entry| entry.merge('id' => SecureRandom.uuid) },
    'server' => CFG_CASE_SERVERS.first.fetch('address'), 'group' => 'Staff', 'autoConnectOnLaunch' => false
  )
  snapshot['loginItem'] = false
  File.write(path, JSON.generate(snapshot))
  cli_case_result('config', 'import', path, '--snapshot')
end

def cfg_case_edits
  {
    'general.drop_protection' => false,
    'general.auto_lan' => false,
    'general.auto_connect_on_launch' => true,
    'general.approval_card' => false,
    'general.site_lists_auto_update' => true,
    'local.connection_mode' => 'own',
    'local.direct_paused' => false,
    'local.proxies_paused' => false,
    'local.split_direct' => true,
    'local.split_proxy' => true,
    'local.egress_enabled' => true,
    'local.egress_prefetch' => 7,
    'local.egress_half_life' => 3,
    'local.egress_steer' => false,
    'local.on_demand_enabled' => true,
    'local.global_hotkey_enabled' => true,
    'local.notification_aggregation' => false,
    'local.login_item' => true,
    'cisco.selected' => 'VPN-B',
    'cisco.group' => 'Staff ',
    'cisco.server' => CFG_CASE_SERVERS + [{ 'name' => 'VPN-C', 'address' => '192.0.2.83' }],
    'split.direct.rules' => %w[full:vm-cfg-direct-c.example full:vm-cfg-direct-a.example],
    'split.direct.group' => [{ 'name' => 'VM CFG group', 'rules' => ['full:vm-cfg-group-new.example'] }],
    'split.direct.exceptions' => ['full:vm-cfg-direct-except-new.example'],
    'proxy.rules' => ['full:vm-cfg-proxy-new.example'],
    'proxy.exceptions' => ['full:vm-cfg-proxy-except-new.example'],
    'proxy.dns' => { 'primary' => '192.0.2.54', 'doh' => false },
    'tunnel_dns' => cli_case_dns('192.0.2.54', '198.51.100.54', ['full:vm-cfg-tunnel-new.example']),
    'tunnel_dns.dns' => { 'primary' => '192.0.2.54', 'doh' => false },
    'tunnel_dns.rules' => ['full:vm-cfg-tunnel-new.example'],
    'egress.rule' => cfg_case_egress('vm-cfg-egress-new.example', 'CA', 'block')
  }
end

def cfg_case_listing_keys(toml)
  # The App generates bare section and field names. Only inventory the names,
  # since values are read through the CLI's TOML parser.
  section = nil
  toml.each_line.each_with_object([]) do |line, keys|
    if (heading = line[/\A\[\[?([a-z_.]+)\]\]?\s*\z/, 1])
      section = heading
      keys << heading
    elsif section && (field = line[/\A([a-z_]+)\s*=/, 1])
      keys << "#{section}.#{field}"
    end
  end
end

def cfg_case_read(key, allow_missing: false)
  reply, status, elapsed = cli_case_observe('config', 'get', key)
  if status.success?
    result = reply.fetch('result')
    check(reply['ok'] == true && result.fetch('key') == key, "Invalid config get reply for #{key}")
    return [true, result.fetch('value')]
  end

  # On this ABI an absent getter is usage. Known fixture-backed reads must
  # succeed, including the documented indexed reads for proxy fields.
  check(allow_missing, "config get #{key} failed (#{reply.dig('error', 'code')})")
  cli_case_assert_failure(reply, status, elapsed, key, exit_code: 2, codes: ['usage'])
  [false, nil]
end

def cfg_case_write(key, value)
  value = { 'name' => CFG_CASE_PROXY, 'value' => value } if key.start_with?('proxy.')
  cli_case_set(key, value)
end

def cfg_case_round_trip(key, replacement)
  read_key = key.sub(/\Aproxy\./, 'proxy.0.')
  _, original = cfg_case_read(read_key)
  check(!replacement.eql?(original), "CFG-01 fixture has no alternate value for #{key}")
  begin
    cfg_case_write(key, replacement)
    _, actual = cfg_case_read(read_key)
    check(actual.eql?(replacement), "CFG-01 write read back a different value for #{key}")
  ensure
    cfg_case_write(key, original)
    _, restored = cfg_case_read(read_key)
    check(restored.eql?(original), "CFG-01 did not restore #{key} through config set")
  end
end

public def case_cfg_01(scratch)
  cli_case_direct
  cli_case_guest_without_cisco
  cli_case_guest_without_credentials
  actions = cli_case_result('actions').fetch('actions').map { |item| item.fetch('id') }
  required = %w[config.get config.set config.export config.import]
  missing = required - actions
  check(missing.empty?, "Unsupported CLI actions: #{missing.join(', ')}")

  cfg_case_seed(scratch)
  baseline = cli_case_snapshot(scratch, 'cfg-before')
  edits = cfg_case_edits
  listing = cli_case_result('config', 'get').fetch('toml')
  listed = cfg_case_listing_keys(listing)
  check(listed.include?('file.kind'), 'config get did not return a share inventory')
  check(cfg_case_read('proxy.0.name').last == CFG_CASE_PROXY, 'Expected the configured synthetic proxy at index 0')
  unlisted = (edits.keys + CFG_CASE_WRITE_ONLY) - listed
  unsupported = CFG_CASE_WRITE_ONLY.reject { |key| cfg_case_read(key, allow_missing: true).first }

  edits.each { |key, replacement| cfg_case_round_trip(key, replacement) }
  cli_case_snapshot_matches(baseline, cli_case_snapshot(scratch, 'cfg-after'))

  issues = []
  issues << "config get omits #{unlisted.size} setters" unless unlisted.empty?
  issues << "missing getters #{unsupported.join(', ')}" unless unsupported.empty?
  new_getters = CFG_CASE_WRITE_ONLY - unsupported
  issues << "new getters need round-trip fixtures #{new_getters.join(', ')}" unless new_getters.empty?
  check(issues.empty?, "CFG-01 #{edits.size} keys restored; #{issues.join('; ')}")

  { round_trip_keys: edits.keys, snapshot_identical: true }
end

public def case_cfg_10(_scratch)
  id = 'CFG-10'
  lifecycle_require_host(id)
  cli_case_direct
  before = cli_case_dns('198.51.100.53', '198.51.100.54', ['full:vm-preview-local.example'])
  after = cli_case_dns('192.0.2.53', '192.0.2.54', %w[full:vm-preview-local.example full:vm-preview-share.example])
  cli_case_set('tunnel_dns', before)
  check(setting('tunnel_dns').eql?(before), 'Default DNS fixture did not read back exactly')
  share = File.join(Dir.home, CFG_PREVIEW_FILE)
  owned = false
  # A DNS-only share leaves the Import button disabled when replacement is off.
  File.open(share, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |file|
    owned = true
    file.write(<<~TOML)
      [file]
      kind = "alwaysconnect-share"
      format = 2

      [tunnel_dns]
      dns = { primary = "192.0.2.53", backup = "192.0.2.54", doh = false }
      rules = ["full:vm-preview-share.example"]
    TOML
  end
  lifecycle_mark(id, 'ready', { filename: CFG_PREVIEW_FILE })
  confirmation = File.join(lifecycle_case_dir(id), 'preview-confirmed')
  abort_path = File.join(lifecycle_case_dir(id), 'preview-aborted')
  wait_until(220, 'The console did not finish observing the DNS preview') do
    File.file?(confirmation) || File.file?(abort_path)
  end
  check(File.file?(confirmation), 'The console did not confirm the default selection')
  check(setting('tunnel_dns').eql?(after), 'Checking the DNS option did not apply the exact replacement and merged rules')
  { dns_after_explicit_selection: after, used_dns_only_share: true }
ensure
  File.unlink(share) if owned && File.exist?(share)
end

def cli_case_idle_helper_pid
  job = command('/bin/launchctl', 'print', 'system/com.alwaysconnect.app.helper')
  pid = job[/^\s*pid = ([1-9]\d*)\s*$/, 1]
  return Integer(pid) if pid

  check(job.match?(/^\s*state = not running\s*$/), 'Could not determine the background service process state')
  nil
end

def cli_case_socket
  File.lstat(File.join(CONTROL_DIR, 'control.sock'))
rescue Errno::ENOENT
  nil
end

def cli_case_wait_for_idle_helper(original)
  # Sample on the catalogue's five-second cadence through its 90-second budget.
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  (5..90).step(5) do |seconds|
    delay = started + seconds - Process.clock_gettime(Process::CLOCK_MONOTONIC)
    sleep delay if delay.positive?
    current = cli_case_idle_helper_pid
    if current
      check(current == original, 'A different background service process appeared after App exit')
      next
    end

    return Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  end
  raise 'CLI-10 background service stayed running for 90 seconds'
end

public def case_cli_10(_scratch)
  status = cli_case_direct
  check(status.dig('helper', 'matches_bundle') == true, 'Expected the matching background service')
  check(cli_case_socket&.socket?, 'Expected the live control socket')
  helper = cli_case_idle_helper_pid
  check(helper, 'Expected a running background service before app quit')

  begin
    reply = cli_case_result('app', 'quit')
    check(reply['accepted'] == true, 'The App did not accept app quit')
    wait_until(15, 'The guest App process did not quit') do
      _, _, process = Open3.capture3('/usr/bin/pgrep', '-fx', Regexp.escape(APP_EXECUTABLE))
      check([0, 1].include?(process.exitstatus), 'Could not determine whether the App quit')
      process.exitstatus == 1
    end
    check(cli_case_socket.nil?, 'The control socket survived App exit')
    elapsed = cli_case_wait_for_idle_helper(helper)
    check(elapsed <= 60, 'The background service was not observed stopped within 60 seconds')
  ensure
    begin
      command('/usr/bin/open', '-g', APP)
      wait_until(25, 'The guest App did not reopen with a matching background service') do
        output, _, process = Open3.capture3(CLI, '--json', 'status')
        next false unless process.success?

        reopened = JSON.parse(output)
        reopened.dig('helper', 'matches_bundle') == true &&
          reopened.dig('connection', 'state') == 'disconnected' && cli_case_socket&.socket?
      end
    rescue StandardError => error
      raise GuestCleanupIncomplete, "CLI-10 failed to reopen the App. #{safe_error(error.message)}"
    end
  end
  { control_socket_removed: true, helper_idle_seconds: elapsed.round(3), reopened_helper_matches: true }
end
