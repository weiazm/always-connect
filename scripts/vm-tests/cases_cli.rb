# Loaded by guest.rb after its guard, command and proxy helpers.
require 'securerandom'
require 'timeout'

CLI_CASE_PREFERENCES = 'group.com.alwaysconnect.app'.freeze
CLI_CASE_APPROVAL = 'general.approval_card'.freeze

def cli_case_result(*args)
  reply = cli_json(*args)
  # status is the one JSON action rendered without an envelope.
  if args == ['status']
    check(reply.is_a?(Hash) && reply['connection'].is_a?(Hash), 'Invalid status reply')
    return reply
  end
  check(reply['ok'] == true && reply['result'].is_a?(Hash), "Invalid success reply for #{args.first}")
  reply.fetch('result')
end

def cli_case_observe(*args, limit: 20)
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  output, status = Open3.popen2(CLI, '--json', *args, err: File::NULL) do |input, stream, process|
    input.close
    begin
      Timeout.timeout(limit) { [stream.read, process.value] }
    ensure
      cli_case_kill(process.pid) if process.alive?
    end
  end
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  check(elapsed < limit && status.exited?, "#{args.first} did not exit normally within #{limit} seconds")
  [JSON.parse(output), status, elapsed]
rescue Timeout::Error
  raise "#{args.first} did not exit within #{limit} seconds"
end

def cli_case_assert_failure(reply, status, elapsed, action, exit_code: nil, codes: nil)
  check(!status.success?, "#{action} did not return a CLI failure")
  check(exit_code.nil? || status.exitstatus == exit_code, "#{action} returned exit #{status.exitstatus}, expected #{exit_code}")
  error = reply.fetch('error')
  code = error.fetch('code')
  check(reply['ok'] == false && code.is_a?(String) && !code.empty? &&
        error['message'].is_a?(String) && !error['message'].strip.empty?, "Incomplete error reply for #{action}")
  check(codes.nil? || codes.include?(code), "#{action} returned unexpected error code #{code}")
  { exit: status.exitstatus, code: code, elapsed_seconds: elapsed.round(3) }
end

def cli_case_failure(*args, exit_code: nil, codes: nil, limit: 20)
  cli_case_assert_failure(*cli_case_observe(*args, limit: limit), args.first, exit_code: exit_code, codes: codes)
end

def cli_case_snapshot(scratch, name)
  path = File.join(scratch, "#{name}.json")
  cli_case_result('config', 'export', path, '--snapshot')
  path
end

def cli_case_snapshot_matches(path, observed, bytes: false)
  saved = File.binread(path)
  current = File.binread(observed)
  same = bytes ? saved == current : JSON.parse(saved) == JSON.parse(current)
  unless same
    expected = JSON.parse(saved)
    actual = JSON.parse(current)
    sections = (expected.keys | actual.keys).select { |key| expected.key?(key) != actual.key?(key) || expected[key] != actual[key] }
    old_settings = expected.fetch('settings', {})
    new_settings = actual.fetch('settings', {})
    changed = (old_settings.keys | new_settings.keys).select do |key|
      old_settings.key?(key) != new_settings.key?(key) || old_settings[key] != new_settings[key]
    end
    raise VMFaults::Error.new('fail', bytes ? 'Settings snapshots differ byte for byte' : 'Settings snapshots differ',
                              sections: sections.sort, setting_fields: changed.sort)
  end
  { snapshot_bytes: current.bytesize, byte_identical: saved == current }
end

def cli_case_with_snapshot(scratch)
  original = cli_case_snapshot(scratch, 'case-baseline')
  begin
    yield original
  ensure
    cli_case_result('config', 'import', original, '--snapshot')
    cli_case_snapshot_matches(original, cli_case_snapshot(scratch, 'case-restored'))
  end
end

def cli_case_set(key, value)
  cli_case_result('config', 'set', key, value.is_a?(String) ? value : JSON.generate(value))
end

def cli_case_direct
  status = cli_case_result('status')
  check(status.dig('connection', 'state') == 'disconnected' &&
        status.dig('drop_protection', 'holding') == false &&
        status.dig('split', 'proxy_running') == false, 'Expected a disconnected guest with no active network hold or proxy')
  status
end

def cli_case_network_state
  status = cli_case_direct
  route = command('/sbin/route', '-n', 'get', 'default')
  gateway = route[/^\s*gateway:\s+(\S+)/, 1]
  interface = route[/^\s*interface:\s+(\S+)/, 1]
  check(gateway && interface && online?, 'Expected a working direct route and public HTTPS')
  [gateway, interface, status.fetch('drop_protection'), status.fetch('split')]
end

def cli_case_wait_pid(pid, seconds)
  wait_until(seconds, 'CLI process did not exit within its test budget') do
    Process.waitpid2(pid, Process::WNOHANG)&.last
  end
end

def cli_case_kill(pid, signal = 'KILL')
  Process.kill(signal, pid)
rescue Errno::ESRCH
  nil
end

# The token is an ordinary argv field in both the child and grandchild.
# The ready file is published only after the preference change succeeds.
CLI_CASE_RUN_CHILD = <<~'CHILD'.freeze
  require 'rbconfig'
  cli, value, ready, token, action = ARGV
  exit 100 unless system(cli, 'config', 'set', 'general.approval_card', value, out: File::NULL)
  descendant = Process.spawn(RbConfig.ruby, '-e', 'sleep 60', token) if action == 'tree'
  File.write(ready + '.tmp', [Process.pid, descendant].compact.join(' '))
  File.rename(ready + '.tmp', ready)
  Process.kill('KILL', Process.pid) if action == 'self-kill'
  descendant ? Process.wait(descendant) : sleep(60)
CHILD

def cli_case_marked_processes(token)
  output, _, status = Open3.capture3('/usr/bin/pgrep', '-f', "(^| )#{token}( |$)")
  check([0, 1].include?(status.exitstatus), 'Could not inspect the marked process tree')
  output.split.map { |pid| Integer(pid) }.sort
end

def cli_case_exercise_run(scratch, name, timeout:, expected:, action:, signal: nil)
  stderr = File.join(scratch, "#{name}.stderr")
  ready = File.join(scratch, "#{name}.ready")
  token = "alwaysconnect-vm-run-#{SecureRandom.hex(12)}"
  key = CLI_CASE_APPROVAL
  saved = setting(key)
  baseline = cli_case_snapshot(scratch, "#{name}-before")
  snapshots = Dir.glob(File.join(CONTROL_DIR, 'alwaysconnect-run-*')).sort
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  interrupt = nil
  pid = Process.spawn(CLI, 'run', '--probe', PROBE, '--timeout', timeout.to_s, '--max-offline', '25',
                      '--', RUBY, '-e', CLI_CASE_RUN_CHILD, CLI, (!saved).to_s, ready, token, action,
                      in: File::NULL, out: File::NULL, err: stderr)
  begin
    if signal || action == 'tree'
      wait_until(8, 'Guarded command did not reach its ready marker') { File.file?(ready) }
      check(setting(key) == !saved, 'Child did not change the guarded preference')
      if action == 'tree'
        expected_pids = File.read(ready).split.map { |value| Integer(value) }.sort
        observed_pids = cli_case_marked_processes(token) - [pid]
        check(expected_pids.length == 2 && observed_pids == expected_pids,
              'Did not observe both the marked child and grandchild')
      end
      if signal
        executable = command('/bin/ps', '-p', pid.to_s, '-o', 'comm=').strip
        interrupt = { signal: signal, cli_process: File.basename(executable) == 'AlwaysConnect',
                      sent_after_ms: ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - started) * 1000).round }
        check(interrupt[:cli_process], 'The signal target did not exec the signed CLI')
        Process.kill(signal, pid)
      end
    end
    status = cli_case_wait_pid(pid, timeout + 35)
    pid = nil
    check(File.file?(ready), 'Guarded command did not complete its preference write')
    if interrupt && status.exitstatus != expected
      warnings = File.read(stderr)
      interrupt[:exit] = status.exitstatus
      interrupt[:interruption_warning] = warnings.include?('测试已中断')
      interrupt[:timeout_warning] = warnings.include?('测试命令超过运行时限')
      raise VMFaults::Error.new('fail', "run returned exit #{status.exitstatus || status.termsig}, expected #{expected}",
                              interrupt)
    end
    check(status.exitstatus == expected, "run returned exit #{status.exitstatus || status.termsig}, expected #{expected}")
    check(!File.read(stderr).match?(/设置回滚失败|未能确认外网恢复|无法撤销系统断网兜底/), 'run reported a cleanup failure')
    wait_until(5, 'Guarded process group still has live members') { cli_case_marked_processes(token).empty? }
    check(setting(key) == saved, 'run did not restore the changed preference')
    cli_case_snapshot_matches(baseline, cli_case_snapshot(scratch, "#{name}-after"))
    check(Dir.glob(File.join(CONTROL_DIR, 'alwaysconnect-run-*')).sort == snapshots, 'run retained a rollback snapshot')
    check(online?, 'Public HTTPS failed after run')
    { exit: status.exitstatus, processes_started: File.read(ready).split.length,
      processes_remaining: 0, snapshot_restored: true, https_reachable: true }
  ensure
    if pid
      cli_case_kill(pid, 'TERM')
      begin
        cli_case_wait_pid(pid, 35)
      rescue RuntimeError
        cli_case_kill(pid)
        Process.waitpid(pid)
      end
    end
    cli_case_marked_processes(token).each { |child| cli_case_kill(child) }
    if setting(key) != saved
      cli_case_result('config', 'import', baseline, '--snapshot')
    end
  end
end

public def case_cli_03(scratch)
  baseline = cli_case_snapshot(scratch, 'before')
  actions = {
    %w[status] => ['connection', Hash], %w[split status] => ['proxy_running', [TrueClass, FalseClass]],
    %w[egress status] => ['alerts', Array], %w[connections] => ['connections', Array],
    %w[traffic] => ['rows', Array], %w[drops] => ['drops', Array], %w[config get] => ['toml', String],
    %w[checkup] => ['items', Array], %w[version] => ['version', String], %w[actions] => ['actions', Array]
  }
  actions.each do |args, (key, type)|
    value = cli_case_result(*args).fetch(key)
    check(Array(type).any? { |expected| value.is_a?(expected) }, "#{args.join(' ')} returned the wrong result type")
  end
  evidence = cli_case_snapshot_matches(baseline, cli_case_snapshot(scratch, 'after'), bytes: true)
  check(online?, 'Public HTTPS failed after read-only actions')
  evidence.merge(actions: actions.keys.map { |args| args.join('.') }, https_reachable: true)
end

public def case_run_03(scratch)
  cli_case_exercise_run(scratch, 'timeout', timeout: 3, expected: 5, action: 'tree')
end

public def case_run_04(scratch)
  %w[INT TERM HUP].to_h do |signal|
    expected = 128 + Signal.list.fetch(signal)
    [signal, cli_case_exercise_run(scratch, signal, timeout: 20, expected: expected, action: 'sleep', signal: signal)]
  end
end

def cli_case_export_diagnostics(path)
  result = cli_case_result('diag', 'export', path)
  check(result['path'] == path, 'Diagnostics export returned the wrong path')
  stat = File.lstat(path)
  check(stat.file? && stat.uid == Process.uid && (stat.mode & 0o7777) == 0o600, 'Diagnostics export is not a private regular file')
  report = File.read(path, encoding: Encoding::UTF_8)
  check(report.valid_encoding? && !report.empty?, 'Diagnostics export was empty or invalid UTF-8')
  report
end

public def case_diag_03(scratch)
  path = File.join(scratch, 'diagnostics.txt')
  lines = cli_case_export_diagnostics(path).lines.map(&:strip)
  expected = ['后台服务已安装：是', '后台服务与 App 匹配：是', '导出时未体检']
  check((expected - lines).empty?, 'Diagnostics did not report a matching service and no prior checkup')
  { mode: format('%04o', File.stat(path).mode & 0o7777), helper_installed: true,
    helper_matches_bundle: true, checkup: 'not_performed' }
end

def cli_case_dns(primary, backup, rules)
  { 'dns' => { 'primary' => primary, 'backup' => backup, 'doh' => false }, 'rules' => rules }
end

def cli_case_dns_import(scratch, replace:)
  cli_case_with_snapshot(scratch) do
    shared_rule = 'full:vm-share-common.example'
    share_dns = cli_case_dns('192.0.2.53', '192.0.2.54', ['full:vm-share-remote.example', shared_rule])
    local_dns = cli_case_dns('198.51.100.53', '198.51.100.54', [shared_rule, 'full:vm-share-local.example'])
    share = File.join(scratch, 'share.toml')
    cli_case_set('tunnel_dns', share_dns)
    check(setting('tunnel_dns') == share_dns, 'Shared DNS fixture was not saved')
    cli_case_result('config', 'export', share)
    cli_case_set('tunnel_dns', local_dns)
    check(setting('tunnel_dns') == local_dns, 'Local DNS fixture was not saved')

    args = ['config', 'import', share]
    args << '--replace-dns' if replace
    reply = cli_case_result(*args)
    check(reply['tunnel_dns_preserved'] == !replace, 'Import returned the wrong DNS preservation flag')
    actual = setting('tunnel_dns')
    expected_rules = replace ? local_dns.fetch('rules') | share_dns.fetch('rules') : local_dns.fetch('rules')
    expected_dns = replace ? share_dns.fetch('dns') : local_dns.fetch('dns')
    check(actual.fetch('dns') == expected_dns, 'Import applied the wrong primary/backup DNS configuration')
    actual_rules = actual.fetch('rules')
    rules_match = replace ? actual_rules.sort == expected_rules.sort : actual_rules == expected_rules
    check(rules_match, 'Import did not retain or merge the expected internal rules')
    { dns_preserved: reply.fetch('tunnel_dns_preserved'), dns: actual.fetch('dns'), rules: actual_rules }
  end
end

public def case_cfg_02(scratch)
  cli_case_dns_import(scratch, replace: false)
end

public def case_cfg_03(scratch)
  cli_case_dns_import(scratch, replace: true)
end

public def case_cfg_04(scratch)
  cli_case_with_snapshot(scratch) do
    rules = %w[full:vm-snapshot-a.example full:vm-snapshot-b.example]
    dns = cli_case_dns('192.0.2.53', '198.51.100.53', rules)
    original_approval = setting(CLI_CASE_APPROVAL)
    cli_case_set('split.direct.rules', rules)
    cli_case_set('tunnel_dns', dns)
    check(setting('split.direct.rules') == rules && setting('tunnel_dns') == dns, 'Ordered baseline was not saved')
    ordered = cli_case_snapshot(scratch, 'ordered')
    cli_case_set('split.direct.rules', rules.reverse)
    cli_case_set('tunnel_dns.rules', rules.reverse)
    cli_case_set(CLI_CASE_APPROVAL, !original_approval)
    check(setting('split.direct.rules') == rules.reverse && setting('tunnel_dns.rules') == rules.reverse &&
          setting(CLI_CASE_APPROVAL) == !original_approval, 'Snapshot mutation was not applied')
    cli_case_result('config', 'import', ordered, '--snapshot')
    check(setting('split.direct.rules') == rules && setting('tunnel_dns') == dns &&
          setting(CLI_CASE_APPROVAL) == original_approval, 'Snapshot did not restore values and rule order')
    restored = cli_case_snapshot(scratch, 'restored-order')
    cli_case_snapshot_matches(ordered, restored)
    { all_snapshot_values_restored: true, direct_rule_order: setting('split.direct.rules'),
      tunnel_rule_order: setting('tunnel_dns.rules') }
  end
end

public def case_cfg_05(scratch)
  baseline = cli_case_snapshot(scratch, 'before')
  result = cli_case_failure('config', 'import', baseline, '--snapshot', '--replace-dns',
                            exit_code: 2, codes: ['usage'])
  cli_case_snapshot_matches(baseline, cli_case_snapshot(scratch, 'after'))
  result.merge(snapshot_unchanged: true)
end

# The public configuration actions intentionally cannot set a login certificate
# or a credential-bearing proxy. Seed those settings with synthetic guest
# preferences while the App is stopped, as the proxy fixture does.
def cli_case_with_preferences(settings, username: nil)
  require 'rexml/document'
  plist = REXML::Document.new(command('/usr/bin/defaults', 'export', CLI_CASE_PREFERENCES, '-'))
  fields = plist.root.elements['dict'].elements.to_a.each_slice(2).to_h do |key, value|
    [key.text, value]
  end
  old_settings = fields.fetch('appSettings')
  check(old_settings.name == 'data', 'Expected saved guest settings data')
  old_settings_hex = old_settings.text.unpack1('m').unpack1('H*')
  old_username = fields['username']
  if username
    check(old_username.nil? || old_username.name == 'string', 'Unexpected guest username preference type')
  end
  username_written = false
  begin
    reopen_app do
      command('/usr/bin/defaults', 'write', CLI_CASE_PREFERENCES, 'appSettings', '-data',
              JSON.generate(settings).unpack1('H*'))
      if username
        command('/usr/bin/defaults', 'write', CLI_CASE_PREFERENCES, 'username', '-string', username)
        username_written = true
      end
    end
    yield
  ensure
    reopen_app do
      command('/usr/bin/defaults', 'write', CLI_CASE_PREFERENCES, 'appSettings', '-data', old_settings_hex)
      if username_written
        if old_username
          command('/usr/bin/defaults', 'write', CLI_CASE_PREFERENCES, 'username', '-string', old_username.text.to_s)
        else
          command('/usr/bin/defaults', 'delete', CLI_CASE_PREFERENCES, 'username')
        end
      end
    end
  end
end

def cli_case_with_certificate(scratch, name)
  key = OpenSSL::PKey::RSA.new(2048)
  cert = OpenSSL::X509::Certificate.new
  cert.version = 2
  cert.serial = SecureRandom.random_number(2**63 - 1) + 1
  cert.subject = OpenSSL::X509::Name.new([['CN', name]])
  cert.issuer = cert.subject
  cert.public_key = key.public_key
  cert.not_before = Time.now - 60
  cert.not_after = Time.now + 14 * 86_400
  cert.sign(key, OpenSSL::Digest::SHA256.new)
  path = File.join(scratch, 'synthetic-login-cert.pem')
  File.write(path, cert.to_pem)
  command('/usr/bin/security', 'add-certificates', path)
  begin
    yield Digest::SHA256.hexdigest(cert.to_der)
  ensure
    command('/usr/bin/security', 'delete-certificate', '-Z', Digest::SHA1.hexdigest(cert.to_der).upcase)
  end
end

public def case_diag_04(scratch)
  cli_case_direct
  cli_case_with_snapshot(scratch) do |original|
    marker = "vm-diag-#{SecureRandom.hex(6)}"
    username = "#{marker}-account"
    address = '192.0.2.117'
    domain = "#{marker}-gateway.example"
    rule = "full:#{marker}-rule.example"
    certificate = "#{marker}-certificate"
    settings = JSON.parse(File.read(original)).fetch('settings')
    settings['connectionMode'] = 'own'
    cli_case_with_certificate(scratch, certificate) do |fingerprint|
      settings['clientCertificate'] = fingerprint
      cli_case_with_preferences(settings, username: username) do
        cli_case_diag_redaction(scratch, username, address, domain, rule, certificate, fingerprint)
      end
    end
  end
rescue VMFaults::Error
  raise
rescue StandardError
  raise VMFaults::Error.new('fail', 'DIAG-04 fixture setup, export, or restoration failed')
end

def cli_case_diag_log_evidence(started, message)
  predicate = 'process == "AlwaysConnect" AND subsystem == "com.alwaysconnect.app" AND category == "actions"'
  evidence = { action_log_queries: 0, action_log_entries: 0, action_log_matches: 0, action_log_json_valid: false }
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 12
  loop do
    output, _, status = Open3.capture3('/usr/bin/log', 'show', '--start', started, '--style', 'json',
                                       '--predicate', predicate)
    evidence[:action_log_queries] += 1
    evidence[:action_log_exit] = status.exitstatus
    break unless status.success?

    rows = JSON.parse(output)
    evidence[:action_log_json_valid] = rows.is_a?(Array)
    break unless evidence[:action_log_json_valid]

    evidence[:action_log_entries] = rows.length
    evidence[:action_log_matches] = rows.count { |row| row.is_a?(Hash) && row['eventMessage'] == message }
    break if evidence[:action_log_matches].positive? || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

    sleep 0.5
  end
  evidence
rescue JSON::ParserError
  evidence.merge(action_log_json_valid: false)
end

def cli_case_diag_redaction(scratch, username, address, domain, rule, certificate, fingerprint)
  started = Time.now.strftime('%Y-%m-%d %H:%M:%S')
  cli_case_set('cisco.server', [{ name: 'VPN-A', address: address }, { name: 'VPN-B', address: domain }])
  cli_case_set('split.direct.rules', [rule])
  check(setting('cisco.server').map { |server| server.fetch('address') } == [address, domain] &&
        setting('split.direct.rules') == [rule], 'Diagnostics fixture markers were not saved')

  # Observe an actual product log entry and seed a unique file-based log line.
  log_message = 'AlwaysConnect: action=config.set source=cli result=ok'
  evidence = cli_case_diag_log_evidence(started, log_message)
  log_dir = File.expand_path('~/Library/Logs/AlwaysConnect')
  FileUtils.mkdir_p(log_dir)
  log_line = "#{username}: private raw log fixture"
  log_path = File.join(log_dir, "#{username}.log")
  File.open(log_path, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.puts(log_line) }
  begin
    report = cli_case_export_diagnostics(File.join(scratch, 'redacted.txt'))
    lines = report.lines.map(&:strip)
    evidence[:certificate_selected] = lines.include?('已选登录证书：是')
    evidence[:certificate_expiry_bucket_matched] = lines.include?('证书有效期：7–30 天')
    markers = { account: username, address: address, domain: domain, rule: rule.delete_prefix('full:'),
                certificate: certificate, fingerprint: fingerprint, file_log: log_line, product_log: log_message }
    leaks = markers.select { |_, value| report.include?(value) }.keys
    evidence.merge!(sensitive_markers_checked: markers.length - 2, raw_log_lines_checked: 2,
                    leaked_matches: leaks.size, leaked_marker_types: leaks)
    failures = []
    failures << 'Sensitive markers or raw logs were exported' unless leaks.empty?
    failures << 'Certificate selection or expiry bucket was incorrect' unless
      evidence.values_at(:certificate_selected, :certificate_expiry_bucket_matched).all?
    failures << 'Product audit event was not observed' if evidence[:action_log_matches].zero?
    raise VMFaults::Error.new('fail', failures.join('. '), evidence) unless failures.empty?

    evidence
  rescue VMFaults::Error
    raise
  rescue StandardError
    raise VMFaults::Error.new('fail', 'Could not read a valid, private diagnostic export', evidence)
  ensure
    File.unlink(log_path)
  end
end

public def case_cfg_07(scratch)
  cli_case_direct
  baseline = cli_case_snapshot(scratch, 'before')
  settings = JSON.parse(File.read(baseline)).fetch('settings')
  token = SecureRandom.hex(8)
  id = SecureRandom.uuid.upcase
  host = "vm-share-#{token}.example"
  username = "fixture-account-#{token}"
  password = "fixture-password-#{token}"
  keychain_account = "proxy@proxy-#{id}"
  service = 'com.alwaysconnect.app'
  settings['proxyRoutes'] = [{ id: id, name: "VM #{username}", kind: 'socks5', host: host,
                               port: 1080, sites: ['full:vm-proxy.example'], username: username,
                               passwordStamp: token, enabled: false }]
  settings['proxiesPaused'] = true

  command('/usr/bin/security', 'add-generic-password', '-s', service, '-a', keychain_account,
          '-w', password, '-T', APP_EXECUTABLE)
  begin
    cli_case_with_preferences(settings) do
      path = File.join(scratch, 'public-share.toml')
      cli_case_result('config', 'export', path)
      text = File.read(path)
      check(text.match?(/^contains_secrets = false$/) && text.include?('socks5://{username}:{password}@{host}:1080') &&
            text.include?('full:vm-proxy.example'), 'Share did not include the redacted fixture proxy and its rule')
      check([host, username, password].none? { |value| text.include?(value) }, 'Share contains a synthetic proxy address or credential')
    end
  ensure
    command('/usr/bin/security', 'delete-generic-password', '-s', service, '-a', keychain_account)
  end
  cli_case_snapshot_matches(baseline, cli_case_snapshot(scratch, 'after'))
  { proxies_exported: 1, credential_markers_checked: 3, leaked_matches: 0, redacted_link: true }
end

public def case_cli_05(scratch)
  baseline = cli_case_snapshot(scratch, 'before')
  cases = {
    unknown_action: %w[vmtest-no-such-action],
    unknown_wait_state: %w[wait --until bogus --timeout 2],
    negative_wait: %w[wait --until direct --timeout -1],
    unknown_setting: %w[config set no.such.key 1],
    invalid_boolean: %w[config set general.approval_card maybe]
  }
  outcomes = cases.transform_values do |args|
    cli_case_failure(*args, exit_code: 2, codes: %w[usage unknown_action])
  end
  cli_case_snapshot_matches(baseline, cli_case_snapshot(scratch, 'after'), bytes: true).merge(errors: outcomes)
end

public def case_cli_06(_scratch)
  cli_case_direct
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  result = cli_case_result('wait', '--until', 'disconnected', '--timeout', '30')
  elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - started
  check(elapsed < 1 && result.dig('connection', 'state') == 'disconnected', 'Satisfied wait did not return disconnected within one second')
  timeout = cli_case_failure('wait', '--until', 'connected', '--timeout', '1', exit_code: 5, codes: ['timeout'])
  { immediate_exit: 0, immediate_elapsed_seconds: elapsed.round(3), impossible_wait: timeout }
end

def cli_case_app_pid
  running = command('/usr/bin/pgrep', '-fx', Regexp.escape(APP_EXECUTABLE)).split
  check(running.length == 1, 'Expected one graphical App process')
  Integer(running.first)
end

def cli_case_fd_count(pid)
  rows = command('/usr/sbin/lsof', '-p', pid.to_s, '-F', 'f').lines
  count = rows.count { |line| line.match?(/\Af\d+\s*\z/) }
  check(count.positive?, 'Could not sample the App file descriptors')
  count
end

def cli_case_fd_settled(pid, before)
  wait_until(12, 'App file descriptor count did not return to within five of baseline') do
    check(cli_case_app_pid == pid, 'The App process changed during the watch test')
    after = cli_case_fd_count(pid)
    after if (after - before).abs <= 5
  end
end

def cli_case_start_watch
  output, writer = IO.pipe
  pid = Process.spawn(CLI, '--json', 'watch', in: File::NULL, out: writer, err: File::NULL)
  writer.close
  [pid, output]
rescue SystemCallError
  output&.close
  writer&.close
  raise
end

def cli_case_watch_event(watch, seconds)
  output = watch.last
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
  loop do
    remaining = deadline - Process.clock_gettime(Process::CLOCK_MONOTONIC)
    check(remaining.positive?, 'Expected watch event never arrived')
    line = Timeout.timeout(remaining) { output.gets }
    check(!line.nil?, 'Watch exited without the expected status event')
    event = JSON.parse(line)
    status = event['status']
    check(event['event'] == 'status' && status.is_a?(Hash), 'Watch emitted a non-status reply')
    return status if yield status
  end
rescue Timeout::Error
  raise 'Expected watch event never arrived'
end

def cli_case_end_watch(watch, signal, expected: false)
  pid, output = watch
  cli_case_kill(pid, signal)
  status = cli_case_wait_pid(pid, 5)
  check(status.termsig == Signal.list.fetch(signal), "Watch did not end on #{signal}") if expected
ensure
  output.close
end

public def case_cli_07(scratch)
  cli_case_direct
  pid = cli_case_app_pid
  before = cli_case_fd_count(pid)
  key = 'general.drop_protection'
  watches = []
  readers = []
  cli_case_with_snapshot(scratch) do
    check(setting('local.egress_enabled') == false, 'Expected exit protection off before toggling drop protection')
    cli_case_set(key, false)
    start_file = File.join(scratch, 'start-concurrent-reads')
    begin
      2.times { watches << cli_case_start_watch }
      watches.each { |watch| cli_case_watch_event(watch, 6) { |status| status.dig('drop_protection', 'on') == false } }
      5.times do |index|
        count_file = File.join(scratch, "reader-#{index}.count")
        ready_file = File.join(scratch, "reader-#{index}.ready")
        reader = fork do
          begin
            File.write(ready_file, '')
            wait_until(8, 'Concurrent read start was never released') { File.file?(start_file) }
            replies = 0
            50.times do
              status = cli_case_result('status')
              check(status.dig('connection', 'state') == 'disconnected', 'Concurrent status showed an unexpected connection')
              value = cli_case_result('config', 'get', key).fetch('value')
              check(value == true || value == false, 'Concurrent config get did not return a boolean')
              replies += 2
            end
            File.write(count_file, replies.to_s)
            exit! 0
          rescue StandardError
            exit! 1
          end
        end
        readers << [reader, ready_file, count_file]
      end
      wait_until(8, 'Five concurrent readers did not become ready') do
        readers.all? { |_, ready_file, _| File.file?(ready_file) }
      end
      File.write(start_file, '')
      # Drain each transition, so a previous event with the same boolean
      # cannot be mistaken for the final write.
      10.times do |index|
        value = index.even?
        cli_case_set(key, value)
        watches.each { |watch| cli_case_watch_event(watch, 6) { |status| status.dig('drop_protection', 'on') == value } }
      end
      replies = readers.sum do |reader|
        reader_pid, _, count_file = reader
        status = cli_case_wait_pid(reader_pid, 90)
        reader[0] = nil
        check(status.success? && File.file?(count_file), 'A concurrent reader failed')
        observed = Integer(File.read(count_file))
        check(observed == 100, 'A concurrent reader did not validate 100 replies')
        observed
      end
      actual = setting(key)
      check(actual == false, 'Concurrent config get missed the final write')
    ensure
      begin
        watches.each { |watch| cli_case_end_watch(watch, 'KILL') }
      ensure
        readers.each do |reader_pid, _, _|
          next unless reader_pid

          cli_case_kill(reader_pid)
          Process.waitpid(reader_pid)
        end
      end
    end
    after = cli_case_fd_settled(pid, before)
    { reader_processes: 5, valid_read_replies: replies, writes: 10, watches_at_final_value: watches.size,
      final_value: actual, app_fds_before: before, app_fds_after: after }
  end
end

public def case_cli_08(_scratch)
  pid = cli_case_app_pid
  before = cli_case_fd_count(pid)
  100.times do
    watch = cli_case_start_watch
    begin
      cli_case_watch_event(watch, 6) { |status| status.dig('connection', 'state').is_a?(String) }
    ensure
      cli_case_end_watch(watch, 'KILL', expected: true)
    end
  end
  { watches_killed_after_event: 100, same_app_pid: true, app_fds_before: before,
    app_fds_after: cli_case_fd_settled(pid, before) }
end

public def case_run_06(scratch)
  marker = File.join(scratch, 'unexpected-child')
  child = ['/usr/bin/touch', marker]
  variants = {
    sum_over_one_day: ['--timeout', '86000', '--max-offline', '400', '--', *child],
    duplicate_timeout: ['--timeout', '5', '--timeout', '5', '--', *child],
    negative_timeout: ['--timeout', '-1', '--', *child],
    missing_separator: ['--timeout', '5', *child],
    missing_command: ['--']
  }
  results = variants.transform_values do |args|
    outcome = cli_case_failure('run', *args, exit_code: 2, codes: ['usage'])
    check(!File.exist?(marker), 'A child ran despite invalid run options')
    outcome.fetch(:exit)
  end
  { exits: results, marker_created: false }
end

public def case_run_07(scratch)
  cli_case_exercise_run(scratch, 'self-kill', timeout: 15, expected: 137, action: 'self-kill')
end

def cli_case_guest_without_cisco
  paths = %w[/opt/cisco/secureclient/bin/vpn /opt/cisco/anyconnect/bin/vpn
             /opt/cisco/secureclient/vpn/profile /opt/cisco/anyconnect/profile]
  check(paths.none? { |path| File.exist?(path) }, 'This case requires a guest without Cisco')
end

def cli_case_guest_without_credentials
  # Check whether the account field is set without reading a stored password.
  _, _, status = Open3.capture3('/usr/bin/defaults', 'read-type', CLI_CASE_PREFERENCES, 'username')
  check(status.exitstatus == 1, 'This case requires an unconfigured guest account')
end

def cli_case_seed_servers
  cli_case_set('cisco.server', [
    { name: 'VPN-A', address: '192.0.2.81' },
    { name: 'VPN-B', address: '192.0.2.82' }
  ])
  cli_case_result('server', 'select', 'VPN-A')
  check(setting('cisco.selected') == 'VPN-A', 'Could not select the baseline fixture server')
end

public def case_cli_09(scratch)
  cli_case_direct
  cli_case_guest_without_credentials
  cli_case_with_snapshot(scratch) do |original|
    settings = JSON.parse(File.read(original)).fetch('settings')
    settings['connectionMode'] = 'cisco'
    cli_case_with_preferences(settings) do
      cli_case_seed_servers
      baseline = cli_case_snapshot(scratch, 'before')
      codes = %w[failed usage unavailable needs_human timeout]
      retry_login = cli_case_failure('retry-login', limit: 15, codes: codes)
      cli_case_snapshot_matches(baseline, cli_case_snapshot(scratch, 'after-retry'))

      mode, mode_status, mode_seconds = cli_case_observe('mode', 'set', 'own', limit: 15)
      check(mode_status.success? && mode.dig('result', 'accepted') == true &&
            setting('local.connection_mode') == 'own', 'Offline mode change did not take effect')
      with_own = cli_case_snapshot(scratch, 'after-mode')
      connect = cli_case_failure('connect', limit: 15, codes: codes)
      cli_case_snapshot_matches(with_own, cli_case_snapshot(scratch, 'after-connect'))

      switch, switch_status, switch_seconds = cli_case_observe('server', 'switch', 'VPN-B', limit: 15)
      check(switch_status.success? && switch.dig('result', 'accepted') == true &&
            setting('cisco.selected') == 'VPN-B', 'Offline server selection did not take effect')
      check(online?, 'Public HTTPS failed after unattended actions')
      cli_case_direct
      { retry: retry_login, connect: connect, mode_switch_seconds: mode_seconds.round(3),
        server_switch_seconds: switch_seconds.round(3), https_reachable: true }
    end
  end
end

public def case_csc_01(scratch)
  cli_case_direct
  cli_case_guest_without_cisco
  cli_case_guest_without_credentials
  check(setting('local.connection_mode') == 'cisco', 'Cisco connection mode is required')
  cli_case_with_snapshot(scratch) do
    cli_case_seed_servers
    network = cli_case_network_state
    configured = cli_case_result('connections').fetch('connections')
    check(configured.size == 2 && configured.count { |entry| entry.fetch('selected') } == 1 &&
          configured.none? { |entry| entry.fetch('cisco_entry') }, 'Unexpected configured server list')
    failed_connect = cli_case_failure('connect', '--server', 'VPN-A', limit: 15)
    check(cli_case_network_state == network, 'Direct network changed after connecting without Cisco')

    cli_case_result('server', 'select', 'VPN-B')
    check(setting('cisco.selected') == 'VPN-B', 'Failed to establish a different selected server')
    cli_case_result('server', 'select', 'VPN-A')
    check(setting('cisco.selected') == 'VPN-A', 'Existing server selection was not saved')
    missing = cli_case_failure('server', 'select', 'VM-NOT-CONFIGURED')
    check(setting('cisco.selected') == 'VPN-A', 'Unknown server changed the selection')
    accepted = cli_case_result('disconnect')
    check(accepted['accepted'] == true, 'Disconnect request was not accepted')
    cli_case_direct
    connections = cli_case_result('connections').fetch('connections')
    check(connections == configured, 'Disconnect changed the configured server list')
    { connect: failed_connect, unknown_server: missing, selected: setting('cisco.selected'),
      configured_connections: connections.size, https_reachable: true }
  end
end

public def case_cimp_01(_scratch)
  cli_case_guest_without_cisco
  before = cli_case_result('connections').fetch('connections')
  counts = cli_case_result('server', 'sync')
  check(%w[found added updated detached].all? { |key| counts.fetch(key) == 0 },
        'Cisco sync returned entries or changes without Cisco')
  check(cli_case_result('connections').fetch('connections') == before, 'Cisco sync changed the connections list')
  { sync_counts: counts, connections_unchanged: true, fixture_cisco_absent: true }
end

public def case_apr_01(_scratch)
  before = cli_case_network_state
  failure = cli_case_failure('retry-login', limit: 15)
  check(cli_case_network_state == before, 'Direct network changed after retrying without a pending login')
  failure.merge(network_unchanged: true, https_reachable: true)
end

public def case_slp_01(_scratch)
  check(cli_case_result('drops').fetch('drops') == [], 'Expected an empty drop history')
  invalid = cli_case_failure('drops', 'delete', 'invalid-id', codes: ['usage'])
  cli_case_result('drops', 'delete', SecureRandom.uuid)
  check(cli_case_result('drops').fetch('drops') == [], 'Deleting an absent record changed the empty history')
  cli_case_result('drops', 'clear')
  check(cli_case_result('drops').fetch('drops') == [], 'Drop history was not empty after clearing it')
  { records_before: 0, invalid_id: invalid, absent_delete_exit: 0, clear_exit: 0, records_after: 0 }
end

public def case_tdns_01(scratch)
  cli_case_with_snapshot(scratch) do
    rules = ['full:vm-tunnel-dns.example', 'keyword:vm-tunnel-dns', 'regexp:^vm[.]test$', 'geosite:apple']
    value = cli_case_dns('192.0.2.53', '198.51.100.53', rules)
    cli_case_set('tunnel_dns', value)
    check(setting('tunnel_dns') == value, 'DNS peers or rules differed from the exact written values')
    bad_value = value.merge('rules' => rules + ['regexp:['])
    result = cli_case_failure('config', 'set', 'tunnel_dns', JSON.generate(bad_value), exit_code: 2, codes: ['usage'])
    check(setting('tunnel_dns') == value, 'Invalid rule changed the saved tunnel DNS')
    { valid_dns: value.fetch('dns'), rules: rules, invalid_rule: result, saved_value_unchanged: true }
  end
end

public def case_spd_01(scratch)
  baseline_route = cli_case_network_state.take(2)
  cli_case_with_snapshot(scratch) do
    cli_case_set('local.connection_mode', 'own')
    check(setting('local.connection_mode') == 'own', 'The guest did not switch to the own connection mode')
    states = %w[off on].map do |state|
      cli_case_result('split', 'direct', state)
      value = setting('local.split_direct')
      check(value == (state == 'on'), 'Direct-split switch did not persist')
      value
    end
    list = setting('split.direct.rules') + ['full:vm-direct-switch.example']
    cli_case_set('split.direct.rules', list)
    split = cli_case_result('split', 'status')
    check(split['direct'] == true && setting('split.direct.rules') == list, 'Direct split or its rule did not persist')
    check(cli_case_network_state.take(2) == baseline_route, 'Direct network changed while editing split rules')
    { switch_values: states, direct_in_status: split.fetch('direct'), rule_count: list.length, https_reachable: true }
  end
end

public def case_od_01(_scratch)
  actual = setting('local.on_demand_enabled')
  check(actual == false, 'On-demand connection is enabled on a fresh clone')
  { enabled: actual }
end

public def case_diag_07(scratch)
  special = File.join(scratch, '诊断 "报告" 空格.txt')
  cli_case_export_diagnostics(special)

  existing = File.join(scratch, 'existing.txt')
  File.open(existing, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.puts('previous contents') }
  reply, status, = cli_case_observe('diag', 'export', existing)

  directory = File.join(scratch, 'read-only')
  Dir.mkdir(directory, 0o500)
  begin
    failure = cli_case_failure('diag', 'export', File.join(directory, 'missing.txt'))
    check(Dir.empty?(directory), 'Failed diagnostics export left a partial file')
  ensure
    File.chmod(0o700, directory)
  end

  check(status.success? && reply['ok'] == true && reply.dig('result', 'path') == existing,
        "Diagnostics export to an existing file failed with exit #{status.exitstatus || status.termsig}")
  stat = File.lstat(existing)
  check(stat.file? && (stat.mode & 0o7777) == 0o600 &&
        File.read(existing).include?('后台服务已安装：'), 'Existing file was not replaced with a private diagnostics report')
  { special_path_mode: '0600', existing_path_mode: '0600', unwritable: failure, partial_files: 0 }
end

public def case_cfg_06(scratch)
  header = "[file]\nkind = \"alwaysconnect-share\"\nformat = 1\n"
  invalid = {
    empty: '',
    truncated: "[file]\nkind = \"alwaysconnect",
    future_version: header.sub('format = 1', 'format = 999'),
    unknown_field: header + "[general]\nvm_unknown_field = true\n",
    mixed_unknown_field: header + "[general]\nauto_lan = #{!setting('general.auto_lan')}\nvm_unknown_field = true\n"
  }
  paths = invalid.to_h do |name, input|
    path = File.join(scratch, "#{name}.toml")
    File.write(path, input)
    [name, path]
  end
  paths[:large] = File.join(scratch, 'large.toml')
  File.open(paths.fetch(:large), 'w', 0o600) { |file| file.truncate(10 * 1024 * 1024) }
  paths[:directory] = File.join(scratch, 'directory')
  Dir.mkdir(paths.fetch(:directory))
  paths[:missing] = File.join(scratch, 'missing.toml')
  paths[:symlink] = File.join(scratch, 'symlink.toml')
  File.symlink('/etc/hosts', paths.fetch(:symlink))

  baseline = cli_case_snapshot(scratch, 'before')
  pid = cli_case_app_pid
  replies = paths.to_h do |name, path|
    observed = cli_case_observe('config', 'import', path)
    check(cli_case_app_pid == pid, "The App process changed after importing #{name}")
    cli_case_snapshot_matches(baseline, cli_case_snapshot(scratch, "after-#{name}"))
    [name, observed]
  end
  failures = replies.to_h do |name, (reply, status, elapsed)|
    [name, cli_case_assert_failure(reply, status, elapsed, name)]
  end
  { rejected: failures, settings_unchanged_after_each: true, same_app_pid: true }
end

public def case_cfg_08(scratch)
  cli_case_direct
  cli_case_with_snapshot(scratch) do
    cli_case_set('general.drop_protection', true)
    rule = { name: 'VM existing protection', rules: ['full:vm-egress-existing.example'],
             countries: ['US'], enabled: true }
    cli_case_set('egress.rule', [rule])
    check(cli_case_result('egress', 'status')['on'] == true, 'Exit protection was not on before import')
    before = cli_case_snapshot(scratch, 'before-import')
    imported = 'VM imported protection'
    direct_rule = 'full:vm-egress-import-direct.example'
    share = File.join(scratch, 'egress-share.toml')
    File.write(share, <<~TOML)
      [file]
      kind = "alwaysconnect-share"
      format = 1
      [split.direct]
      rules = ["#{direct_rule}"]
      [[egress.rule]]
      name = "#{imported}"
      rules = ["full:vm-egress-new.example"]
      countries = ["US"]
    TOML

    reply = cli_case_result('config', 'import', share)
    current = cli_case_snapshot(scratch, 'after-import')
    egress = JSON.parse(File.read(current)).fetch('settings').fetch('egressProtection')
    groups = egress.fetch('groups')
    imported_group = groups.find { |group| group['name'] == imported }
    existing_group = groups.find { |group| group['name'] == rule.fetch(:name) }
    check(egress['enabled'] == true && existing_group&.fetch('enabled') == true &&
          imported_group&.fetch('enabled') == false, 'Import did not keep existing protection on and pause the imported rule')
    check(setting('split.direct.rules').include?(direct_rule), 'Import did not apply the unrelated direct rule')
    cli_case_result('config', 'import', before, '--snapshot')
    cli_case_snapshot_matches(before, cli_case_snapshot(scratch, 'after-import-rollback'))
    message = reply.fetch('message')
    check(message.include?('出口保护（已暂停）') && message.include?('确认'), 'Import result did not explain the pause and exit confirmation')

    # A snapshot from before the first protection rule has no egress key.
    absent = JSON.parse(File.binread(before))
    absent.fetch('settings').delete('egressProtection')
    absent_path = File.join(scratch, 'before-first-egress-rule.json')
    File.open(absent_path, File::WRONLY | File::CREAT | File::EXCL, 0o600) { |file| file.write(JSON.generate(absent)) }
    cli_case_result('config', 'import', absent_path, '--snapshot')
    restored = cli_case_snapshot(scratch, 'after-restoring-absent-egress')
    check(!JSON.parse(File.binread(restored)).fetch('settings').key?('egressProtection'),
          'Restoring a snapshot without exit protection stored an empty configuration')
    cli_case_snapshot_matches(absent_path, restored)
    { existing_rule_enabled: true, imported_rule_enabled: false, direct_rule_added: true, snapshot_restored: true,
      unset_egress_restored: true }
  end
end

public def case_add_01(scratch)
  cli_case_with_snapshot(scratch) do
    added = %w[full:vm-add-direct.example 203.0.113.31/32]
    rules = setting('split.direct.rules') + added
    cli_case_set('split.direct.rules', rules)
    check(setting('split.direct.rules') == rules, 'Direct rules did not persist')
    state = cli_case_result('split', 'status')
    state_text = JSON.generate(state)
    present = added.count { |rule| state_text.include?(JSON.generate(rule)) }
    check(present == added.length, "Split status exposed #{present} of #{added.length} new rules")
    check((rules - state.fetch('direct_rules')).empty?, 'Split status did not return the saved direct rule list')
    plain = command(CLI, 'split', 'status')
    check(added.none? { |rule| plain.include?(rule) }, 'Text split status exposed private rules')
    check(!JSON.generate(cli_json('status')).include?(added.first), 'General status exposed private rules')
    { rules_added: added, matching_rules_in_status: present }
  end
end

public def case_key_01(scratch)
  cli_case_with_snapshot(scratch) do
    enabled = !setting('local.global_hotkey_enabled')
    hotkey = { code: 17, modifiers: (1 << 18) | (1 << 19), characters: 't' }
    cli_case_set('local.global_hotkey_enabled', enabled)
    cli_case_set('local.hotkey', hotkey)
    file = cli_case_snapshot(scratch, 'changed-hotkey')
    saved = JSON.parse(File.read(file)).fetch('settings')
    actual = { code: saved.fetch('hotkeyKeyCode'), modifiers: saved.fetch('hotkeyModifiers'),
               characters: saved.fetch('hotkeyCharacters') }
    actual_enabled = setting('local.global_hotkey_enabled')
    check(actual_enabled == enabled && actual == hotkey, 'Hotkey preferences differed from the written values')
    { enabled: actual_enabled, hotkey: actual }
  end
end

public def case_ntf_01(scratch)
  cli_case_with_snapshot(scratch) do
    key = 'local.notification_aggregation'
    before = setting(key)
    check(before == true || before == false, 'Notification aggregation is not boolean')
    cli_case_set(key, !before)
    after = setting(key)
    check(after == !before, 'Notification aggregation did not persist')
    { before: before, after: after }
  end
end
