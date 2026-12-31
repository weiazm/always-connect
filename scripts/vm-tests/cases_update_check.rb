# Isolated loopback release feed for the signed guest.
require 'shellwords'
require_relative 'update_feed'

def with_update_feed(scratch)
  directory = File.join(scratch, 'feed')
  Dir.mkdir(directory, 0o700)
  peer = Process.spawn(RUBY, File.join(__dir__, 'update_feed.rb'), directory,
                       out: File::NULL, err: File.join(directory, 'fixture.log'))
  begin
    port_file = File.join(directory, 'port')
    wait_until(8, 'The release fixture did not start') { File.file?(port_file) }
    yield "http://127.0.0.1:#{Integer(File.read(port_file), 10)}", File.join(directory, 'requests.jsonl')
  ensure
    begin
      Process.kill('TERM', peer)
    rescue Errno::ESRCH
      # The peer has already exited.
    end
    Process.wait(peer)
    # Clear the fixture update banner (99.0.0) and test-only feed env so later
    # cases on a shared clone (e.g. DIAG-11) see a clean App panel.
    begin
      quit_app
      %w[updateLastAttempt updateLastSuccess updateLastFailed updateFound
         updateSkippedVersion updateETag updateETagContext updateLastOutcome].each do |key|
        Open3.capture3('/usr/bin/defaults', 'delete', 'com.alwaysconnect.app', key)
      end
      open_app
      wait_until(25, 'The signed App did not reopen cleanly after update fixture') do
        Open3.capture3(CLI, '--json', 'status').last.success?
      end
    rescue StandardError
      nil
    end
  end
end

def reopen_update_guest(environment)
  quit_app
  arguments = environment.flat_map { |key, value| ['--env', "#{key}=#{value}"] }
  open_app(*arguments)
  wait_until(25, 'The signed App did not reopen') do
    Open3.capture3(CLI, '--json', 'status').last.success?
  end
end

def release_requests(path)
  File.file?(path) ? File.readlines(path).map { |line| JSON.parse(line) } : []
end

def update_install_state
  paths = [APP_EXECUTABLE, File.join(APP, 'Contents', 'Info.plist'),
           File.expand_path('~/Library/Logs/AlwaysConnect/update.log')]
  { pid: vm_fault_app_pid,
    hashes: paths.map { |path| Digest::SHA256.file(path).hexdigest if File.file?(path) },
    stages: Dir.glob(File.expand_path('~/Library/Caches/com.alwaysconnect.app/update-*')).sort,
    version: cli_json('status').fetch('version') }
end

def case_upd_01(scratch)
  with_update_feed(scratch) do |feed, requests|
    reopen_update_guest('ALWAYSCONNECT_UPDATE_URL' => "#{feed}/releases")
    before = update_install_state
    baseline = release_requests(requests)
    check_reply = cli_json('app', 'update', 'check').fetch('result')
    first_calls = release_requests(requests)
    skip_reply = cli_json('app', 'update', 'skip').fetch('result')
    skip_calls = release_requests(requests)
    again = cli_json('app', 'update', 'check').fetch('result')
    calls = release_requests(requests)
    check(check_reply['version'] == VM_APP_RELEASE && skip_reply['version'] == VM_APP_RELEASE &&
          again['message'] == "最新的是 #{VM_APP_RELEASE}，你之前选了跳过它",
          'Check → skip → check did not select and then skip the expected stable release')
    check(check_reply['url'] == 'https://github.com/example/alwaysconnect/releases' &&
          check_reply['version_count'] == 2 &&
          check_reply['from_version'] == '98.0.0' &&
          check_reply['truncated'] == false &&
          check_reply['panel_items'] == %w[双网卡切换更稳 更新提示列出主要变化 连接断开更快恢复直连] &&
          check_reply['panel_more'] == 1 &&
          check_reply.fetch('groups').map { |g| g['version'] } == [VM_APP_RELEASE, '98.0.0'],
          "Unexpected release notes summary in app.update.check: #{check_reply}")
    release_check = [['GET', '/releases']]
    after = update_install_state
    check(first_calls == baseline + release_check && skip_calls == first_calls && calls == skip_calls + release_check &&
          calls.all? { |call| call == release_check.first } && before == after,
          'Update check/skip contacted an unexpected path, staged an install, or changed the running App')
    { first: check_reply, skip: skip_reply, second: again, requests: calls, installed_version: after[:version],
      same_app_process: true, installer_state_unchanged: true }
  end
end

def case_upd_07(scratch)
  id = 'UPD-07'
  lifecycle_require_host(id)
  with_update_feed(scratch) do |feed, _requests|
    reopen_update_guest('ALWAYSCONNECT_UPDATE_URL' => "#{feed}/releases")
    check_reply = cli_json('app', 'update', 'check').fetch('result')
    check(check_reply['version'] == VM_APP_RELEASE &&
          check_reply['panel_items'] == %w[双网卡切换更稳 更新提示列出主要变化 连接断开更快恢复直连] &&
          check_reply['panel_more'] == 1,
          "Guest update check did not return expected highlights: #{check_reply}")
    ui_flow_stage(id, 'notes_ready', { version: check_reply['version'], panel_items: check_reply['panel_items'] }, 90)
    { version: check_reply['version'], url: check_reply['url'],
      panel_items: check_reply['panel_items'], panel_more: check_reply['panel_more'] }
  end
end

# SEC-09: real signed App WITHOUT the root test-env marker ignores all test-only
# env vars (feed URLs, geo dirs, relay log, proxy engine, signer/download prefix).
def case_sec_09(scratch)
  marker = '/Library/Application Support/AlwaysConnect-test-env'
  check(!File.exist?(marker) && !File.symlink?(marker),
        'SEC-09 requires the root test-env marker to be absent')
  trap_geo = File.join(scratch, 'trap-geo')
  trap_geodata = File.join(scratch, 'trap-geodata')
  Dir.mkdir(trap_geo, 0o700)
  Dir.mkdir(trap_geodata, 0o700)
  trap_relay_log = File.join(scratch, 'trap-relay.log')
  trap_proxy_hit = File.join(scratch, 'trap-proxy-hit')
  trap_proxy_bin = File.join(scratch, 'trap-proxy.sh')
  File.write(trap_proxy_bin, "#!/bin/sh\necho invoked > #{Shellwords.escape(trap_proxy_hit)}\nexit 0\n")
  File.chmod(0o755, trap_proxy_bin)

  with_update_feed(scratch) do |feed, requests|
    reopen_update_guest(
      'ALWAYSCONNECT_GEO_FEED' => feed,
      'ALWAYSCONNECT_UPDATE_URL' => "#{feed}/releases",
      'ALWAYSCONNECT_GEO_DIR' => trap_geo,
      'ALWAYSCONNECT_GEODATA' => trap_geodata,
      'ALWAYSCONNECT_RELAY_LOG' => trap_relay_log,
      'ALWAYSCONNECT_TEST_PROXY_ENGINE' => trap_proxy_bin,
      'ALWAYSCONNECT_RELEASE_SIGNER' => '0000000000000000000000000000000000000000',
      'ALWAYSCONNECT_DOWNLOAD_PREFIX' => "#{feed}/",
      'ALWAYSCONNECT_INSTALL_NO_OPEN' => '1'
    )
    update_out, _update_err, update_status = Open3.capture3(CLI, '--json', 'app', 'update', 'check')
    geo_out, _geo_err, geo_status = Open3.capture3(CLI, '--json', 'geo', 'update')
    calls = release_requests(requests)
    geo_entries = Dir.children(trap_geo)
    check(calls.empty?, "Signed App contacted loopback test feed without marker: #{calls}")
    check(geo_entries.empty?, "Signed App wrote into ALWAYSCONNECT_GEO_DIR without marker: #{geo_entries}")
    check(!File.exist?(trap_relay_log), 'Signed App created ALWAYSCONNECT_RELAY_LOG without marker')
    check(!File.exist?(trap_proxy_hit), 'Signed App executed ALWAYSCONNECT_TEST_PROXY_ENGINE without marker')
    { marker_absent: true, trap_feed_requests: calls, trap_geo_entries: geo_entries,
      trap_relay_log_created: File.exist?(trap_relay_log),
      trap_proxy_executed: File.exist?(trap_proxy_hit),
      app_update_exit: update_status.exitstatus, geo_update_exit: geo_status.exitstatus,
      app_update_preview: update_out[0, 200], geo_update_preview: geo_out[0, 200] }
  end
end
