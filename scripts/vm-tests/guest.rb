#!/usr/bin/ruby
# Guest-only end-to-end checks. Root recovery is implemented by the signed App.

require 'fileutils'
require 'digest'
require 'json'
require 'open3'
require 'tmpdir'
require 'timeout'
require_relative 'guard'
require_relative 'tcp'

require_guest
require_relative 'proxy_checks'
require_relative 'guest_batch_worker'

APP = '/Applications/AlwaysConnect.app'.freeze
CLI = File.expand_path('../alwaysconnect', __dir__).freeze
APP_EXECUTABLE = File.join(APP, 'Contents/MacOS/AlwaysConnect').freeze
RUBY = '/usr/bin/ruby'.freeze
PROBE_HOST = 'example.org'.freeze
PROBE = "https://#{PROBE_HOST}/".freeze
CONTROL_DIR = File.expand_path('~/Library/Application Support/AlwaysConnect/control').freeze

class GuestCleanupIncomplete < StandardError
  attr_reader :command_exit_code

  def initialize(message, command_exit_code: nil)
    super(message)
    @command_exit_code = command_exit_code
  end
end

class GuestCommandFailed < RuntimeError
  attr_reader :command_exit_code, :command_signal

  def initialize(message, status)
    super(message)
    @command_exit_code = status.exitstatus
    @command_signal = status.termsig
  end
end

def command(*args, expect: 0, check_failed_run_cleanup: false)
  output, stderr, status = Open3.capture3(*args)
  if args.first == CLI && args[1] == 'run' && (status.exitstatus == expect || check_failed_run_cleanup)
    cleanup = stderr.lines.find { |line| line.match?(/设置回滚失败|未能确认外网恢复|无法撤销系统断网兜底/) }
    raise GuestCleanupIncomplete.new(safe_error(cleanup), command_exit_code: status.exitstatus) if cleanup
  end
  return output if status.exitstatus == expect

  operation = args.first == CLI ? args[1..2].join(' ') : File.basename(args.first)
  message = "#{operation}: expected exit #{expect}, received #{status.exitstatus || status.termsig}. #{safe_error(stderr)}"
  raise GuestCommandFailed.new(message, status)
end

def safe_error(text)
  text.scrub.lines.map(&:strip).reject(&:empty?).first.to_s.sub(File.expand_path('~'), '~')[0, 250]
end

def cli(*args, expect: 0, check_failed_run_cleanup: false)
  args = ['run', '--probe', PROBE, *args.drop(1)] if args.first == 'run'
  command(CLI, *args, expect: expect, check_failed_run_cleanup: check_failed_run_cleanup)
end

def cli_json(*args, expect: 0)
  JSON.parse(cli('--json', *args, expect: expect))
end

def setting(name)
  cli_json('config', 'get', name).fetch('result').fetch('value')
end

def check(condition, message)
  raise message unless condition
end

def https_probe(*args)
  Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--silent', '--show-error',
                 '--fail', '--max-time', '6', *args, PROBE)
end

def online?
  https_probe.last.success?
end

def verify_install
  command('/usr/bin/codesign', '--verify', '--deep', '--strict', APP)
  status = cli_json('status')
  helper = status.fetch('helper')
  check(helper['installed'] && helper['matches_bundle'], 'Background service does not match the App')
  check(status.dig('connection', 'state') == 'disconnected', 'Start from a disconnected guest')
  Dir.mktmpdir('alwaysconnect-service-') do |directory|
    report = File.join(directory, 'status.txt')
    cli('diag', 'export', report)
    check(File.read(report).include?('后台服务可用：是'), 'The App has not connected to the background service')
  end
  status.fetch('version')
end

def install_candidate(input)
  archive = File.join(input, 'AlwaysConnect.zip')
  expected = File.read(File.join(input, 'AlwaysConnect.sha256')).split.first
  check(expected && Digest::SHA256.file(archive).hexdigest == expected, 'Transferred App hash differs')
  Dir.mktmpdir('alwaysconnect-candidate-', '/Applications') do |stage|
    command('/usr/bin/ditto', '-x', '-k', archive, stage)
    candidate = File.join(stage, 'AlwaysConnect.app')
    command('/usr/bin/codesign', '--verify', '--deep', '--strict', candidate)
    previous = File.join(stage, 'previous.app')
    if File.exist?(APP)
      _, _, active = Open3.capture3(CLI, '--json', 'status')
      quit_app if active.success?
      File.rename(APP, previous)
    end
    begin
      File.rename(candidate, APP)
    rescue SystemCallError
      File.rename(previous, APP) if File.exist?(previous)
      raise
    end
  end
  open_app
  wait_until(25, 'The guest App did not start') { Open3.capture3(CLI, 'version').last.success? }
end

def wait_until(seconds, reason)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
  loop do
    value = yield
    return value if value
    raise reason if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

    sleep 0.1
  end
end

def control_test(scratch)
  actions = cli_json('actions').fetch('result').fetch('actions').map { |action| action.fetch('id') }
  check(%w[run config.export config.import recover checkup wait watch status].all? { |name| actions.include?(name) },
        'Control catalogue is incomplete')
  status = cli_json('wait', '--until', 'disconnected', '--timeout', '3')
  check(status.dig('result', 'connection', 'state') == 'disconnected', 'wait returned the wrong state')
  timeout = cli_json('wait', '--until', 'connected', '--timeout', '0', expect: 5)
  check(timeout.dig('error', 'code') == 'timeout', "wait returned #{timeout.dig('error', 'code')}")
  helper = cli_json('checkup').dig('result', 'items').find { |item| item['id'] == 'helper.version' }
  check(helper && helper['passed'], 'Checkup did not recognize the installed, matching service')

  Open3.popen3(CLI, '--json', 'watch') do |input, output, _, process|
    input.close
    begin
      check(IO.select([output], nil, nil, 6), 'No initial watch message')
      event = JSON.parse(output.gets)
      check(event['event'] == 'status' && event.dig('status', 'connection', 'state') == 'disconnected',
            'watch returned the wrong state')
    ensure
      Process.kill('TERM', process.pid) if process.alive?
    end
  end

  stranger = File.join(scratch, 'ad-hoc-client')
  FileUtils.cp(APP_EXECUTABLE, stranger)
  command('/usr/bin/codesign', '--force', '--sign', '-', '--identifier', 'com.alwaysconnect.app', stranger)
  denied = JSON.parse(command(stranger, 'ctl', '--json', 'status', expect: 4))
  check(denied.dig('error', 'code') == 'rejected', 'The App accepted an ad-hoc CLI peer')
end

def start_run(scratch, seconds:, timeout: 10, exit_code: 0)
  marker = File.join(scratch, 'changed')
  File.unlink(marker) if File.exist?(marker)
  value = setting('general.approval_card') == true ? 'off' : 'on'
  pid = Process.spawn(CLI, 'run', '--probe', PROBE, '--timeout', timeout.to_s, '--max-offline', '25', '--',
                      RUBY, __FILE__, 'mutate', value, seconds.to_s, exit_code.to_s, marker,
                      out: File::NULL, err: File.join(scratch, 'run-stderr'))
  [pid, marker]
end

def run_test(scratch)
  saved = setting('general.approval_card')
  cases = [
    [0, 10, 0, 0],
    [0, 10, 23, 23],
    [20, 3, 0, 5],
  ]
  cases.each do |seconds, timeout, child_exit, expected|
    pid, marker = start_run(scratch, seconds: seconds, timeout: timeout, exit_code: child_exit)
    _, status = Process.wait2(pid)
    stderr = File.read(File.join(scratch, 'run-stderr'))
    check(File.file?(marker), "Guarded child did not reach the preference change. #{safe_error(stderr)}")
    check(status.exitstatus == expected, "run returned #{status.exitstatus}, expected #{expected}")
    warning = stderr.lines.find { |line| line.match?(/设置回滚失败|未能确认外网恢复|无法撤销系统断网兜底/) }
    check(!warning, "Guarded cleanup failed. #{safe_error(warning.to_s)}")
    check(setting('general.approval_card') == saved, 'Preference did not roll back')
    check(Dir.glob(File.join(CONTROL_DIR, 'alwaysconnect-run-*')).empty?, 'A successful rollback left a private snapshot behind')
  end

  pid, marker = start_run(scratch, seconds: 20)
  begin
    wait_until(7, 'Guarded child did not start') { File.file?(marker) }
    blocked = File.join(scratch, 'concurrent-child')
    cli('run', '--', '/usr/bin/touch', blocked, expect: 1)
    check(!File.exist?(blocked), 'A second guarded child ran')
  ensure
    begin
      Process.kill('INT', pid)
    rescue Errno::ESRCH
      # The process already finished. Its status below still determines the result.
    end
    _, interrupted = Process.wait2(pid)
  end
  check(interrupted.exitstatus == 130, 'Interrupt did not return 130')
  check(setting('general.approval_card') == saved, 'Interrupt did not roll back the preference')
  check(online?, 'HTTPS is unavailable after guarded tests')
end

def unavailable_app_test(scratch)
  quit_app
  marker = File.join(scratch, 'should-not-run')
  reply = cli_json('run', '--', '/usr/bin/touch', marker, expect: 3)
  check(reply.dig('error', 'code') == 'unavailable' && !File.exist?(marker),
        'A guarded command ran with the App closed')
ensure
  open_app
  wait_until(25, 'The App did not reopen') { Open3.capture3(CLI, 'version').last.success? }
end

# macOS 27 can refuse to open an App that quit a moment ago (-600,
# procNotFound), although its process and control socket are already gone.
def open_app(*arguments)
  refused = 0
  wait_until(10, 'LaunchServices kept refusing to open the guest App') do
    _, error, status = Open3.capture3('/usr/bin/open', '-g', *arguments, APP)
    next true if status.success?
    raise "open: exit #{status.exitstatus}. #{safe_error(error)}" unless error.include?('error -600')

    refused += 1
    false
  end
  warn "LaunchServices refused to open the App #{refused} times before it started" if refused.positive?
end

def quit_app
  cli('wait', '--until', 'disconnected', '--timeout', '3')
  cli('app', 'quit')
  wait_for_app_quit
end

def wait_for_app_quit
  wait_until(15, 'The guest App did not quit') do
    _, _, running = Open3.capture3('/usr/bin/pgrep', '-fx', Regexp.escape(APP_EXECUTABLE))
    running.exitstatus == 1 && !File.exist?(File.join(CONTROL_DIR, 'control.sock'))
  end
end

def reopen_app
  quit_app
  yield if block_given?
  open_app
  wait_until(25, 'The guest App did not reopen') { Open3.capture3(CLI, 'version').last.success? }
end

def diagnostic_test(scratch)
  report = File.join(scratch, 'diagnostics.txt')
  cli('run', '--timeout', '45', '--max-offline', '25', '--', RUBY, __FILE__, 'diagnostic', report)
  check((File.stat(report).mode & 0o777) == 0o600, 'Diagnostics export is not private')
  check(online?, 'HTTPS is unavailable after diagnostics')
end

def sharing_test(scratch)
  cli('run', '--timeout', '60', '--max-offline', '25', '--', RUBY, __FILE__, 'sharing', scratch)
  check(online?, 'HTTPS is unavailable after sharing checks')
end

def proxy_path_test(scratch)
  cli('run', '--timeout', '65', '--max-offline', '25', '--', RUBY, __FILE__, 'proxy-path', scratch)
  check(online?, 'HTTPS is unavailable after the proxy test')
end

def proxy_dns_health_test(scratch)
  cli('run', '--timeout', '60', '--max-offline', '25', '--', RUBY, __FILE__, 'proxy-dns-health', scratch)
  check(online?, 'HTTPS is unavailable after the DNS health checks')
end

def proxy_dns_test(scratch)
  cli('run', '--timeout', '80', '--max-offline', '25', '--', RUBY, __FILE__, 'proxy-dns', scratch)
  check(online?, 'HTTPS is unavailable after the DNS checkup')
end

def proxy_doh_test(scratch)
  cli('run', '--timeout', '80', '--max-offline', '25', '--', RUBY, __FILE__, 'proxy-doh', scratch)
  check(online?, 'HTTPS is unavailable after the DoH checkup')
end

def proxy_switch_test(scratch)
  cli('run', '--timeout', '70', '--max-offline', '25', '--', RUBY, __FILE__, 'proxy-switch', scratch)
  check(online?, 'HTTPS is unavailable after the proxy switch test')
end

def proxy_toggle_test(scratch)
  cli('run', '--timeout', '70', '--max-offline', '25', '--', RUBY, __FILE__, 'proxy-toggle', scratch)
  check(online?, 'HTTPS is unavailable after toggling the proxy')
end

def egress_switch_test(scratch)
  cli('run', '--timeout', '75', '--max-offline', '25', '--', RUBY, __FILE__, 'egress-switch', scratch)
  check(online?, 'HTTPS is unavailable after changing the egress rule')
end

def recovery_test(output)
  Dir.mktmpdir('alwaysconnect-recover-test-') do |scratch|
    cli('run', '--timeout', '210', '--max-offline', '25', '--',
        RUBY, __FILE__, 'recover-child', scratch, File.dirname(output))
  end
  check(online?, 'Guest HTTPS is unavailable after the authorized recovery test')
  File.write(output, JSON.generate(https_recovered: true))
end

def fallback_fault(output)
  check(online?, 'Guest HTTPS baseline is unavailable')
  dir = File.dirname(output)
  File.write(File.join(dir, 'fallback-started'), "#{Time.now.to_i}\n")
  _, stderr, status = Open3.capture3(CLI, 'run', '--timeout', '30', '--max-offline', '15', '--',
                                    RUBY, __FILE__, 'fallback-hold', dir)
  check(status.success?, "Fault test failed. #{safe_error(stderr)}")
  began = Integer(File.read(File.join(dir, 'fallback-started')))
  wait_until(70, 'The independent job did not restore HTTPS') { online? }
  restored_at = Time.now.to_i
  elapsed = restored_at - began
  File.write(output, JSON.generate(offline: true, https_recovered: true,
                                   recovered_at: restored_at, elapsed_seconds: elapsed))
end

def fallback_abandon(output, seconds = '12')
  pid = Process.spawn(CLI, 'run', '--timeout', seconds, '--max-offline', '5', '--',
                      RUBY, '-e', 'File.write(ARGV.fetch(0), "ready"); sleep 6', output,
                      out: File::NULL, err: File::NULL)
  begin
    wait_until(8, 'Could not start the online fallback test') { File.file?(output) }
    Process.kill('KILL', pid)
    _, result = Process.wait2(pid)
    pid = nil
    check(result.termsig == Signal.list.fetch('KILL'), 'The guarded command already exited')
  ensure
    begin
      if pid
        Process.kill('KILL', pid)
        Process.wait(pid)
      end
    rescue Errno::ESRCH, Errno::ECHILD
      # Reaped above or already exited during setup.
    end
  end
end

def fallback_hold(dir)
  # The account and host are synthetic. The IP is reserved for documentation.
  cli('config', 'set', 'general.auto_connect_on_launch', 'off')
  cli('config', 'set', 'cisco.server', JSON.generate([{ name: 'VPN-A', address: '192.0.2.29' }]))
  cli('drop-protection', 'on')
  command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', 'vm-fixture')
  cli('connect')
  wait_until(14, 'App did not report network protection') { cli_json('status').dig('drop_protection', 'holding') }
  _, _, probe = Open3.capture3('/usr/bin/curl', '--disable', '--noproxy', '*', '--silent',
                                '--fail', '--max-time', '3', PROBE)
  check(!probe.success?, 'HTTPS was available under the protection hold')
  File.write(File.join(dir, 'fallback-offline'), "1\n")
  wait_until(13, 'The App was not stopped during the protection hold') do
    Open3.capture3(CLI, 'status').last.exitstatus == 3
  end
end

def check_sharing(scratch)
  share = File.join(scratch, 'dns-share.toml')
  saved = File.join(scratch, 'dns-snapshot.json')
  first_rule = 'full:vm-share-a.example'
  second_rule = 'full:vm-share-b.example'
  first = { dns: { primary: '192.0.2.53' }, rules: [first_rule] }
  second = { dns: { primary: '198.51.100.53' }, rules: [second_rule] }
  cli('config', 'set', 'tunnel_dns', JSON.generate(first))
  cli('config', 'export', share)
  cli('config', 'set', 'tunnel_dns', JSON.generate(second))
  original = setting('tunnel_dns')
  cli('config', 'export', saved, '--snapshot')

  unchanged = cli_json('config', 'import', share)
  check(unchanged.dig('result', 'tunnel_dns_preserved') == true, 'Import did not preserve the local DNS')
  check(setting('tunnel_dns') == original, 'Import replaced the local DNS or rules')

  cli('config', 'import', share, '--replace-dns')
  replaced = setting('tunnel_dns')
  check(replaced.dig('dns', 'primary') == first[:dns][:primary], 'Explicit import did not replace the DNS')
  check(replaced.fetch('rules').sort == [first_rule, second_rule].sort, 'Explicit import did not merge the rules')

  wrong = cli_json('config', 'import', saved, '--snapshot', '--replace-dns', expect: 2)
  check(wrong.dig('error', 'code') == 'usage' && setting('tunnel_dns') == replaced,
        'Incompatible import flags affected the DNS')
  cli('config', 'import', saved, '--snapshot')
  check(setting('tunnel_dns') == original, 'Snapshot did not restore rules and DNS exactly')
end

def run_suite(output)
  cases = { 'O1-cli' => :control_test, 'O2' => :run_test, 'L45-cli' => :sharing_test,
            'L46-proxy-dns-health' => :proxy_dns_health_test,
            'L48-cli' => :diagnostic_test, 'L51-proxy-path' => :proxy_path_test,
            'L52-proxy-plain-dns' => :proxy_dns_test,
            'L53-proxy-toggle' => :proxy_toggle_test,
            'L54-proxy-exception-tcp' => :proxy_switch_test, 'L55-egress-switch' => :egress_switch_test,
            'O1-O2-app-unavailable' => :unavailable_app_test }
  source_sha = File.read(File.expand_path('../../source-sha', __dir__)).strip
  check(source_sha.match?(/\A[0-9a-f]{40}\z/), 'The candidate source SHA is missing')
  report = { 'sha' => source_sha, 'version' => verify_install,
             'os' => command('/usr/bin/sw_vers', '-productVersion').strip,
             'coverage' => 'smoke', 'cases' => {} }
  check(online?, 'Guest HTTPS baseline is unavailable')
  cases.each do |id, test|
    Dir.mktmpdir("alwaysconnect-#{id}-") do |scratch|
      begin
        send(test, scratch)
        report['cases'][id] = { 'status' => 'pass' }
      rescue StandardError => error
        report['cases'][id] = { 'status' => 'fail', 'detail' => error.message }
      ensure
        File.write(output + '.partial', JSON.pretty_generate(report))
        File.rename(output + '.partial', output)
      end
    end
    begin
      wait_until(12, 'Network or App authorization did not settle between cases') do
        online? && cli_json('status')['waiting'].nil?
      end
    rescue RuntimeError => error
      report['interrupted_after'] = { 'case' => id, 'detail' => error.message }
      File.write(output, JSON.pretty_generate(report))
      exit 1
    end
  end
  exit(report['cases'].size == cases.size && report['cases'].values.all? { |item| item['status'] == 'pass' } ? 0 : 1)
end

def load_registered_cases
  return if @registered_cases_loaded

  require_relative 'faults' if File.file?(File.join(__dir__, 'faults.rb'))
  Dir.glob(File.join(__dir__, 'cases_*.rb')).sort.each { |file| require file }
  @registered_cases_loaded = true
end

def registered_batch_case?(id)
  respond_to?("case_#{id.downcase.tr('-', '_')}", true)
end

GUARDED_FIXTURE_CASES = %w[
  CLI-11 PRX-16 EGR-16 EGR-17 EGR-20 TRF-01 TRF-02
  PRX-21 PRX-22 PRX-23 PRX-26 PRX-27 PRX-28 PRX-41
  CFG-01 CFG-12
  PRX-01 PRX-02 PRX-03 PRX-04 PRX-05 PRX-06 PRX-07 PRX-08 PRX-09 PRX-10 PRX-11 PRX-12 PRX-13 PRX-14 PRX-15
  DIAG-02 DIAG-05 DIAG-12 DIAG-13 OBS-10
  EGR-01 EGR-02 EGR-03 EGR-04 EGR-05 EGR-06 EGR-07 EGR-08 EGR-09 EGR-10 EGR-11 EGR-15 EGR-21 EGR-22 EGR-23
  HY-02 HY-03 HY-04 HY-05 HY-06 IMM-01 IMM-02 IMM-03 IMM-04 IMM-06 IMM-09 RCV-03
  DNS-01 DNS-02 DNS-04 DNS-05 DNS-06 DNS-07 DNS-08 DNS-09 DNS-10 DNS-11 DNS-12 DNS-13 DNS-14 DNS-15 DNS-16 DNS-17 DNS-18 DNS-21 DNS-22 DNS-23
  TUN-02 TUN-06 TUN-08 TUN-09 TUN-10
  OWN-02 OWN-TUN-01 OWN-TUN-02 OWN-TUN-03 OWN-TUN-04 OWN-TUN-05 OWN-TUN-06 OWN-TUN-07 OWN-TUN-08
  OWN-TUN-09 OWN-TUN-10 OWN-TUN-11 OWN-TUN-12 OWN-TUN-13 OWN-TUN-14 OWN-TUN-15 OWN-TUN-16 OWN-TUN-17 OWN-TUN-19 OWN-TUN-20 OWN-TUN-21
  OWN-TUN-22 OWN-TUN-23 OWN-TUN-24 OWN-TUN-25 OWN-TUN-26 OWN-TUN-27 OWN-TUN-28 OWN-TUN-29 OWN-TUN-30 OWN-TUN-31 OWN-TUN-32 OWN-TUN-33 OWN-TUN-34 OWN-TUN-35 OWN-TUN-36 OWN-TUN-37 CHAOS-01 SEC-06
  ENV-02 ENV-03 ENV-04 ENV-06 ENV-07 ENV-08 ENV-10 ENV-11 TIME-01 TIME-02 TIME-03 TIME-04 TIME-05 SOAK-01 SOAK-02
  EGR-19 EGR-32 SPD-03 LAN-03 SLP-03 ADD-02 TRJ-03 DNS-20 SYS-02
  PUB-01 PUB-02 PUB-03 PUB-04 PUB-05 PUB-06 PUB-07 PUB-08
  UI-02 UI-03 UI-04 UI-05 UI-07 NQ-03
].freeze

# These reach the real internet (cases_public_net.rb). They check it before
# the guarded run, so an offline guest reports blocked instead of a failed run.
PUBLIC_NET_CASES = %w[PUB-01 PUB-02 PUB-03 PUB-04 PUB-05 PUB-06 PUB-07 PUB-08].freeze

def run_registered_case(output, id, system_dns_dir = nil, batch: false)
  dns_key = 'ALWAYSCONNECT_VM_SYSTEM_DNS_DIR'
  previous_dns_dir = ENV[dns_key]
  check(GuestBatchWorker::CASE_ID.match?(id), 'Expected a case ID from the test catalogue')
  load_registered_cases
  ENV[dns_key] = system_dns_dir if system_dns_dir || batch
  entry = "case_#{id.downcase.tr('-', '_')}"
  result = { 'status' => 'not-run', 'notes' => 'No exact automation entry' }
  before_cleanup = nil
  if respond_to?(entry, true)
    begin
      Dir.mktmpdir("alwaysconnect-#{id}-") do |scratch|
        public_net_preflight if PUBLIC_NET_CASES.include?(id)
        if GUARDED_FIXTURE_CASES.include?(id)
          evidence = File.join(scratch, 'observed.json')
          run_timeout = case id
                        when 'SOAK-02' then '3550'
                        when 'SOAK-01' then '560'
                        when 'CHAOS-01' then '470'
                        when 'ENV-10' then '480'
                        else '360'
                        end
          begin
            cli('run', '--timeout', run_timeout, '--max-offline', '50', '--', RUBY, __FILE__,
                'registered-child', id, scratch, evidence, check_failed_run_cleanup: batch)
          rescue GuestCleanupIncomplete
            begin
              before_cleanup = JSON.parse(File.read(evidence)) if File.file?(evidence)
            rescue JSON::ParserError, SystemCallError
              # A partial observation cannot replace the cleanup failure.
            end
            raise
          ensure
            deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 5.0
            while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
              _, _, st = Open3.capture3('/bin/launchctl', 'print', 'system/com.alwaysconnect.app.network-fallback')
              break unless st.success?

              sleep 0.15
            end
          end
          result = JSON.parse(File.read(evidence))
        else
          result = { 'status' => 'pass', 'observed' => send(entry, scratch) }
        end
        if result.fetch('status') == 'pass'
          observed = result.fetch('observed')
          check(observed.is_a?(Hash) && !observed.empty?, 'Case did not return observed evidence')
        end
      end
    rescue GuestCleanupIncomplete => error
      result = { 'status' => 'fail', 'stop_clone' => true, 'notes' => safe_error(error.message) }
      result['observed'] = { 'before_cleanup' => before_cleanup } if before_cleanup
      result['command_exit_code'] = error.command_exit_code if batch && error.command_exit_code
    rescue VMFaults::Error => error
      result = { 'status' => error.status, 'notes' => safe_error(error.message), 'observed' => error.observed }
    rescue SystemExit => error
      raise unless batch

      result = { 'status' => 'fail', 'stop_clone' => true, 'notes' => 'Guest case exited before reporting',
                 'case_process_exit' => error.status }
    rescue StandardError => error
      result = { 'status' => 'fail', 'notes' => safe_error(error.message) }
      if batch
        result['error_type'] = error.class.name
        if error.is_a?(GuestCommandFailed)
          result['command_exit_code'] = error.command_exit_code if error.command_exit_code
          result['command_signal'] = error.command_signal if error.command_signal
        end
      end
    end
  end
  content = JSON.pretty_generate(result) + "\n"
  if batch
    GuestBatchWorker.write_atomic(output, content)
  else
    File.write(output + '.partial', content)
    File.rename(output + '.partial', output)
  end
  result
ensure
  ENV[dns_key] = previous_dns_dir
end

def private_permissions_metadata(path)
  stat = File.lstat(path)
  { type: stat.ftype, guest_owned: stat.uid == Process.uid, mode: format('%04o', stat.mode & 0o7777) }
rescue Errno::ENOENT
  { type: 'missing' }
end

def case_sec_04(scratch)
  directory = lifecycle_case_dir('SEC-04')
  observed = {}
  stage = 'control directory'
  observed[:control] = private_permissions_metadata(CONTROL_DIR)
  check(observed[:control] == { type: 'directory', guest_owned: true, mode: '0700' }, 'Control directory is not private')
  # Test permissions on the guest filesystem. The shared volume carries only
  # evidence and the rendezvous files.
  report = File.join(scratch, 'diagnostic.txt')
  stage = 'diagnostic export'
  cli('diag', 'export', report)
  stage = 'diagnostic permissions'
  observed[:diagnostic] = private_permissions_metadata(report)
  check(observed[:diagnostic] == { type: 'file', guest_owned: true, mode: '0600' }, 'Diagnostic is not private')
  stage = 'guarded run'
  cli('run', '--timeout', '28', '--max-offline', '20', '--', RUBY, __FILE__, 'private-permissions-child', directory)
  observed.merge(JSON.parse(File.read(File.join(directory, 'snapshot-permissions.json'))))
rescue GuestCleanupIncomplete
  raise GuestCleanupIncomplete, 'SEC-04 guarded run cleanup was incomplete'
rescue StandardError => error
  observed[:stage] = stage
  if (code = error.message[/expected exit 0, received (\d+)/, 1])
    observed[:cli_exit] = code.to_i
  end
  if (errno = error.message[/\(os error (\d+)\)/, 1])
    observed[:os_error] = errno.to_i
  end
  raise VMFaults::Error.new('fail', "SEC-04 failed at #{stage}", observed)
end

def private_permissions_child(directory)
  snapshots = Dir.glob(File.join(CONTROL_DIR, 'alwaysconnect-run-*', 'snapshot.json'))
  snapshot = private_permissions_metadata(snapshots.first) if snapshots.size == 1
  File.write(File.join(directory, 'snapshot-permissions.json'), JSON.generate(snapshot_count: snapshots.size,
                                                                            snapshot: snapshot))
  check(snapshots.size == 1, 'Expected one live snapshot')
  check(snapshot == { type: 'file', guest_owned: true, mode: '0600' }, 'The rollback snapshot was not private')
  File.write(File.join(directory, 'permissions-ready'), "ready\n")
  wait_until(20, 'The dedicated guest root reader did not finish') do
    File.file?(File.join(directory, 'permissions-checked'))
  end
end

case ARGV.shift
when 'identity'
  puts 'alwaysconnect-test-guest'
when 'install'
  install_candidate(ARGV.fetch(0))
when 'verify'
  puts verify_install
when 'reopen'
  reopen_app
when 'cstp-select-identity'
  fingerprint = ARGV.fetch(0)
  check(ARGV.size == 1 && fingerprint.match?(/\A(?:[0-9a-f]{64}|none)\z/), 'Expected a fixture certificate fingerprint or none')
  Dir.mktmpdir('cstp-settings-') do |directory|
    path = File.join(directory, 'settings.json')
    cli('config', 'export', path, '--snapshot')
    settings = JSON.parse(File.read(path)).fetch('settings')
    settings['clientCertificate'] = fingerprint
    reopen_app do
      command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'appSettings',
              '-data', JSON.generate(settings).unpack1('H*'))
    end
  end
when 'cstp-restore-settings'
  path = ARGV.fetch(0)
  check(ARGV.size == 1 && File.file?(path), 'Expected a saved settings snapshot file')
  settings = JSON.parse(File.read(path)).fetch('settings')
  reopen_app do
    command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'appSettings',
            '-data', JSON.generate(settings).unpack1('H*'))
  end
  cli('config', 'import', path, '--snapshot')
when 'reopen-ui'
  reopen_app do
    command('/usr/bin/defaults', 'write', 'group.com.alwaysconnect.app', 'username', '-string', 'vm-ui')
    command('/usr/bin/defaults', 'write', '-g', 'AppleShowScrollBars', '-string', 'Always')
    # Two typed spaces must stay two spaces (PRX-10).
    command('/usr/bin/defaults', 'write', '-g', 'NSAutomaticPeriodSubstitutionEnabled', '-bool', 'false')
  end
when 'smoke'
  run_suite(ARGV.fetch(0))
when 'case'
  exit GuestBatchWorker.case_exit(run_registered_case(*ARGV))
when 'measure-tun-crash'
  check(ARGV.empty?, 'measure-tun-crash takes no arguments')
  require_relative 'tun_crash_measurement'
  report = tun_crash_measurement
  puts JSON.pretty_generate(report)
  exit(report[:status] == 'observation' ? 0 : 1)
when 'measure-tun-crash-child'
  require_relative 'tun_crash_measurement'
  puts JSON.generate(tun_crash_measurement_child(ARGV.fetch(0)))
when 'batch-capabilities'
  load_registered_cases
  begin
    puts JSON.generate(GuestBatchWorker.eligible_ids(ARGV, available: method(:registered_batch_case?)))
  rescue GuestBatchWorker::ProtocolError
    warn 'Too many case IDs for one guest batch-capabilities query.'
    exit 2
  end
when 'batch-worker'
  unless ARGV.size == 2
    warn 'Expected batch-worker <plan.json> <output-dir>'
    exit 2
  end

  load_registered_cases
  code = GuestBatchWorker.run(*ARGV, available: method(:registered_batch_case?)) do |path, id, dns_dir|
    run_registered_case(path, id, dns_dir, batch: true)
  end
  exit code
when 'registered-child'
  id, scratch, evidence = ARGV
  check(GUARDED_FIXTURE_CASES.include?(id), 'Expected a guarded guest case')
  load_registered_cases
  begin
    observed = send("case_#{id.downcase.tr('-', '_')}", scratch)
    result = { 'status' => 'pass', 'observed' => observed }
  rescue VMFaults::Error => error
    # Let run finish rollback before the parent reports a classified failure.
    result = { 'status' => error.status, 'notes' => safe_error(error.message), 'observed' => error.observed }
  rescue StandardError => error
    warn safe_error(error.message)
    exit 1
  end
  File.write(evidence, JSON.generate(result))
when 'mutate'
  value, seconds, exit_code, marker = ARGV
  snapshots = Dir.glob(File.join(CONTROL_DIR, 'alwaysconnect-run-*', 'snapshot.json'))
  check(snapshots.length == 1, 'Expected one rollback snapshot before changing the preference')
  snapshot = File.stat(snapshots.first)
  check(snapshot.uid == Process.uid && (snapshot.mode & 0o777) == 0o600, 'The rollback snapshot is not private')
  cli('config', 'set', 'general.approval_card', value)
  File.write(marker, "changed\n")
  sleep Integer(seconds)
  exit Integer(exit_code)
when 'diagnostic'
  report = ARGV.fetch(0)
  private_rule = 'vm-diagnostic-marker.example'
  cli('config', 'set', 'split.direct.rules', JSON.generate([private_rule]))
  cli('diag', 'export', report)
  text = File.read(report)
  check(!text.empty? && !text.include?(private_rule), 'Diagnostics exposes a synthetic private rule')
  check(text.include?('后台服务已安装：是') && text.include?('后台服务与 App 匹配：是'),
        'Diagnostics did not recognize the installed, matching service')
  check(text.include?('导出时未体检'), 'Diagnostics reported checkup results without a UI checkup')
when 'private-permissions-child'
  private_permissions_child(ARGV.fetch(0))
when 'sharing'
  check_sharing(ARGV.fetch(0))
when 'proxy-path'
  check_proxy_path(ARGV.fetch(0))
when 'proxy-dns'
  check_proxy_dns(ARGV.fetch(0))
when 'proxy-doh'
  check_proxy_dns(ARGV.fetch(0), doh: true)
when 'proxy-doh-report'
  Dir.mktmpdir('alwaysconnect-doh-') { |dir| proxy_doh_test(dir) }
  File.write(ARGV.fetch(0), JSON.generate(primary: true, backup: true, both_down: true, recovered: true))
when 'proxy-dns-health'
  check_proxy_dns_health(ARGV.fetch(0))
when 'proxy-switch'
  check_proxy_switch(ARGV.fetch(0))
when 'proxy-toggle'
  check_proxy_toggle(ARGV.fetch(0))
when 'egress-switch'
  check_egress_switch(ARGV.fetch(0))
when 'recover'
  recovery_test(ARGV.fetch(0))
when 'recover-child'
  check_authorized_recovery(*ARGV)
when 'fallback'
  fallback_fault(ARGV.fetch(0))
when 'fallback-abandon'
  fallback_abandon(*ARGV)
when 'fallback-hold'
  fallback_hold(*ARGV)
else
  warn 'Expected verify or smoke <report path>'
  exit 2
end
