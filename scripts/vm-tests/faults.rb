# Guest-only fault fixtures. Require this after guest.rb's common helpers.
# The runner launches the cases detached. For cases without their own run,
# use the guest's alwaysconnect run around the entire case.
#
# The privileged side is invoked with sudo -n from vmtest. Provision this
# reviewed file at ROOT_SCRIPT (root-owned, inside a root-only directory).
# Only the dedicated guest image should grant that invocation. Never run the
# shared input copy as root. Root opens the JSONL destination as vmtest.

require 'etc'
require 'fileutils'
require 'ipaddr'
require 'json'
require 'open3'
require 'securerandom'
require 'socket'
require 'time'
require 'tmpdir'

module VMFaults
  ROOT_DIR = '/private/var/root/alwaysconnect-vm-tests'.freeze
  ROOT_SCRIPT = File.join(ROOT_DIR, 'faults.rb').freeze
  LOG = '/Volumes/My Shared Files/output/faults.jsonl'.freeze
  MARKER = "alwaysconnect-test-guest\n".freeze
  GUEST_USER = 'vmtest'.freeze
  PROBE = 'https://example.org/'.freeze
  ROUTE = '/sbin/route'.freeze
  IFCONFIG = '/sbin/ifconfig'.freeze
  IPCONFIG = '/usr/sbin/ipconfig'.freeze
  PF = '/sbin/pfctl'.freeze
  PF_CONF = '/etc/pf.conf'.freeze
  DNS = '/usr/sbin/networksetup'.freeze
  DNCTL = '/usr/sbin/dnctl'.freeze
  SYSCTL = '/usr/sbin/sysctl'.freeze
  SLOW_ANCHOR = 'com.apple/990.VMTestFault'.freeze
  BLOCK_UDP_ANCHOR = 'com.apple/991.VMTestBlockUDP'.freeze
  BLOCK_TCP_ANCHOR = 'com.apple/992.VMTestBlockTCP'.freeze
  ROUTER_DEAD_ANCHOR = 'com.apple/150.VMTestRouterDead'.freeze
  UDP_BLOCK_ANCHOR = 'com.apple/150.VMTestBlockUDP'.freeze
  BLACKHOLE_NETS = %w[0.0.0.0/1 128.0.0.0/1].freeze
  FALLBACK_DEADLINE = '/Library/Application Support/AlwaysConnect/network-fallback/pending/deadline.json'.freeze
  HELPER_JOB = 'system/com.alwaysconnect.app.helper'.freeze
  LAUNCHCTL = '/bin/launchctl'.freeze
  TUN_CRASH_TARGET = '192.0.2.55'.freeze
  TUN_CRASH_WINDOW = 25
  TUN_CRASH_HOLD = 34
  TUN_CRASH_INTERVAL = 0.05
  PHYSICAL_FAULTS = %w[link-down no-address blackhole slow dns-servers search-domain router-arp router-lost
                       router-switch second-interface first-router-dead system-proxy observability-gateway
                       ipv6-only mtu-cap dhcp-renew-ip other-vpn system-pac internet-sharing block-udp block-tcp].freeze
  FAULTS = {
    'link-down' => :link_down, 'no-address' => :no_address,
    'blackhole' => :blackhole, 'slow' => :slow,
    'dns-servers' => :dns_servers, 'search-domain' => :search_domain,
    'clock-jump' => :clock_jump, 'timezone' => :timezone, 'sleep-wake' => :sleep_wake, 'lo0-skip' => :lo0_skip,
    'tun-crash' => :tun_crash, 'tun-rebuild' => :tun_rebuild,
    'router-arp' => :router_arp, 'router-lost' => :router_lost, 'router-switch' => :router_switch,
    'second-interface' => :second_interface, 'first-router-dead' => :first_router_dead,
    'system-proxy' => :system_proxy, 'system-pac' => :system_pac,
    'ipv6-only' => :ipv6_only, 'mtu-cap' => :mtu_cap, 'dhcp-renew-ip' => :dhcp_renew_ip,
    'other-vpn' => :other_vpn, 'internet-sharing' => :internet_sharing,
    'block-udp' => :block_udp, 'block-tcp' => :block_tcp, 'disk-full' => :disk_full,
    'observability-swap' => :observability_swap,
    'observability-gateway' => :observability_gateway, 'recovery-residue' => :recovery_residue
  }.freeze

  class Error < StandardError
    attr_reader :status, :observed

    def initialize(status, message, observed = {})
      @status = status
      @observed = observed
      super(message)
    end
  end

  class << self
    def now
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end

    def assert(condition, message)
      raise Error.new('inject-failed', message) unless condition
    end

    def guest_account
      raise Error.new('blocked', 'Faults require a macOS virtual machine') unless RUBY_PLATFORM.include?('darwin')

      present, state = Open3.capture2e(SYSCTL, '-n', 'kern.hv_vmm_present')
      raise Error.new('blocked', 'Virtualization check refused this machine') unless state.success? && present.strip == '1'

      account = Etc.getpwnam(GUEST_USER)
      uid = Process.euid
      if uid.zero?
        raise Error.new('blocked', 'Root requires the invoking vmtest sudo identity') unless
          Process.uid.zero? && ENV['SUDO_UID'] == account.uid.to_s && ENV['SUDO_USER'] == account.name
      else
        raise Error.new('blocked', 'Faults require the dedicated vmtest user') unless Process.uid == uid && uid == account.uid
      end
      raise Error.new('blocked', 'A positive test UID is required') unless account.uid.positive?

      marker = File.join(account.dir, '.alwaysconnect-test-guest')
      File.open(marker, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
        stat = file.stat
        return account if stat.file? && stat.uid == account.uid && stat.nlink == 1 &&
                          (stat.mode & 0o7777) == 0o600 && stat.size == MARKER.bytesize &&
                          file.read(MARKER.bytesize + 1) == MARKER
      end
      raise Error.new('blocked', 'The dedicated test user marker must be a private regular file')
    rescue ArgumentError, SystemCallError
      raise Error.new('blocked', 'The dedicated test user or its private marker could not be verified')
    end

    def trusted_copy!
      assert(Process.euid.zero?, 'The fault worker requires root')
      assert(File.expand_path(__FILE__) == ROOT_SCRIPT, 'The worker must use its root-private copy')
      [ROOT_DIR, ROOT_SCRIPT].each do |path|
        stat = File.lstat(path)
        correct_type = path == ROOT_DIR ? stat.directory? : stat.file? && stat.nlink == 1
        assert(correct_type && stat.uid.zero? && (stat.mode & 0o077).zero?, 'Unsafe root worker path')
      end
    end

    def privileged_args(*args)
      account = guest_account
      assert(!Process.euid.zero? && Process.uid == account.uid, 'Start case methods as vmtest')
      ['/usr/bin/sudo', '-n', '--', '/usr/bin/ruby', ROOT_SCRIPT, *args]
    end

    # Commands always have an absolute executable and no interpolated shell code.
    # The session owns all mutations. A timed-out command is killed and reaped
    # before the session starts rollback, so it cannot mutate after rollback.
    def capture(*args, input: '', limit: 8)
      environment = { 'PATH' => '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL' => 'C', 'TZ' => 'UTC' }
      Open3.popen3(environment, *args, unsetenv_others: true, pgroup: true) do |stdin, out, err, child|
        output = Thread.new { out.read }
        errors = Thread.new { err.read }
        writer = Thread.new do
          stdin.write(input)
        rescue Errno::EPIPE
          nil
        ensure
          stdin.close
        end
        unless child.join(limit)
          begin
            Process.kill('KILL', -child.pid)
          rescue Errno::ESRCH
            # It finished just as the time limit elapsed.
          end
          child.join
          raise Error.new('inject-failed', "#{File.basename(args.first)} exceeded its time limit")
        end
        writer.value
        [output.value, errors.value, child.value.exitstatus]
      end
    end

    def read(*args, **options)
      out, _, status = capture(*args, **options)
      assert(status == 0, "#{File.basename(args.first)} read failed (exit #{status.inspect})")
      out
    end

    def poll(seconds, message)
      finish = now + seconds
      loop do
        result = yield
        return result if result

        left = finish - now
        assert(left.positive?, message)
        sleep([left, 0.15].min)
      end
    end

    def skipped_interfaces
      read(PF, '-s', 'Interfaces', '-v').lines.map do |line|
        words = line.split
        words.first if words.include?('(skip)')
      end.compact.sort
    end

    def interfaces
      read(IFCONFIG, '-l').split
    end

    def require_tun_crash_isolation!
      up = read(IFCONFIG, '-l', '-u').split
      unless up.include?('lo0') && up.all? { |name| name.match?(/\A(?:lo0|utun\d+)\z/) }
        raise Error.new('blocked', 'The TUN crash measurement requires a guest with all uplinks down')
      end
    end

    def tun_crash_route
      out, err, status = capture(ROUTE, '-n', 'get', '-inet', TUN_CRASH_TARGET, limit: 2)
      if [0, 1].include?(status) && out.strip.empty? &&
         err.match?(/not in table|no route to host|route has not been found|network is unreachable/i)
        return { state: 'no-route' }
      end

      destination = out[/^\s*destination:\s*(\S+)\s*$/, 1]
      mask = out[/^\s*mask:\s*(\S+)\s*$/, 1]
      interface = out[/^\s*interface:\s*(\w+)\s*$/, 1]
      flags = out[/^\s*flags:\s*<([A-Z0-9,]+)>\s*$/, 1].to_s.split(',')
      assert(status == 0 && destination && !flags.empty?, 'Could not classify the test IPv4 route lookup')
      exact = destination == TUN_CRASH_TARGET && (flags.include?('HOST') || mask == '255.255.255.255')
      state = if (flags & %w[REJECT BLACKHOLE]).any?
        'reject-or-blackhole'
      elsif exact && flags.include?('UP') && interface&.match?(/\Autun\d+\z/)
        'utun-host'
      else
        assert(interface, 'Selected route has no interface')
        'other-route'
      end
      { state: state, interface: interface, exact_host: exact }
    end

    def tun_crash_helper_pid
      text = read(LAUNCHCTL, 'print', HELPER_JOB, limit: 2)
      text[/^\s+pid = ([1-9]\d*)$/, 1]&.to_i
    end

    def observe_tun_crash(before, previous_pid)
      started = now
      result = { signal: 'SIGKILL', window_seconds: TUN_CRASH_WINDOW,
                 poll_delay_ms: (TUN_CRASH_INTERVAL * 1000).round,
                 pre_signal_route: before, samples: 0, max_route_sample_gap_ms: 0 }
      read(LAUNCHCTL, 'kill', 'SIGKILL', HELPER_JOB, limit: 2)
      accepted = now
      deadline = accepted + TUN_CRASH_WINDOW
      elapsed = ->(time) { ((time - started) * 1000).round(2) }
      result[:signal_command_ms] = elapsed.call(accepted)
      last_sample = accepted
      while now < deadline
        sample_started = now
        route = tun_crash_route
        sample_done = now
        break if sample_done > deadline

        result[:samples] += 1
        result[:max_route_sample_gap_ms] = [result[:max_route_sample_gap_ms],
                                            ((sample_done - last_sample) * 1000).round(2)].max
        last_sample = sample_done
        sample = route.merge(started_ms: elapsed.call(sample_started), completed_ms: elapsed.call(sample_done))
        result[:last_sample] = sample
        if route[:state] != 'utun-host'
          result[:first_non_utun_sample] ||= sample
          result[:last_non_utun_sample] = sample
        end

        pid = tun_crash_helper_pid
        break if now > deadline

        result[:replacement_helper_seen_ms] ||= elapsed.call(now) if pid && pid != previous_pid
        if pid && pid != previous_pid && route[:state] == 'utun-host' &&
           (result[:first_non_utun_sample] || route[:interface] != before[:interface])
          result[:replacement_route_sample] = sample
          break
        end
        remaining = deadline - now
        sleep([TUN_CRASH_INTERVAL, remaining].min) if remaining.positive?
      end
      result[:outcome] = if result[:replacement_route_sample]
        'replacement-observed'
      elsif result[:first_non_utun_sample]
        'window-ended-without-observed-replacement'
      else
        'replacement-unconfirmed-without-observed-route-loss'
      end
      result
    rescue Error => error
      raise Error.new(error.status, error.message, result)
    end

    def inspect_state(kind, uid: nil)
      case kind
      when 'pf-skip'
        { skipped: skipped_interfaces }
      when 'fallback'
        fallback_state
      when 'proxy-runtime'
        proxy_runtime_state
      when 'proxy-route-journal'
        proxy_route_journal_state
      when 'incident-disk'
        directory = '/Library/Application Support/AlwaysConnect/incidents'
        info = File.lstat(directory)
        assert(info.directory? && info.uid.zero? && (info.mode & 0o777) == 0o700, 'The incident directory is not private')
        files = Dir.children(directory).grep(/\A\d{20}-[a-f0-9]{8}\.txt\z/)
        sizes = files.map do |name|
          stat = File.lstat(File.join(directory, name))
          assert(stat.file? && stat.uid.zero? && (stat.mode & 0o777) == 0o600, 'An incident file is not private')
          stat.size
        end
        { files: sizes.size, largest_bytes: sizes.max || 0 }
      when 'tun-crash-ready'
        require_tun_crash_isolation!
        require_recovery!(uid, TUN_CRASH_HOLD)
        { guarded: true }
      else
        raise Error.new('blocked', 'Unknown fault observation')
      end
    end

    def proxy_route_journal_state
      path = '/Library/Application Support/AlwaysConnect/proxy-routes'
      File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
        assert(file.stat.file? && file.stat.uid.zero? && file.stat.size <= 65_536, 'Invalid proxy route journal')
        header, version, *routes = file.read(65_537).lines(chomp: true)
        assert(header&.start_with?('boot ') && version == 'proxy-routes-v2', 'Unknown proxy route journal format')
        interfaces = routes.map do |row|
          match = row.match(/\Atun \S+ (utun\d+) ([1-9]\d*)\z/)
          [match[1], Integer(match[2])] if match
        end.compact
        { routes: routes.size, interfaces: interfaces.uniq }
      end
    end

    def proxy_runtime_state
      anchor = 'com.apple/301.AlwaysConnectProxy'
      sockets = read('/usr/sbin/netstat', '-an', '-f', 'inet')
      routes = read('/usr/sbin/netstat', '-rn', '-f', 'inet')
      filter = read(PF, '-a', anchor, '-s', 'rules')
      nat = read(PF, '-a', anchor, '-s', 'nat')
      proxy_runtime_evidence(sockets, routes, filter, nat)
    end

    def proxy_runtime_evidence(sockets, routes, filter, nat)
      loopback_dns = sockets.lines.map(&:split).select do |row|
        row[3].to_s.match?(/\A(?:127(?:\.\d{1,3}){3}|0\.0\.0\.0|\*)\.53\z/)
      end
      pool = IPAddr.new('198.19.128.0/17')
      synthetic_routes = routes.lines.map { |line| line.split.first.to_s }.select do |destination|
        next false unless destination.match?(/\A198\.19\.\d{1,3}(?:\.\d{1,3})?(?:\/\d{1,2})?\z/)

        address, prefix = destination.split('/', 2)
        address += '.0' if address.count('.') == 2
        (prefix.nil? || prefix.to_i >= 17) && pool.include?(IPAddr.new(address))
      end
      { dns_tcp: loopback_dns.count { |row| row[0] == 'tcp4' && row[5] == 'LISTEN' },
        dns_udp: loopback_dns.count { |row| row[0] == 'udp4' },
        filter_rules: filter.lines.count { |line| !line.strip.empty? },
        nat_rules: nat.lines.count { |line| !line.strip.empty? }, synthetic_routes: synthetic_routes }
    end

    def fallback_state
      predicate = 'process == "logger" AND eventMessage CONTAINS "deadline reached, HTTPS"'
      messages = read('/usr/bin/log', 'show', '--style', 'compact', '--last', '5m',
                      '--predicate', predicate, limit: 12)
      { deadline: fallback_record&.fetch('deadline'),
        online: messages.scan(/deadline reached, HTTPS reachable/).size,
        offline: messages.scan(/deadline reached, HTTPS unavailable; restoring network/).size }
    end

    def fallback_record
      File.open(FALLBACK_DEADLINE, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |record|
        stat = record.stat
        assert(stat.file? && stat.uid.zero? && (stat.mode & 0o7777) == 0o600 && stat.size.between?(1, 512),
               'The guest recovery registration is not a private system record')
        JSON.parse(record.read(513))
      end
    rescue Errno::ENOENT
      # The fallback may clear the record while an observer is reading it.
      nil
    end

    def require_recovery!(uid, hold)
      record = fallback_record
      boot = read(SYSCTL, '-n', 'kern.bootsessionuuid').strip
      assert(record && !boot.empty? && record.fetch('boot') == boot && record.fetch('uid') == uid &&
             record.fetch('deadline') > Time.now.to_i + hold + 30,
             'Network fault requires the current guest alwaysconnect run recovery registration')
    end

    def inspect_guest(kind)
      out, _, code = capture(*privileged_args('--inspect', kind), limit: 20)
      response = parse_response(out)
      raise Error.new('blocked', 'Guest fault observer is unavailable') unless code == 0
      response.fetch('observed')
    end

    def parse_response(line)
      reply = JSON.parse(line.to_s)
      unless reply.fetch('status') == 'ok'
        raise Error.new(reply.fetch('status'), reply.fetch('detail'), reply.fetch('observed', {}))
      end
      reply
    rescue JSON::ParserError, KeyError
      raise Error.new('blocked', 'No structured reply from the guest fault worker')
    end

    def receive(pipe, seconds)
      unless IO.select([pipe], nil, nil, seconds)
        raise Error.new('blocked', 'Guest fault worker did not reply within its time limit')
      end
      parse_response(pipe.gets)
    end

    # Open the append-only descriptor with the test account's permissions,
    # then transfer only that descriptor back to the privileged worker.
    def open_log(account)
      reader, writer = UNIXSocket.pair
      pid = fork do
        reader.close
        begin
          Process.initgroups(account.name, account.gid)
          Process::GID.change_privilege(account.gid)
          Process::UID.change_privilege(account.uid)
          flags = File::WRONLY | File::APPEND | File::CREAT | File::NOFOLLOW | File::NONBLOCK
          File.open(LOG, flags, 0o600) do |log|
            stat = log.stat
            exit! 1 unless stat.file? && stat.uid == account.uid && stat.nlink == 1 &&
                           (stat.mode & 0o7777) == 0o600
            writer.send_io(log)
          end
        rescue SystemCallError, IOError
          exit! 1
        end
        exit! 0
      end
      writer.close
      log = reader.recv_io
      log.close_on_exec = true
      log
    rescue SystemCallError, IOError
      raise Error.new('blocked', 'The private faults.jsonl could not be opened on the guest output share')
    ensure
      reader&.close
      writer&.close unless writer&.closed?
      Process.wait(pid) if pid
    end

    def reply(pipe, status: 'ok', **data)
      pipe.write(JSON.generate(data.merge(status: status)) << "\n")
      pipe.flush
    rescue Errno::EPIPE, IOError
      # The detached deadline does not depend on the runner still listening.
    end

    def worker_main(args)
      account = guest_account
      trusted_copy!
      action, name, duration, *parameters = args
      if action == '--inspect' && duration.nil?
        reply($stdout, observed: inspect_state(name, uid: account.uid))
        return 0
      end
      assert(action == '--worker' && FAULTS.key?(name), 'Unknown fault operation')
      hold = Integer(duration.to_s, 10)
      assert(hold.between?(1, 330), 'Fault window must be 1–330 seconds')
      log = open_log(account)
      resource = case name
                 when 'link-down', 'no-address', 'blackhole', 'slow', 'lo0-skip', 'router-arp', 'router-lost', 'router-switch',
                      'second-interface', 'observability-gateway', 'ipv6-only', 'dhcp-renew-ip', 'other-vpn',
                      'internet-sharing' then 'network-path'
                 when 'dns-servers', 'search-domain' then 'resolver'
                 else name
                 end
      flags = File::RDWR | File::CREAT | File::NOFOLLOW | File::NONBLOCK
      lock = File.open(File.join(ROOT_DIR, "#{resource}.lock"), flags, 0o600)
      raise Error.new('blocked', 'Another fault owns the same guest resource') unless lock.flock(File::LOCK_EX | File::LOCK_NB)

      # The fork leaves the guarded command's process group before preflight.
      # The detached session arms its monotonic deadline before any mutation.
      # Keep its control pipes until cleanup so the caller can cancel early.
      pid = fork do
        begin
          Process.setsid
          Signal.trap('HUP', 'IGNORE')
          Session.new(name, hold, parameters, log, account.uid).run($stdin, $stdout)
        rescue StandardError => error
          reply($stdout, status: 'inject-failed', detail: "Detached fault session failed (#{error.class})")
        ensure
          exit! 0
        end
      end
      # Close the foreground process's copies, including sudo's stderr pipe.
      # The detached process inherits the resource lock until restoration.
      Process.detach(pid)
      0
    rescue Error => error
      reply($stdout, status: error.status, detail: error.message, observed: error.observed)
      2
    rescue ArgumentError, EncodingError, SystemCallError => error
      reply($stdout, status: 'blocked', detail: "Guest worker setup failed (#{error.class})")
      2
    ensure
      log&.close
      lock&.close
    end

    # Start a live fault and return its Lease. Always call lease.close (or use
    # with_fault) so the worker rolls back and pipes are reaped.
    def start_fault(name, seconds:, parameters: [])
      args = privileged_args('--worker', name, seconds.to_s, *parameters.map(&:to_s))
      control, output, errors, worker = Open3.popen3(*args)
      drain = Thread.new do
        errors.read
      rescue IOError
        nil
      end
      lease = Lease.new(control, output, seconds, errors: errors, drain: drain, worker: worker)
      lease.applied = receive(output, 45).fetch('observed')
      lease
    rescue StandardError
      lease&.close
      raise
    end

    # The block observes the live fault. Close normally to roll back now, or
    # let the independent deadline expire by calling lease.wait. Either way
    # the acknowledgement contains restoration readback.
    def with_fault(name, seconds:, parameters: [])
      lease = start_fault(name, seconds: seconds, parameters: parameters)
      begin
        yield lease
      ensure
        lease.close
      end
    end
  end

  class Lease
    attr_accessor :applied

    def initialize(control, output, seconds, errors: nil, drain: nil, worker: nil)
      @control = control
      @output = output
      @seconds = seconds
      @errors = errors
      @drain = drain
      @worker = worker
    end

    def cancel
      @control.write('R')
      @control.flush
    rescue Errno::EPIPE, IOError
      nil
    end

    def restore
      return @restored if @restored
      raise @failure if @failure

      cancel
      wait(50)
    end

    def wait(timeout = @seconds + 50)
      raise @failure if @failure

      @restored ||= VMFaults.receive(@output, timeout).fetch('observed')
    rescue Error => failure
      @failure = failure
      raise
    end

    def close
      return if @closed

      @closed = true
      if applied
        restore
      else
        cancel
      end
    ensure
      [@control, @output, @errors].compact.each { |io| io.close unless io.closed? }
      @drain&.join(1)
      @worker&.value
    end
  end

  class Session
    def initialize(name, hold, parameters, log, uid)
      @name = name
      @hold = hold
      @parameters = parameters
      @log = log
      @uid = uid
      @id = SecureRandom.hex(6)
      @undo = []
      @checks = []
      @started = VMFaults.now
    end

    def event(step, outcome, observed = {})
      @log.syswrite(JSON.generate(timestamp: Time.now.utc.iso8601(3),
                                  elapsed_ms: ((VMFaults.now - @started) * 1000).round,
                                  injection: @name, id: @id, step: step, status: outcome,
                                  observed: observed) << "\n")
    end

    def run(control, output)
      $stderr.reopen(File::NULL, 'w')
      @control = control
      observed = nil
      phase = 'preflight'
      error = nil
      trigger = 'error'
      begin
        event(phase, 'started')
        prepare
        send(FAULTS.fetch(@name))
        phase = 'self-check'
        observed = @observe.call
        verify(VMFaults.now < @deadline, 'The fault window expired before its self-check completed')
        event(phase, 'ok', observed)
        VMFaults.reply(output, observed: observed.merge(fault_id: @id))
        trigger = await_rollback(control)
      rescue StandardError => failure
        error = failure
        log_failure(phase == 'preflight' && @deadline ? 'apply' : phase, failure)
      ensure
        restored = rollback(trigger)
        if restored
          if error
            report_error(output, error, observed, 'inject-failed')
          else
            VMFaults.reply(output, observed: restored.merge(fault_id: @id, trigger: trigger))
          end
        else
          report_error(output, error, observed, 'fail', 'Guest fault rollback could not be verified')
        end
      end
    end

    private

    def prepare
      case @name
      when 'slow', 'block-tcp'
        verify(@parameters.length == 2, "#{@name} requires two arguments")
      when 'block-udp'
        verify(@parameters.empty? || @parameters.length == 2, 'block-udp requires either 0 or 2 arguments')
      when 'dns-servers', 'search-domain', 'clock-jump', 'first-router-dead', 'system-proxy',
           'mtu-cap', 'system-pac', 'timezone'
        verify(@parameters.length == 1, "#{@name} requires one argument")
      when 'disk-full'
        verify(@parameters.length <= 1, 'disk-full accepts at most one size argument')
      when 'sleep-wake'
        verify(@parameters.length <= 3, 'sleep-wake accepts at most mode, cycles and step_seconds')
      when 'second-interface'
        verify(@parameters.length <= 3, 'second-interface accepts at most mode, dns and rank')
      when 'dhcp-renew-ip'
        verify(@parameters.length <= 1, 'dhcp-renew-ip accepts at most one host offset')
      else
        verify(@parameters.empty?, "#{@name} does not accept arguments")
      end
      return unless PHYSICAL_FAULTS.include?(@name)

      @interface, @gateway = physical_route
      verify(@interface&.match?(/\Aen\d+\z/) && @gateway && IPAddr.new(@gateway).ipv4?,
             'The guest must start with a physical IPv4 default route')
      verify(interface_up?, 'The default guest interface is down')
      @address = interface_address
      verify(@address && IPAddr.new(@address).ipv4?, 'The default guest interface has no IPv4 address')
      if %w[link-down no-address ipv6-only dhcp-renew-ip].include?(@name)
        packet = read(IPCONFIG, 'getpacket', @interface)
        verify(packet.match?(/\bdhcp_message_type\b/), 'The default guest interface must use DHCP')
      end
    end

    def await_rollback(control)
      remaining = @deadline - VMFaults.now
      return 'deadline' unless remaining.positive?

      if IO.select([control], nil, nil, remaining)
        return 'requested' if control.read_nonblock(1, exception: false) == 'R'
        # A failed runner or SSH disconnection leaves the deadline in force.
        remaining = @deadline - VMFaults.now
        sleep(remaining) if remaining.positive?
      end
      'deadline'
    end

    def detail(error)
      error.is_a?(Error) ? error.message : "Fault operation failed (#{error.class})"
    end

    def log_failure(step, error)
      observed = error.is_a?(Error) ? error.observed : {}
      event(step, 'error', observed.merge(detail: detail(error)))
    rescue IOError, SystemCallError
      # Losing the output share must not prevent any undo action.
    end

    def report_error(output, error, observed, status, message = nil)
      error_observed = error.is_a?(Error) ? error.observed : {}
      evidence = (observed || {}).merge(error_observed, fault_id: @id)
      VMFaults.reply(output, status: status, detail: message || detail(error), observed: evidence)
    end

    def rollback(trigger)
      @rolling_back = true
      result = {}
      good = true
      if @undo.empty?
        event('rollback', 'unneeded', trigger: trigger)
        return result
      end
      @undo.reverse_each do |step, action|
        begin
          action.call
        rescue StandardError => error
          good = false
          log_failure("undo:#{step}", error)
        end
      end
      @checks.each do |check|
        begin
          result.merge!(check.call)
        rescue StandardError => error
          good = false
          log_failure('rollback-check', error)
        end
      end
      event('rollback', good ? 'ok' : 'error', result.merge(trigger: trigger))
      good ? result : nil
    rescue IOError, SystemCallError
      nil
    end

    def verify(condition, message)
      VMFaults.assert(condition, message)
    end

    def read(*args, **options)
      out, _, status = capture(*args, **options)
      verify(status == 0, "#{File.basename(args.first)} read failed (exit #{status.inspect})")
      out
    end

    def capture(*args, limit: 8, **options)
      if @deadline && !@rolling_back
        remaining = @deadline - VMFaults.now
        verify(remaining.positive?, 'The fault window expired')
        limit = [limit, remaining].min
      end
      VMFaults.capture(*args, limit: limit, **options)
    end

    def capture_step(step, *args, **options)
      result = capture(*args, **options)
      event(step, result.last == 0 ? 'ok' : 'error', exit: result.last)
      result
    end

    def execute(step, *args, **options)
      result = capture_step(step, *args, **options)
      verify(result.last == 0, "#{step} exited #{result.last.inspect}")
      result
    end

    def change(step, undo, *args, **options)
      arm
      @undo << [step, undo]
      execute("apply:#{step}", *args, **options)
    end

    def arm
      return if @deadline

      verify(!IO.select([@control], nil, nil, 0), 'The fault controller closed or cancelled before mutation')
      VMFaults.require_recovery!(@uid, @hold) if PHYSICAL_FAULTS.include?(@name)
      event('preflight', 'ok')
      @deadline = VMFaults.now + @hold
      event('rollback-armed', 'ok', timeout_seconds: @hold)
    end

    def default_route
      out, _, code = capture(ROUTE, '-n', 'get', 'default')
      verify([0, 1].include?(code), 'Cannot read the default route')
      return [] if code != 0

      [out[/^\s*interface:\s*(\S+)/, 1], out[/^\s*gateway:\s*(\S+)/, 1]]
    end

    # A connected VPN owns the default route, so the physical one is read from
    # the network service of the Ethernet card, which the tunnel leaves alone.
    def physical_route
      interface, gateway = default_route
      return [interface, gateway] unless interface&.start_with?('utun')

      _, *route = ethernet_service
      route
    end

    # [settings key, interface, router] of the Ethernet service with a router.
    def ethernet_service
      scutil = '/usr/sbin/scutil'
      # `ipconfig set` replaces the service's UUID with a name of its own.
      keys = read(scutil, input: "list State:/Network/Service/[^/]+/IPv4\n")
             .scan(%r{State:/Network/Service/[^/\s]+/IPv4})
      keys.each do |key|
        settings = read(scutil, input: "show #{key}\n")
        interface = settings[/InterfaceName : (en\d+)/, 1]
        router = settings[/Router : (\S+)/, 1]
        return [key, interface, router] if interface && router
      end
      []
    end

    def interface_up?
      header = read(IFCONFIG, @interface).lines.first.to_s
      flags = header[/flags=\w+<([^>]+)>/, 1]
      verify(flags, 'Cannot read guest interface flags')
      flags.split(',').include?('UP')
    end

    def interface_address
      out, _, code = capture(IPCONFIG, 'getifaddr', @interface)
      verify([0, 1].include?(code), 'Cannot read the guest interface address')
      address = out.strip
      verify(code == 0 || address.empty?, 'Interface returned conflicting address status')
      address.empty? ? nil : address
    end

    def physical_restored
      found = nil
      VMFaults.poll(30, 'The guest default route or DHCP address did not recover') do
        found = { interface_up: interface_up?, same_default_route: physical_route == [@interface, @gateway],
                  ipv4_present: !interface_address.nil? }
        found.values.all?
      end
      found
    rescue Error => error
      raise Error.new(error.status, error.message, found.to_h)
    end

    def link_down
      active = -> { read(IFCONFIG, '-l', '-u').split.grep(/\Aen[0-9]+\z/) }
      interfaces = active.call
      verify(interfaces.include?(@interface), 'The original physical interface is no longer up')
      @checks << lambda do
        restore_dhcp
        execute('undo:ipconfig-waitall', IPCONFIG, 'waitall', limit: 30)
        restored = physical_restored
        verify((interfaces - active.call).empty?, 'A previously active physical interface stayed down')
        restored.merge(physical_interfaces_restored: interfaces.size)
      end
      # Drop alternate paths before the original default interface. Each
      # undo is registered before mutation, including on partial failures.
      interfaces.sort_by { |interface| interface == @interface ? 1 : 0 }.each do |interface|
        up = -> { execute('undo:interface-up', IFCONFIG, interface, 'up') }
        change('interface-down', up, IFCONFIG, interface, 'down')
      end
      @observe = lambda do
        observed = {}
        VMFaults.poll(3, 'Could not verify the physical path was down') do
          up = interface_up?
          uplinks = active.call
          # A route lookup can return success with no interface when the
          # last uplink disappears. Inspect all IPv4 defaults in the table.
          rows = read('/usr/sbin/netstat', '-rn', '-f', 'inet').lines.map(&:split)
          verify(rows.any? { |row| row.first(4) == %w[Destination Gateway Flags Netif] },
                 'Cannot read the guest IPv4 route table')
          defaults = rows.select { |row| row.first == 'default' }.map do |_, _, flags, device|
            verify(flags.to_s.match?(/\A[A-Za-z]+\z/) && device.to_s.match?(/\A\w+\z/),
                   'Cannot identify a guest default route')
            tunnel_or_local = device.match?(/\A(?:lo0|utun[0-9]+)\z/)
            down_link = device.match?(/\Aen[0-9]+\z/) && !uplinks.include?(device)
            usable = flags.include?('U') && !flags.match?(/[RB]/) && !tunnel_or_local && !down_link
            { interface: device, flags: flags, usable_physical_path: usable }
          end
          physical_default = defaults.any? { |route| route[:usable_physical_path] }
          observed = { interface_up: up, defaults: defaults, default_route_present: !defaults.empty?,
                       physical_default_present: physical_default, physical_uplink_up: !uplinks.empty? }
          !up && uplinks.empty? && !physical_default
        end
        observed
      rescue Error => error
        raise Error.new(error.status, error.message, observed.merge(error.observed))
      end
    end

    def restore_dhcp
      execute('undo:dhcp', IPCONFIG, 'set', @interface, 'DHCP')
    end

    def no_address
      @checks << -> { physical_restored }
      change('remove-address', -> { restore_dhcp }, IPCONFIG, 'set', @interface, 'NONE')
      @observe = lambda do
        VMFaults.poll(3, 'The interface still has an IPv4 address') { interface_address.nil? }
        { ipv4_present: false }
      end
    end

    def guest_subnet
      mask = read(IFCONFIG, @interface)[/\binet #{Regexp.escape(@address)} netmask (0x[0-9a-f]+)\b/i, 1]
      verify(mask, 'The guest IPv4 subnet is unreadable')
      netmask = IPAddr.new(Integer(mask, 16), Socket::AF_INET).to_s
      subnet = IPAddr.new(@address).mask(netmask)
      verify(subnet.private? && subnet.include?(@gateway), 'Expected an isolated guest NAT subnet')
      subnet
    end

    # An address in the guest's own subnet that nobody answers ARP for.
    def unanswered_router
      subnet = guest_subnet
      recorded = read('/usr/sbin/arp', '-an')
      # gvproxy answers ARP for its own host mapping (the top address of the
      # user-mode subnet), so an address is only "unused" once it stays
      # unanswered: ping it once and require the ARP entry to stay incomplete.
      peer = (1..8).lazy.map do |offset|
        host = IPAddr.new(subnet.to_range.last.to_i - offset, Socket::AF_INET).to_s
        next if !subnet.include?(IPAddr.new(host)) || [@address, @gateway].include?(host) || recorded.include?("(#{host})")
        capture('/sbin/ping', '-n', '-c', '1', '-W', '500', host, limit: 3)
        entry, = capture('/usr/sbin/arp', '-n', host, limit: 3)
        answered = entry.match?(/ at (?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}\b/i)
        capture('/usr/sbin/arp', '-d', host, limit: 3) unless answered
        host unless answered
      end.reject(&:nil?).first
      verify(peer, 'No unanswered address in the guest NAT subnet')
      peer
    end

    def router_arp
      peer = unanswered_router
      @checks << -> { physical_restored }
      restore = -> { execute('undo:restore-default-gateway', ROUTE, '-n', 'change', 'default', @gateway) }
      change('replace-default-gateway', restore, ROUTE, '-n', 'change', 'default', peer)
      @observe = lambda do
        verify(default_route == [@interface, peer], 'The guest did not select the unused router')
        { router_replaced: true }
      end
    end

    # The network settings name a router that never answers, as on an office
    # network whose router is gone. router_arp changes the routing table only:
    # the service reads its router from the settings and rightly sees no loss.
    # Changing just that field keeps the address; a manual address drops it
    # for some 15 s and does not always bring a default route back.
    def router_lost
      configure_router(unanswered_router, 'The guest did not adopt the unanswered router', configured_router_unanswered: true)
    end

    # Another network, as far as the guest can tell: its settings name a
    # different router that works (usernet.SECOND_ROUTER). The address above it
    # is the staged VPN gateway, which no network has for a router.
    def router_switch
      peer = IPAddr.new(guest_subnet.to_range.last.to_i - 2, Socket::AF_INET).to_s
      verify(peer != @gateway, 'The guest already uses the second router')
      capture('/sbin/ping', '-n', '-c', '1', '-W', '500', peer, limit: 3)
      entry, = capture('/usr/sbin/arp', '-n', peer, limit: 3)
      verify(entry.match?(/ at (?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}\b/i), 'The second router did not answer')
      configure_router(peer, 'The guest did not adopt the second router', router: peer, previous_router: @gateway)
    end

    def configure_router(peer, refusal, evidence)
      scutil = '/usr/sbin/scutil'
      key, interface, = ethernet_service
      verify(key && interface == @interface, 'The Ethernet card has no network service with a router')
      set_router = ->(router) { "get #{key}\nd.add Router #{router}\nset #{key}\n" }
      configured = -> { capture(scutil, input: "show #{key}\n").first[/Router : (\S+)/, 1] }
      verify(configured.call == @gateway, 'The configured router differs from the default route')
      @checks << lambda do
        verify(configured.call == @gateway, 'The configured router did not come back')
        physical_restored
      end
      restore = -> { execute('undo:configured-router', scutil, input: set_router.call(@gateway)) }
      change('configured-router', restore, scutil, input: set_router.call(peer))
      @observe = lambda do
        # A connected VPN keeps the default route, so read the settings then.
        VMFaults.poll(10, refusal) { configured.call == peer && physical_route == [@interface, peer] }
        evidence
      end
    end

    # Two physical interfaces in the guest, either behind the same router
    # (`same`, default) or on a separate /25 subnet and gvproxy's second router
    # (`other-router`, 192.168.127.253). Optional parameters:
    #   [mode=same|other-router, dns=<ipv4 or auto>, rank=primary|secondary]
    def second_interface
      mode = @parameters[0] || 'same'
      verify(%w[same other-router hotspot].include?(mode), 'second-interface mode must be same, other-router or hotspot')
      custom_dns = @parameters[1]
      custom_dns = nil if custom_dns.nil? || custom_dns.empty? || custom_dns == 'auto'
      rank = @parameters[2] || 'primary'
      verify(%w[primary secondary].include?(rank), 'second-interface rank must be primary or secondary')

      mask_hex = read(IFCONFIG, @interface)[/\binet #{Regexp.escape(@address)} netmask (0x[0-9a-f]+)\b/i, 1]
      verify(mask_hex, 'The guest IPv4 netmask is unreadable')
      mask_int = Integer(mask_hex, 16)
      netmask = IPAddr.new(mask_int, Socket::AF_INET).to_s
      subnet = IPAddr.new(@address).mask(netmask)
      verify(subnet.private? && subnet.include?(@gateway), 'Expected an isolated guest NAT subnet')

      existing = VMFaults.interfaces
      bridge = (1..9).map { |n| "bridge#{n}" }.find { |name| !existing.include?(name) }
      verify(bridge, 'No unused bridge interface is available')

      recorded = read('/usr/sbin/arp', '-an')
      if mode == 'other-router' || mode == 'hotspot'
        target_router = IPAddr.new(subnet.to_range.last.to_i - 2, Socket::AF_INET).to_s
        verify(target_router != @gateway, 'The guest already uses the second router')
        capture('/sbin/ping', '-n', '-c', '1', '-W', '500', target_router, limit: 3)
        entry, = capture('/usr/sbin/arp', '-n', target_router, limit: 3)
        verify(entry.match?(/ at (?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}\b/i), 'The second router did not answer ARP')
        if mode == 'hotspot'
          # Narrow /28 subnet like phone personal hotspots (e.g. 172.20.10.0/28):
          # router (.253) also acts as the sole DNS server for the hotspot card.
          bridge_netmask = '255.255.255.240'
          offset_range = 242..250
          custom_dns ||= target_router
        else
          # Upper /25 of the /24 userspace network: includes 192.168.127.253
          # (second router) and .254 (staged gateway) while excluding .1 (en0's router).
          bridge_netmask = '255.255.255.128'
          offset_range = 200..245
        end
      else
        target_router = @gateway
        bridge_netmask = netmask
        offset_range = 10..50
      end
      peer = offset_range.lazy.map do |offset|
        host = IPAddr.new(subnet.to_range.first.to_i + offset, Socket::AF_INET).to_s
        next if !subnet.include?(IPAddr.new(host)) || [@address, @gateway, target_router].include?(host) ||
                recorded.include?("(#{host})")
        host
      end.reject(&:nil?).first
      verify(peer, 'No unused address in the guest subnet for the second interface')

      scutil = '/usr/sbin/scutil'
      en_key, en_if, en_router = ethernet_service
      verify(en_key && en_if == @interface && en_router == @gateway,
             'The Ethernet card has no network service with the expected router')
      en_service_id = en_key[%r{State:/Network/Service/([^/]+)/IPv4}, 1]
      en_dns = %w[Setup State].lazy.map do |scope|
        text = capture(scutil, input: "show #{scope}:/Network/Service/#{en_service_id}/DNS\n").first
        text.scan(/^\s*\d+\s*:\s*(\d+(?:\.\d+){3})\s*$/).flatten
      end.find(&:any?) || [@gateway]
      if custom_dns
        parsed_dns = IPAddr.new(custom_dns)
        fixtures = %w[192.0.2.0/24 198.51.100.0/24 203.0.113.0/24 127.0.0.0/8].map { |net| IPAddr.new(net) }
        verify(custom_dns == parsed_dns.to_s &&
               (fixtures.any? { |net| net.include?(parsed_dns) } || [@address, @gateway, target_router].include?(custom_dns)),
               'second-interface DNS must be a canonical fixture, guest or router IPv4')
        bridge_dns = [custom_dns]
      else
        # Putting en0's own IP (@address) as bridge1's DNS breaks IP_BOUND_IF=bridge1
        # upstream queries (macOS scoped routing will not deliver to en0's local
        # address, and in other-router mode triggers DHCP DECLINE on en0). Fall back
        # to target_router, which serves upstream DNS on the gvproxy userspace net.
        bridge_dns = en_dns.reject { |ip| ip == @address }
        bridge_dns = [target_router] if bridge_dns.empty?
      end
      # If custom_dns is a /32 alias on @interface (e.g. PRX-26's 192.0.2.54),
      # move the alias onto the bridge for the duration of the fault: the
      # product's DNS forwarder binds upstream sockets with IP_BOUND_IF=bridge,
      # and macOS scoped routing will not deliver an IP_BOUND_IF=bridge packet
      # to a local alias that still sits on en0.
      move_dns_alias = !custom_dns.nil? && custom_dns != @address &&
                       read(IFCONFIG, @interface).match?(/^\s*inet #{Regexp.escape(custom_dns)}\s/)

      route_if = lambda do |target|
        out, _, code = capture(ROUTE, '-n', 'get', '-inet', target)
        code == 0 ? out[/^\s*interface:\s*(\S+)/, 1] : nil
      end
      verify(route_if.call(@gateway) == @interface, 'The router route did not start on the original interface')
      probe_host = PROBE.sub(%r{\Ahttps?://([^/:]+).*}, '\1')
      probe_resolve = if default_route.first&.start_with?('utun')
                        []
                      else
                        probe_ip_out, _, probe_ip_code = https_probe
                        (probe_ip_code == 0 && probe_ip_out.strip.match?(/\A\d+(?:\.\d+){3}\z/)) ?
                          ['--resolve', "#{probe_host}:443:#{probe_ip_out.strip}"] : []
                      end

      service_id = "alwaysconnect-vm-#{bridge}"
      ipv4_key = "State:/Network/Service/#{service_id}/IPv4"
      dns_key = "State:/Network/Service/#{service_id}/DNS"
      global_setup_key = 'Setup:/Network/Global/IPv4'
      old_order = capture(scutil, input: "show #{global_setup_key}\n").first
                  .scan(/^\s*\d+\s*:\s*(\S+)\s*$/).flatten
      verify(old_order.any?, 'Could not read Setup:/Network/Global/IPv4 ServiceOrder')

      @checks << lambda do
        verify(!VMFaults.interfaces.include?(bridge), 'The second interface survived rollback')
        remaining = capture(scutil, input: "show #{ipv4_key}\n").first
        verify(remaining.include?('No such key'), 'The second interface dynamic store key survived rollback')
        current_order = capture(scutil, input: "show #{global_setup_key}\n").first
                        .scan(/^\s*\d+\s*:\s*(\S+)\s*$/).flatten
        verify(!current_order.include?(service_id), 'The second interface remained in ServiceOrder after rollback')
        if move_dns_alias
          verify(read(IFCONFIG, @interface).match?(/^\s*inet #{Regexp.escape(custom_dns)}\s/),
                 "The DNS alias #{custom_dns} did not return to #{@interface}")
        end
        VMFaults.poll(15, 'The router route did not return to the original interface') do
          route_if.call(@gateway) == @interface
        end
        # Refresh en0's ARP/link state with gvproxy after leaving the bridge so
        # host-to-guest SSH forwarding does not stall on cases that send no
        # further en0 traffic after rollback (e.g. PRX-27).
        capture('/sbin/ping', '-n', '-c', '1', '-W', '1000', '-S', @address, @gateway, limit: 4)
        restored = physical_restored
        restored.merge(second_interface_removed: true, router_interface: @interface)
      end

      destroy_bridge = lambda do
        execute('undo:destroy-bridge', IFCONFIG, bridge, 'destroy') if VMFaults.interfaces.include?(bridge)
      end
      change('create-bridge', destroy_bridge, IFCONFIG, bridge, 'create')

      remove_member = lambda do
        capture_step('undo:remove-bridge-member', IFCONFIG, bridge, 'deletem', @interface) if VMFaults.interfaces.include?(bridge)
      end
      change('add-bridge-member', remove_member, IFCONFIG, bridge, 'addm', @interface)

      down_bridge = lambda do
        capture_step('undo:down-bridge', IFCONFIG, bridge, 'down') if VMFaults.interfaces.include?(bridge)
      end
      change('configure-bridge-ip', down_bridge, IFCONFIG, bridge, 'inet', peer, 'netmask', bridge_netmask, 'up')

      if move_dns_alias
        restore_en_alias = lambda do
          execute('undo:restore-dns-alias-on-original', IFCONFIG, @interface, 'alias', custom_dns, 'netmask', '255.255.255.255')
        end
        change('remove-dns-alias-from-original', restore_en_alias, IFCONFIG, @interface, '-alias', custom_dns)

        remove_bridge_alias = lambda do
          if VMFaults.interfaces.include?(bridge)
            capture_step('undo:remove-dns-alias-from-bridge', IFCONFIG, bridge, '-alias', custom_dns)
          end
        end
        change('add-dns-alias-to-bridge', remove_bridge_alias,
               IFCONFIG, bridge, 'alias', custom_dns, 'netmask', '255.255.255.255')
      end

      rank_line = rank == 'primary' ? "d.add PrimaryRank First\n" : ''
      scutil_add = <<~SCUTIL
        open
        d.init
        d.add Addresses * #{peer}
        d.add SubnetMasks * #{bridge_netmask}
        d.add Router #{target_router}
        d.add InterfaceName #{bridge}
        #{rank_line}set #{ipv4_key}
        d.init
        d.add ServerAddresses * #{bridge_dns.join(' ')}
        set #{dns_key}
        close
      SCUTIL
      remove_service = lambda do
        execute('undo:remove-second-service', scutil, input: "open\nremove #{ipv4_key}\nremove #{dns_key}\nclose\n")
      end
      change('register-second-service', remove_service, scutil, input: scutil_add)

      set_order = lambda do |ids|
        "open\nget #{global_setup_key}\nd.add ServiceOrder * #{ids.join(' ')}\nset #{global_setup_key}\nclose\n"
      end
      new_order = rank == 'primary' ? ([service_id] + old_order) : (old_order + [service_id])
      restore_order = -> { execute('undo:restore-service-order', scutil, input: set_order.call(old_order)) }
      change('promote-service-order', restore_order, scutil, input: set_order.call(new_order))

      @observe = lambda do
        expected_router_if = (mode == 'same' && rank == 'secondary') ? @interface : bridge
        VMFaults.poll(10, 'The router route did not settle on the expected interface') do
          route_if.call(target_router) == expected_router_if
        end
        if mode == 'other-router'
          verify(route_if.call(@gateway) == @interface, 'The first router left the original interface')
        end
        if rank == 'primary' && !default_route.first&.start_with?('utun')
          VMFaults.poll(8, 'The direct default route did not move to the second interface') do
            default_route == [bridge, target_router]
          end
        end
        # After an earlier link-down (`ipconfig set en0 DHCP`), promote-service-order
        # can cause configd to replace the ephemeral ipconfig service key with en0's
        # persistent Setup service UUID, so re-read `ethernet_service` instead of
        # querying the stale pre-promotion `en_key`.
        en_after_ip = nil
        en_after_scutil = nil
        VMFaults.poll(8, 'The original interface lost its address or configured router') do
          en_after_ip = interface_address
          _, en_after_if, en_after_scutil = ethernet_service
          en_after_ip == @address && en_after_if == @interface && en_after_scutil == @gateway
        end

        pf_active = !capture(PF, '-a', 'com.apple/300.AlwaysConnect', '-sr').first.strip.empty?
        tunnel_default = default_route.first&.start_with?('utun')
        # Clear any pre-bridge ARP entry on en0 so the probe below forces a
        # fresh ARP request from `peer` on `bridge` — this both proves ARP on
        # `bridge` and seeds gvproxy's neighbor table with `peer -> bridge_mac`
        # before external TCP packets are forwarded.
        capture('/usr/sbin/arp', '-d', target_router, limit: 3) unless pf_active
        bridge_ping = capture('/sbin/ping', '-n', '-c', '1', '-W', '1000', '-S', peer, target_router, limit: 4).last
        bridge_arp_entry, = capture('/usr/sbin/arp', '-n', target_router, limit: 3)
        bridge_arp_resolved = bridge_arp_entry.match?(/ at (?:[0-9a-f]{1,2}:){5}[0-9a-f]{1,2}\b/i)
        bridge_https = nil
        bridge_https_err = nil
        unless pf_active
          if mode == 'same'
            verify(bridge_ping == 0, 'The router did not reply over the second interface')
          else
            # gvproxy's SECOND_ROUTER (192.168.127.253) answers ARP and forwards
            # IP traffic, but does not reply to ICMP echo (same as router-switch).
            verify(bridge_arp_resolved, 'The second router did not answer ARP over the second interface')
          end
          # When a VPN tunnel owns the default route (even with drop protection off),
          # system DNS routes unmatched public names through the tunnel's mock DNS
          # rather than bridge1; L2/L3 connectivity on bridge1 is already verified above.
          unless tunnel_default
            # Allow a brief window for proxy-only DNS forwarder to follow the
            # newly promoted second interface before failing self-check.
            https_deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 12
            loop do
              _, err_text, code = https_probe('--interface', bridge, *probe_resolve)
              bridge_https = code
              bridge_https_err = err_text.strip[0, 160] unless code == 0
              break if code == 0 || Process.clock_gettime(Process::CLOCK_MONOTONIC) >= https_deadline
              sleep 0.5
            end
            verify(bridge_https == 0,
                   "HTTPS did not succeed over the second interface (exit=#{bridge_https}, err=#{bridge_https_err})")
          end
        end
        primary_if = capture(scutil, input: "show State:/Network/Global/IPv4\n").first[/PrimaryInterface : (\S+)/, 1]
        {
          mode: mode,
          rank: rank,
          interface: bridge,
          address: peer,
          netmask: bridge_netmask,
          dns: bridge_dns,
          dns_alias_moved: move_dns_alias,
          original_interface: @interface,
          original_address: en_after_ip,
          original_router: @gateway,
          original_router_interface: route_if.call(@gateway),
          router: target_router,
          router_interface: route_if.call(target_router),
          primary_interface: primary_if,
          pf_active: pf_active,
          bridge_ping_exit: bridge_ping,
          bridge_arp_resolved: bridge_arp_resolved,
          bridge_https_exit: bridge_https
        }
      end
    end

    # Stop the original physical interface from reaching a specific destination
    # (e.g. the staged VPN gateway) while keeping SSH and a second bridge
    # interface working. Uses a dedicated test anchor ahead of the App's anchor.
    def first_router_dead
      target = @parameters.fetch(0)
      parsed = IPAddr.new(target)
      subnet = guest_subnet
      verify(target == parsed.to_s && parsed.ipv4? && subnet.include?(parsed) &&
             ![@address, @gateway].include?(target),
             'first-router-dead requires an isolated gateway IPv4 in the guest subnet')
      rules = -> { read(PF, '-a', ROUTER_DEAD_ANCHOR, '-sr').strip }
      verify(rules.call.empty?, 'The first-router-dead test anchor is already loaded')
      rule = "block drop out quick on #{@interface} inet from #{@address} to #{target}\n"
      read(PF, '-n', '-a', ROUTER_DEAD_ANCHOR, '-f', '-', input: rule)
      arm
      token = nil
      @undo << ['pf-reference', -> { execute('undo:pf-reference', PF, '-X', token) if token }]
      clear = -> { execute('undo:first-router-dead', PF, '-a', ROUTER_DEAD_ANCHOR, '-f', '-', input: '') }
      change('first-router-dead', clear, PF, '-a', ROUTER_DEAD_ANCHOR, '-f', '-', input: rule)
      out, err, status = capture(PF, '-E')
      token = [out, err].join("\n")[/^\s*Token\s*:\s*(\d+)\s*$/i, 1]
      verify(status.zero? && token, 'Could not acquire a PF reference for first-router-dead')
      @checks << lambda do
        verify(rules.call.empty?, 'first-router-dead rule survived rollback')
        { first_router_restored: true }
      end
      @observe = lambda do
        verify(rules.call.include?("on #{@interface} inet from #{@address} to #{target}"),
               'first-router-dead rule was not loaded')
        { blocked_interface: @interface, blocked_source: @address, blocked_destination: target }
      end
    end

    # Point the guest's system HTTP and HTTPS proxies to an unused loopback port,
    # reproducing stale proxy settings left by another app (DESIGN §135.4).
    def system_proxy
      port = Integer(@parameters.fetch(0), 10)
      verify(port.between?(1024, 65_535), 'system-proxy requires a port between 1024 and 65535')
      service = network_service
      read_proxy = lambda do |kind|
        text = read(DNS, "-get#{kind}", service)
        {
          enabled: text[/^Enabled:\s*(\S+)/, 1] == 'Yes',
          server: text[/^Server:\s*(\S+)/, 1],
          port: text[/^Port:\s*(\d+)/, 1]
        }
      end
      baseline_http = read_proxy.call('webproxy')
      baseline_https = read_proxy.call('securewebproxy')
      verify(!baseline_http[:enabled] && !baseline_https[:enabled],
             'System HTTP/HTTPS proxy must start disabled before injection')
      proxy_state = -> { read('/usr/sbin/scutil', '--proxy') }
      @checks << lambda do
        VMFaults.poll(8, 'System HTTP/HTTPS proxy did not return to disabled') do
          !read_proxy.call('webproxy')[:enabled] && !read_proxy.call('securewebproxy')[:enabled]
        end
        { system_proxy_restored: true }
      end
      off_http = -> { execute('undo:http-proxy-off', DNS, '-setwebproxystate', service, 'off') }
      off_https = -> { execute('undo:https-proxy-off', DNS, '-setsecurewebproxystate', service, 'off') }
      change('set-http-proxy', off_http, DNS, '-setwebproxy', service, '127.0.0.1', port.to_s)
      change('set-https-proxy', off_https, DNS, '-setsecurewebproxy', service, '127.0.0.1', port.to_s)
      execute('apply:http-proxy-on', DNS, '-setwebproxystate', service, 'on')
      execute('apply:https-proxy-on', DNS, '-setsecurewebproxystate', service, 'on')
      @observe = lambda do
        VMFaults.poll(5, 'System proxy settings did not appear in scutil --proxy') do
          text = proxy_state.call
          text.include?('HTTPEnable : 1') && text.include?("HTTPPort : #{port}") &&
            text.include?('HTTPSEnable : 1') && text.include?("HTTPSPort : #{port}")
        end
        { service: service, host: '127.0.0.1', port: port, http_enabled: true, https_enabled: true }
      end
    end

    def observability_gateway
      address = '192.0.2.29'
      loopback = -> { read(IFCONFIG, 'lo0').match?(/\binet #{Regexp.escape(address)}\s/) }
      verify(!loopback.call, 'The document gateway is already attached to loopback')
      undo = -> { execute('undo:remove-gateway-alias', IFCONFIG, 'lo0', '-alias', address) }
      change('attach-fixture-gateway', undo, IFCONFIG, 'lo0', 'alias', address, 'netmask', '255.255.255.255')
      @observe = lambda do
        verify(loopback.call && read(ROUTE, '-n', 'get', address).match?(/interface:\s+lo0\b/),
               'The document gateway route did not stay inside the guest')
        _, error, exit_code = capture('/usr/bin/nc', '-n', '-v', '-z', '-G', '1', address, '443')
        verify(exit_code == 1 && error.include?('Connection refused'), 'The guest gateway did not refuse TCP 443')
        { fixture_gateway_refused: true }
      end
      @checks << lambda do
        verify(!loopback.call, 'The fixture gateway alias remains')
        { fixture_gateway_restored: true }
      end
    end

    def observability_swap
      VMFaults.require_recovery!(@uid, @hold)
      previous = observability_helper_pid
      verify(previous > 1, 'The guest background service is not running')
      support = '/Library/Application Support/AlwaysConnect'
      marker = File.join(support, 'service-update.pending')
      script = File.join(support, 'alwaysconnect-vpnc.sh')
      info = File.lstat(support)
      verify(info.directory? && info.uid.zero? && (info.mode & 0o077).zero?, 'The service directory is not private')
      arm
      flags = File::WRONLY | File::CREAT | File::EXCL | File::NOFOLLOW
      File.open(marker, flags, 0o600) { |file| file.write("\n") }
      @undo << ['remove-update-marker', -> { File.unlink(marker) if File.file?(marker) }]
      reader, writer = IO.pipe
      begin
        stub = Process.spawn(['/usr/bin/ruby', 'openconnect-fixture'], '-e',
                             "trap('TERM', 'IGNORE'); trap('HUP', 'IGNORE'); STDOUT.puts('ready'); STDOUT.flush; sleep 120",
                             '--', "--script='#{script}'", out: writer)
        @undo << ['retire-fixture-process', lambda do
          begin
            Process.kill('KILL', stub)
            Process.wait(stub)
          rescue Errno::ESRCH, Errno::ECHILD
            nil
          end
        end]
        writer.close
        verify(IO.select([reader], nil, nil, 3) && reader.gets&.strip == 'ready', 'The leftover fixture never started')
      ensure
        reader.close unless reader.closed?
        writer.close unless writer.closed?
      end
      @checks << lambda do
        VMFaults.poll(12, 'The replaced service did not stay available') { observability_helper_pid > 1 }
        { service_running: true }
      end
      execute('apply:stop-old-service', LAUNCHCTL, 'kill', 'SIGTERM', HELPER_JOB)
      VMFaults.poll(16, 'The old service did not finish') { observability_helper_pid != previous }
      execute('apply:start-replacement', LAUNCHCTL, 'kickstart', HELPER_JOB)
      @observe = lambda do
        VMFaults.poll(15, 'The service PID did not change') { observability_helper_pid > 1 && observability_helper_pid != previous }
        { service_replaced: true }
      end
    end

    def observability_helper_pid
      output, _, status = capture(LAUNCHCTL, 'print', HELPER_JOB)
      return 0 unless status == 0

      output[/^\s*pid = ([1-9]\d*)$/, 1].to_i
    end

    def blackhole_routes
      rows = read('/usr/sbin/netstat', '-rn', '-f', 'inet').lines.map(&:split)
      rows.select { |row| row.first.to_s.match?(/\A(?:0|128)(?:\.0){0,3}\/1\z/) }
    end

    def https_probe(*parameters)
      capture('/usr/bin/curl', '--disable', '-4', '--noproxy', '*', '--silent', '--show-error',
              '--fail', '--max-time', '5', '--output', File::NULL, '--write-out', '%{remote_ip}',
              *parameters, PROBE)
    end

    def ping(count, wait_ms: 1000)
      out, _, status = capture('/sbin/ping', '-n', '-c', count.to_s, '-W', wait_ms.to_s,
                               @gateway, limit: 9 + wait_ms.fdiv(1000))
      verify([0, 2].include?(status), 'Cannot run the gateway ping')
      received = out[/\b(\d+) packets? received/, 1].to_i
      average = out[/round-trip [^=]+=\s*[\d.]+\/([\d.]+)\//, 1]
      [received, average && Float(average)]
    end

    def blackhole
      verify(blackhole_routes.empty?, 'A covering /1 route already exists')
      peer, _, status = https_probe
      verify(status == 0 && IPAddr.new(peer).ipv4? && ping(1).first == 1, 'Guest HTTPS or gateway baseline failed')
      target = ['--resolve', "example.org:443:#{peer}"]
      @checks << lambda do
        verify(blackhole_routes.empty?, 'A blackhole route was left installed')
        VMFaults.poll(12, 'HTTPS did not recover after removing the blackhole') { https_probe(*target).last == 0 }
        { blackhole_routes: 0, https_exit: 0 }
      end
      BLACKHOLE_NETS.each do |subnet|
        prefix = subnet.split('.').first
        remove = lambda do
          present = blackhole_routes.any? do |row|
            row.first.match?(/\A#{prefix}(?:\.0){0,3}\/1\z/) && row.fetch(2, '').include?('B')
          end
          execute('undo:blackhole-route', ROUTE, '-n', 'delete', '-net', subnet) if present
        end
        change('blackhole-route', remove, ROUTE, '-n', 'add', '-net', subnet, '127.0.0.1', '-blackhole')
      end
      @observe = lambda do
        routes = blackhole_routes
        code = https_probe(*target).last
        replies = ping(1).first
        verify(routes.size == 2 && routes.all? { |row| row.fetch(2, '').include?('B') } &&
               [7, 28, 55, 56].include?(code) && replies == 1, 'Blackhole did not isolate external HTTPS from the gateway')
        { blackhole_routes: routes.size, https_exit: code, gateway_replies: replies }
      end
    end

    # `-s all` ends with a list of counters, and one of them is called dummynet
    # as well. A rule always names its direction.
    def dummynet_rules
      read(PF, '-a', SLOW_ANCHOR, '-s', 'all').lines.grep(/^\s*(?:no )?dummynet (?:in|out)\b/)
    end

    def slow
      delay = Integer(@parameters.fetch(0), 10)
      loss = Float(@parameters.fetch(1))
      verify(delay.between?(1, 10_000) && loss.between?(0.0, 1.0), 'Use a 1–10000 ms delay and a 0–1 loss probability')
      pipes = read(DNCTL, 'list').strip
      rules = dummynet_rules
      unless pipes.empty? && rules.empty?
        raise Error.new('inject-failed', 'Dummynet must have an empty baseline', pipes: pipes[0, 400], rules: rules.first(3))
      end
      packets, average = ping(5)
      verify(packets == 5 && average && average < delay, 'Gateway ping must start below the configured delay')
      @checks << lambda do
        verify(dummynet_rules.empty? && read(DNCTL, 'list').strip.empty?, 'Dummynet state survived rollback')
        count, after = ping(5)
        verify(count == 5 && after && after < delay, 'Gateway latency did not return below the injected delay')
        { gateway_replies: count, average_rtt_ms: after }
      end
      # Push the token release first so the rules and pipe are removed
      # before releasing PF. Never flush global PF rules or states.
      arm
      token = nil
      @undo << ['pf-reference', lambda do
        execute('undo:pf-reference', PF, '-X', token) if token
      end]
      remove_pipe = lambda do
        unless read(DNCTL, 'list').strip.empty?
          execute('undo:dummynet-pipe', DNCTL, 'pipe', 'delete', '1')
        end
      end
      change('dummynet-pipe', remove_pipe, DNCTL, 'pipe', '1', 'config', 'delay', delay.to_s, 'plr', loss.to_s)
      clear = -> { execute('undo:dummynet-anchor', PF, '-a', SLOW_ANCHOR, '-f', '-', input: '') }
      rule = "dummynet out quick on #{@interface} all pipe 1\n"
      change('dummynet-anchor', clear, PF, '-a', SLOW_ANCHOR, '-f', '-', input: rule)
      out, err, status = capture(PF, '-E')
      token = [out, err].join("\n")[/^\s*Token\s*:\s*(\d+)\s*$/i, 1]
      event('apply:pf-reference', status == 0 && token ? 'ok' : 'error', exit: status, token_observed: !token.nil?)
      verify(status == 0 && token, 'Could not acquire a PF enable reference')
      @observe = lambda do
        count, delayed = ping(5, wait_ms: delay + 1000)
        # The pipe counts in ticks and can let a packet go a moment early.
        verify(count.positive? && delayed && delayed >= delay * 0.95, 'Average gateway RTT did not reach the configured delay')
        { gateway_replies: count, baseline_rtt_ms: average, average_rtt_ms: delayed, delay_ms: delay, loss: loss }
      end
    end

    def network_service
      rows = read(DNS, '-listnetworkserviceorder')
      services = rows.scan(/^\(\d+\) (.+)\n\(Hardware Port: .+, Device: #{Regexp.escape(@interface)}\)\s*$/).flatten
      verify(services.one?, 'The default interface must have one enabled network service')
      services.first
    end

    def live_resolver_values(kind)
      config = read('/usr/sbin/scutil', '--dns')
      field = kind == 'dnsservers' ? 'nameserver' : 'search domain'
      config.scan(/^\s*#{field}\[\d+\]\s*:\s*(\S+)\s*$/).flatten
    end

    def configured_resolver_values(service, kind)
      output = read(DNS, "-get#{kind}", service).strip
      return [] if output.start_with?("There aren't any ")

      values = output.lines.map(&:strip).reject(&:empty?)
      verify(!values.empty?, 'Cannot read the static resolver settings')
      values
    end

    def resolver_change(kind, value)
      service = network_service
      baseline = configured_resolver_values(service, kind)
      predicate = -> { live_resolver_values(kind).any? { |entry| entry.casecmp?(value) } }
      verify(!predicate.call, 'The injected resolver value is already active')
      restore = lambda do
        execute('undo:resolver-setting', DNS, "-set#{kind}", service, *(baseline.empty? ? ['Empty'] : baseline))
      end
      @checks << lambda do
        VMFaults.poll(10, 'Original resolver settings did not come back') do
          configured_resolver_values(service, kind) == baseline && !predicate.call
        end
        { static_entries_restored: baseline.size, injected_value_present: false }
      end
      change('resolver-setting', restore, DNS, "-set#{kind}", service, value)
      @observe = lambda do
        VMFaults.poll(5, 'The resolver value is absent from the dynamic store') do
          configured_resolver_values(service, kind) == [value] && predicate.call
        end
        { injected_value_present: true, static_entries: 1 }
      end
    end

    def dns_servers
      value = @parameters.fetch(0)
      address = IPAddr.new(value)
      fixtures = %w[192.0.2.0/24 198.51.100.0/24 203.0.113.0/24 127.0.0.0/8 ::1].map { |net| IPAddr.new(net) }
      verify(value == address.to_s && (fixtures.any? { |net| net.include?(address) } || [@address, @gateway].include?(value)),
             'DNS requires a canonical fixture address, the guest itself or its router')
      resolver_change('dnsservers', value)
    end

    def search_domain
      domain = @parameters.fetch(0)
      verify(domain.length <= 253 && domain.match?(/\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:test|example)\z/),
             'Use a lowercase fixture name under .test or .example')
      resolver_change('searchdomains', domain)
    end

    def clock_jump
      offset = Integer(@parameters.fetch(0), 10)
      verify(offset.between?(-7200, 7200) && offset != 0,
             'Clock jump must be non-zero within -7200..+7200 seconds')
      using_ntp = -> { read('/usr/sbin/systemsetup', '-getusingnetworktime').strip == 'Network Time: On' }
      verify(using_ntp.call, 'Clock injection requires network time enabled at baseline')
      before_wall = Time.now.to_f
      before_mono = VMFaults.now
      expected_wall = -> { before_wall + VMFaults.now - before_mono }
      clock_error = -> { Time.now.to_f - expected_wall.call }
      set_date = ->(stage, value) { execute(stage, '/bin/date', '-u', Time.at(value).utc.strftime('%m%d%H%M%Y.%S')) }
      arm
      @checks << lambda do
        sync = begin
          capture_step('undo:time-sync', '/usr/bin/sntp', '-sS', 'time.apple.com', limit: 8).last
        rescue Error => error
          log_failure('undo:time-sync', error)
          nil
        end
        verify(using_ntp.call && clock_error.call.abs <= 5, 'The guest clock did not return to its baseline')
        { clock_error_seconds: clock_error.call.round, network_time_enabled: true, sync_exit: sync }
      end
      @undo << ['network-time', -> { execute('undo:network-time', '/usr/sbin/systemsetup', '-setusingnetworktime', 'on') }]
      execute('apply:disable-network-time', '/usr/sbin/systemsetup', '-setusingnetworktime', 'off')
      @undo << ['wall-clock', lambda do
        # Local correction works even if the time server cannot be reached.
        set_date.call('undo:wall-clock', expected_wall.call)
      end]
      set_date.call('apply:wall-clock', expected_wall.call + offset)
      @observe = lambda do
        delta = clock_error.call
        verify((delta - offset).abs <= 3 && !using_ntp.call, 'Wall clock did not move by the configured offset')
        { jump_seconds: delta.round, network_time_enabled: false }
      end
    end

    # Switch guest timezone to a whitelisted IANA zone and restore on rollback (TIME-02).
    def timezone
      target = @parameters.fetch(0)
      allowed = %w[UTC America/New_York Asia/Tokyo Europe/London Pacific/Auckland]
      verify(allowed.include?(target), "timezone must be one of #{allowed.join(', ')}")
      zone_dir = '/var/db/timezone/zoneinfo'
      target_path = File.join(zone_dir, target)
      verify(File.file?(target_path), "Missing zoneinfo file #{target_path}")
      read_tz = lambda do
        link = File.readlink('/etc/localtime') rescue nil
        if link && link.include?('/zoneinfo/')
          link.sub(%r{\A.*/zoneinfo/}, '')
        else
          out = read('/usr/sbin/systemsetup', '-gettimezone').strip
          out[/^Time Zone:\s*(\S+)/, 1]
        end
      end
      original = read_tz.call
      verify(original && !original.empty?, 'Could not read current guest timezone')
      verify(original != target, "Guest timezone is already #{target}")
      original_path = File.join(zone_dir, original)
      verify(File.file?(original_path), "Missing original zoneinfo file #{original_path}")
      arm
      @checks << lambda do
        VMFaults.poll(6, 'Guest timezone did not return to baseline') { read_tz.call == original }
        { timezone_restored: original }
      end
      restore = lambda do
        execute('undo:timezone-link', '/bin/ln', '-sfn', original_path, '/etc/localtime')
        Open3.capture3('/usr/sbin/systemsetup', '-settimezone', original) rescue nil
      end
      change('set-timezone', restore, '/bin/ln', '-sfn', target_path, '/etc/localtime')
      Open3.capture3('/usr/sbin/systemsetup', '-settimezone', target) rescue nil
      @observe = lambda do
        VMFaults.poll(5, 'Guest timezone did not change') { read_tz.call == target }
        { previous_timezone: original, timezone: target }
      end
    end

    # Guest-only IPv6-only network approximation (ENV-01): strip IPv4 from en0
    # while attaching a documentation IPv6 address, static router neighbour,
    # default IPv6 route and IPv6 DNS server. Restores DHCP IPv4 on rollback.
    def ipv6_only
      service = network_service
      baseline_dns = configured_resolver_values(service, 'dnsservers')
      v6_addr = '2001:db8:5::2'
      v6_dns = '2001:db8:5::53'
      v6_router = "fe80::1%#{@interface}"
      arm
      @checks << lambda do
        restore_dhcp
        execute('undo:ipconfig-waitall', IPCONFIG, 'waitall', limit: 30)
        restored = physical_restored
        v6_gone = !read(IFCONFIG, @interface).include?(v6_addr)
        verify(v6_gone, 'Injected IPv6 address survived rollback')
        restored.merge(ipv6_only_restored: true)
      end
      @undo << ['ipv6-route', -> { capture(ROUTE, '-n', 'delete', '-inet6', 'default', v6_router) }]
      @undo << ['ipv6-ndp', -> { capture('/usr/sbin/ndp', '-d', v6_router) }]
      @undo << ['ipv6-addr', -> { capture(IFCONFIG, @interface, 'inet6', v6_addr, '-alias') }]
      @undo << ['dns-restore', -> { execute('undo:dns-restore', DNS, '-setdnsservers', service, *(baseline_dns.empty? ? ['Empty'] : baseline_dns)) }]
      @undo << ['restore-dhcp', -> { restore_dhcp }]

      execute('apply:ipv6-addr', IFCONFIG, @interface, 'inet6', v6_addr, 'prefixlen', '64', 'alias')
      execute('apply:ipv6-ndp', '/usr/sbin/ndp', '-s', v6_router, '02:00:5e:00:53:01')
      execute('apply:ipv6-route', ROUTE, '-n', 'add', '-inet6', 'default', v6_router)
      execute('apply:ipv6-dns', DNS, '-setdnsservers', service, v6_dns)
      execute('apply:drop-ipv4', IPCONFIG, 'set', @interface, 'NONE')
      @observe = lambda do
        VMFaults.poll(8, 'Guest still has an IPv4 address or lacks IPv6 setup') do
          interface_address.nil? && read(IFCONFIG, @interface).include?(v6_addr)
        end
        { interface: @interface, ipv4_present: false, ipv6_address: v6_addr, ipv6_dns: v6_dns }
      end
    end

    # Cap physical interface MTU in the guest to test small-MTU paths (ENV-02).
    def mtu_cap
      target_mtu = Integer(@parameters.fetch(0), 10)
      verify(target_mtu.between?(1280, 1460), 'mtu-cap must be between 1280 and 1460')
      read_mtu = -> { read(IFCONFIG, @interface)[/\bmtu (\d+)\b/, 1]&.to_i }
      original_mtu = read_mtu.call
      verify(original_mtu && original_mtu > target_mtu, "Guest MTU #{original_mtu.inspect} is not above #{target_mtu}")
      arm
      @checks << lambda do
        VMFaults.poll(5, 'Physical MTU did not restore') { read_mtu.call == original_mtu }
        { mtu_restored: original_mtu }
      end
      restore = -> { execute('undo:mtu', IFCONFIG, @interface, 'mtu', original_mtu.to_s) }
      change('set-mtu', restore, IFCONFIG, @interface, 'mtu', target_mtu.to_s)
      @observe = lambda do
        verify(read_mtu.call == target_mtu, 'Physical MTU did not change to target value')
        { interface: @interface, previous_mtu: original_mtu, mtu: target_mtu }
      end
    end

    # Change the guest's local IPv4 address on the same network and router
    # (simulating DHCP renewal to a new lease IP, ENV-03). Restores DHCP on rollback.
    def dhcp_renew_ip
      service = network_service
      orig_dns = configured_resolver_values(service, 'dnsservers')
      effective_dns = orig_dns.empty? ? [@gateway] : orig_dns
      subnet = guest_subnet
      offset = (@parameters.first || '10').to_i
      verify(offset.between?(3, 200), "dhcp-renew-ip offset out of range: #{@parameters.first.inspect}")
      new_ip = IPAddr.new(subnet.to_range.first.to_i + offset, Socket::AF_INET).to_s
      verify(subnet.include?(IPAddr.new(new_ip)) && ![@address, @gateway].include?(new_ip),
             'Cannot pick an alternate IPv4 in the guest subnet')
      mask_hex = read(IFCONFIG, @interface)[/\binet #{Regexp.escape(@address)} netmask (0x[0-9a-f]+)\b/i, 1]
      verify(mask_hex, 'Could not read netmask for dhcp-renew-ip')
      netmask = IPAddr.new(Integer(mask_hex, 16), Socket::AF_INET).to_s
      arm
      @checks << lambda do
        execute('undo:ipconfig-waitall', IPCONFIG, 'waitall', limit: 30)
        restored = physical_restored
        VMFaults.poll(12, "Original DHCP address #{@address} did not return") do
          interface_address == @address
        end
        VMFaults.poll(8, 'Original resolver settings did not return after dhcp-renew-ip') do
          configured_resolver_values(service, 'dnsservers') == orig_dns
        end
        restored.merge(original_address: @address, restored_address: interface_address)
      end
      @undo << ['restore-dns', lambda do
        execute('undo:restore-dns', DNS, '-setdnsservers', service, *(orig_dns.empty? ? ['Empty'] : orig_dns))
      end]
      @undo << ['restore-dhcp', -> { execute('undo:setdhcp', DNS, '-setdhcp', service) }]
      execute('apply:manual-ip', DNS, '-setmanual', service, new_ip, netmask, @gateway)
      execute('apply:manual-dns', DNS, '-setdnsservers', service, *effective_dns)
      @observe = lambda do
        VMFaults.poll(12, "Interface #{@interface} did not adopt new IP #{new_ip}") do
          interface_address == new_ip && physical_route == [@interface, @gateway]
        end
        { interface: @interface, service: service, previous_address: @address, new_address: new_ip, router: @gateway }
      end
    end

    # Open a real secondary utun in the guest and register it in configd as a
    # competing VPN taking over default routing and DNS while keeping the local
    # guest subnet reachable for SSH and the staged gateway (ENV-05).
    def other_vpn
      scutil = '/usr/sbin/scutil'
      service_id = 'alwaysconnect-vm-other-vpn'
      ipv4_key = "State:/Network/Service/#{service_id}/IPv4"
      dns_key = "State:/Network/Service/#{service_id}/DNS"
      global_setup_key = 'Setup:/Network/Global/IPv4'
      old_order = capture(scutil, input: "show #{global_setup_key}\n").first
                  .scan(/^\s*\d+\s*:\s*(\S+)\s*$/).flatten
      verify(old_order.any?, 'Could not read Setup:/Network/Global/IPv4 ServiceOrder')
      arm
      utun = open_utun
      local_ip = '198.18.250.2'
      peer_ip = '198.18.250.1'

      @checks << lambda do
        remaining = capture(scutil, input: "show #{ipv4_key}\n").first
        verify(remaining.include?('No such key'), 'Competing VPN dynamic store key survived rollback')
        { other_vpn_removed: true, interface: utun }
      end

      @undo << ['restore-order', lambda do
        lines = ["open\n", "get #{global_setup_key}\n", "d.add ServiceOrder * #{old_order.join(' ')}\n",
                 "set #{global_setup_key}\n", "close\n"]
        execute('undo:service-order', scutil, input: lines.join)
      end]
      @undo << ['remove-scutil', -> { execute('undo:other-vpn-scutil', scutil, input: "open\nremove #{ipv4_key}\nremove #{dns_key}\nclose\n") }]
      @undo << ['del-cover-routes', lambda do
        capture(ROUTE, '-n', 'delete', '-net', '0.0.0.0/1', '-interface', utun)
        capture(ROUTE, '-n', 'delete', '-net', '128.0.0.0/1', '-interface', utun)
      end]

      execute('apply:utun-up', IFCONFIG, utun, 'inet', local_ip, peer_ip, 'up')
      execute('apply:utun-cover-0', ROUTE, '-n', 'add', '-net', '0.0.0.0/1', '-interface', utun)
      execute('apply:utun-cover-128', ROUTE, '-n', 'add', '-net', '128.0.0.0/1', '-interface', utun)
      scutil_in = <<~SCUTIL
        open
        d.init
        d.add Addresses * #{local_ip}
        d.add DestAddresses * #{peer_ip}
        d.add InterfaceName #{utun}
        d.add Router #{peer_ip}
        d.add OverridePrimary # 1
        set #{ipv4_key}
        d.init
        d.add ServerAddresses * #{peer_ip}
        d.add SupplementalMatchDomains * ""
        set #{dns_key}
        get #{global_setup_key}
        d.add ServiceOrder * #{([service_id] + old_order).join(' ')}
        set #{global_setup_key}
        close
      SCUTIL
      execute('apply:other-vpn-scutil', scutil, input: scutil_in)
      @observe = lambda do
        VMFaults.poll(6, "Competing VPN #{utun} did not become primary or take default route") do
          global = capture(scutil, input: "show State:/Network/Global/IPv4\n").first
          global.include?("PrimaryInterface : #{utun}") || default_route.first == utun
        end
        { interface: utun, local_ip: local_ip, peer_ip: peer_ip, service_id: service_id }
      end
    end

    # Configure macOS PAC auto-proxy URL on the guest's Ethernet service (ENV-06).
    def system_pac
      port = Integer(@parameters.fetch(0), 10)
      verify(port.between?(1024, 65_535), 'system-pac requires a port between 1024 and 65535')
      service = network_service
      url = "http://127.0.0.1:#{port}/proxy.pac"
      read_pac = -> { read(DNS, '-getautoproxyurl', service) }
      verify(read_pac.call[/^Enabled:\s*(\S+)/, 1] != 'Yes', 'Auto proxy URL must start disabled before injection')
      arm
      @checks << lambda do
        VMFaults.poll(8, 'Auto proxy URL did not return to disabled') do
          read_pac.call[/^Enabled:\s*(\S+)/, 1] != 'Yes'
        end
        { system_pac_restored: true }
      end
      off_pac = lambda do
        execute('undo:pac-off', DNS, '-setautoproxystate', service, 'off')
        capture(DNS, '-setautoproxyurl', service, '')
      end
      change('set-pac-url', off_pac, DNS, '-setautoproxyurl', service, url)
      execute('apply:pac-on', DNS, '-setautoproxystate', service, 'on')
      @observe = lambda do
        VMFaults.poll(5, 'PAC proxy did not appear in scutil --proxy') do
          text = read('/usr/sbin/scutil', '--proxy')
          text.include?('ProxyAutoConfigEnable : 1') && text.include?(url)
        end
        { service: service, url: url, port: port, enabled: true }
      end
    end

    # Simulate macOS Internet Sharing inside the guest only: routerless bridge100
    # with private subnet 192.168.2.1/24 and guest net.inet.ip.forwarding=1 (ENV-07).
    def internet_sharing
      bridge = 'bridge100'
      verify(!VMFaults.interfaces.include?(bridge), 'Guest already has bridge100')
      orig_fwd = read(SYSCTL, '-n', 'net.inet.ip.forwarding').strip
      arm
      @checks << lambda do
        verify(!VMFaults.interfaces.include?(bridge), 'Guest bridge100 survived rollback')
        verify(read(SYSCTL, '-n', 'net.inet.ip.forwarding').strip == orig_fwd, 'Guest ip.forwarding did not restore')
        { internet_sharing_restored: true }
      end
      @undo << ['restore-forwarding', -> { execute('undo:ip-forwarding', SYSCTL, '-w', "net.inet.ip.forwarding=#{orig_fwd}") }]
      @undo << ['destroy-bridge100', -> { execute('undo:destroy-bridge100', IFCONFIG, bridge, 'destroy') }]
      execute('apply:create-bridge100', IFCONFIG, bridge, 'create')
      execute('apply:addr-bridge100', IFCONFIG, bridge, 'inet', '192.168.2.1', 'netmask', '255.255.255.0', 'up')
      execute('apply:ip-forwarding', SYSCTL, '-w', 'net.inet.ip.forwarding=1')
      @observe = lambda do
        verify(VMFaults.interfaces.include?(bridge) &&
               read(SYSCTL, '-n', 'net.inet.ip.forwarding').strip == '1',
               'Guest internet-sharing fixture did not come up')
        { interface: bridge, address: '192.168.2.1/24', forwarding: '1' }
      end
    end

    # Drop all outbound UDP on the physical interface except DHCP (67/68),
    # keeping TCP and SSH working to test UDP-blocked networks (ENV-08).
    def block_udp
      return block_transport('udp', BLOCK_UDP_ANCHOR) if @parameters.any?

      rules = -> { read(PF, '-a', UDP_BLOCK_ANCHOR, '-sr').strip }
      verify(rules.call.empty?, 'The block-udp test anchor is already loaded')
      pf_text = <<~PF
        pass out quick on #{@interface} inet proto udp from any port 68 to any port 67
        block drop out quick on #{@interface} proto udp all
      PF
      read(PF, '-n', '-a', UDP_BLOCK_ANCHOR, '-f', '-', input: pf_text)
      arm
      token = nil
      @undo << ['pf-reference', -> { execute('undo:pf-reference', PF, '-X', token) if token }]
      clear = -> { execute('undo:block-udp', PF, '-a', UDP_BLOCK_ANCHOR, '-f', '-', input: '') }
      change('block-udp', clear, PF, '-a', UDP_BLOCK_ANCHOR, '-f', '-', input: pf_text)
      out, err, status = capture(PF, '-E')
      token = [out, err].join("\n")[/^\s*Token\s*:\s*(\d+)\s*$/i, 1]
      verify(status.zero? && token, 'Could not acquire a PF reference for block-udp')
      @checks << lambda do
        verify(rules.call.empty?, 'block-udp rule survived rollback')
        { block_udp_restored: true }
      end
      @observe = lambda do
        loaded = rules.call
        verify(loaded.include?("block drop out quick on #{@interface} proto udp all"),
               'block-udp rule was not loaded')
        { blocked_interface: @interface, udp_blocked: true }
      end
    end

    # Guest-side sleep/wake probe and multi-cycle dark-wake clock advance.
    # Host-level VM freeze (SIGSTOP/SIGCONT) is driven via sleep_fixture.py.
    def sleep_wake
      mode = @parameters[0] || 'probe-pmset'
      verify(%w[probe-pmset dark-wake].include?(mode), 'sleep-wake mode must be probe-pmset or dark-wake')
      if mode == 'probe-pmset'
        arm
        before = Time.now.to_f
        out, err, code = capture('/usr/bin/pmset', 'sleepnow', limit: 6)
        elapsed = (Time.now.to_f - before).round(3)
        supported = code.zero? && elapsed >= 1.5
        @observe = lambda do
          {
            mode: 'probe-pmset',
            pmset_exit: code,
            elapsed_seconds: elapsed,
            pmset_supported: supported,
            detail: [out, err].join(' ').strip[0, 160]
          }
        end
        return
      end

      cycles = Integer(@parameters[1] || '3', 10)
      step_seconds = Integer(@parameters[2] || '15', 10)
      verify(cycles.between?(1, 15) && step_seconds.between?(1, 300),
             'dark-wake requires 1..15 cycles and 1..300 second steps')
      using_ntp = -> { read('/usr/sbin/systemsetup', '-getusingnetworktime').strip == 'Network Time: On' }
      verify(using_ntp.call, 'dark-wake requires network time enabled at baseline')
      before_wall = Time.now.to_f
      before_mono = VMFaults.now
      expected_wall = -> { before_wall + VMFaults.now - before_mono }
      clock_error = -> { Time.now.to_f - expected_wall.call }
      set_date = ->(stage, value) { execute(stage, '/bin/date', '-u', Time.at(value).utc.strftime('%m%d%H%M%Y.%S')) }
      arm
      @checks << lambda do
        begin
          capture_step('undo:time-sync', '/usr/bin/sntp', '-sS', 'time.apple.com', limit: 8)
        rescue Error => error
          log_failure('undo:time-sync', error)
        end
        verify(using_ntp.call && clock_error.call.abs <= 5, 'The guest clock did not return after dark-wake')
        { clock_error_seconds: clock_error.call.round, network_time_enabled: true }
      end
      @undo << ['network-time', -> { execute('undo:network-time', '/usr/sbin/systemsetup', '-setusingnetworktime', 'on') }]
      execute('apply:disable-network-time', '/usr/sbin/systemsetup', '-setusingnetworktime', 'off')
      @undo << ['wall-clock', -> { set_date.call('undo:wall-clock', expected_wall.call) }]
      cumulative = 0
      cycles.times do |idx|
        cumulative += step_seconds
        set_date.call("apply:dark-wake-#{idx + 1}", expected_wall.call + cumulative)
        sleep 0.35 if idx + 1 < cycles
      end
      @observe = lambda do
        delta = clock_error.call
        verify((delta - cumulative).abs <= 4, 'Dark-wake clock did not advance as configured')
        { mode: 'dark-wake', cycles: cycles, step_seconds: step_seconds, jump_seconds: delta.round }
      end
    end

    def block_tcp
      block_transport('tcp', BLOCK_TCP_ANCHOR)
    end

    def block_transport(proto, anchor)
      target = @parameters.fetch(0)
      port = Integer(@parameters.fetch(1), 10)
      parsed = IPAddr.new(target)
      verify(port.between?(1, 65_535), "block-#{proto} requires port 1..65535")
      allowed_nets = [guest_subnet] + %w[192.0.2.0/24 198.51.100.0/24 203.0.113.0/24 198.18.0.0/15].map { |n| IPAddr.new(n) }
      verify(target == parsed.to_s && parsed.ipv4? && allowed_nets.any? { |net| net.include?(parsed) } &&
             ![@address, @gateway].include?(target),
             "block-#{proto} requires an isolated fixture/subnet IPv4 target")
      rules = -> { read(PF, '-a', anchor, '-sr').strip }
      verify(rules.call.empty?, "The block-#{proto} test anchor is already loaded")
      rule = "block drop out quick on #{@interface} inet proto #{proto} from any to #{target} port #{port}\n"
      read(PF, '-n', '-a', anchor, '-f', '-', input: rule)
      arm
      token = nil
      @undo << ['pf-reference', -> { execute('undo:pf-reference', PF, '-X', token) if token }]
      clear = -> { execute("undo:block-#{proto}", PF, '-a', anchor, '-f', '-', input: '') }
      change("block-#{proto}", clear, PF, '-a', anchor, '-f', '-', input: rule)
      out, err, status = capture(PF, '-E')
      token = [out, err].join("\n")[/^\s*Token\s*:\s*(\d+)\s*$/i, 1]
      verify(status.zero? && token, "Could not acquire a PF reference for block-#{proto}")
      @checks << lambda do
        verify(rules.call.empty?, "block-#{proto} rule survived rollback")
        { restored: true, proto: proto }
      end
      @observe = lambda do
        loaded = rules.call
        verify(loaded.include?("proto #{proto}") && loaded.include?(target),
               "block-#{proto} rule was not loaded")
        { proto: proto, interface: @interface, target: target, port: port }
      end
    end

    # Mount a small 8 MiB APFS disk image and fill it to ENOSPC for SYS-02.
    def disk_full
      size_mb = Integer(@parameters[0] || '8', 10)
      verify(size_mb.between?(4, 32), 'disk-full image size must be between 4 and 32 MiB')
      account = VMFaults.guest_account
      base = Dir.mktmpdir('ac-diskfull-', '/private/tmp')
      dmg = File.join(base, 'small.dmg')
      mnt = File.join(base, 'mnt')
      Dir.mkdir(mnt, 0o700)
      File.chmod(0o755, base)
      volname = "ACFull#{SecureRandom.hex(3)}"
      arm
      @undo << ['cleanup-disk-full-dir', lambda do
        if File.directory?(mnt)
          capture_step('undo:detach-disk-full', '/usr/bin/hdiutil', 'detach', '-force', mnt, limit: 15)
        end
        FileUtils.rm_rf(base)
      end]
      execute('apply:create-disk-image', '/usr/bin/hdiutil', 'create', '-size', "#{size_mb}m",
              '-fs', 'APFS', '-volname', volname, '-ov', dmg, limit: 25)
      execute('apply:attach-disk-image', '/usr/bin/hdiutil', 'attach', '-nobrowse',
              '-mountpoint', mnt, dmg, limit: 20)
      File.chown(account.uid, account.gid, mnt)
      File.chmod(0o700, mnt)
      filler = File.join(mnt, 'filler.bin')
      written = 0
      enospc = false
      chunk = "\0" * 65_536
      File.open(filler, 'wb') do |file|
        begin
          while written < (size_mb + 4) * 1024 * 1024
            file.write(chunk)
            written += chunk.bytesize
          end
        rescue Errno::ENOSPC
          enospc = true
        end
        file.flush rescue Errno::ENOSPC
      end
      unless enospc
        small_chunk = "\0" * 512
        begin
          File.open(File.join(mnt, 'filler-tail.bin'), 'wb') do |file|
            2048.times { file.write(small_chunk) }
          end
        rescue Errno::ENOSPC
          enospc = true
        end
      end
      File.chown(account.uid, account.gid, filler) if File.exist?(filler)
      verify(enospc, 'Could not fill the temporary APFS image to ENOSPC')
      @checks << lambda do
        verify(!File.exist?(base), 'disk-full temporary directory survived rollback')
        { disk_full_cleaned: true }
      end
      @observe = lambda do
        { mount_point: mnt, size_mb: size_mb, written_bytes: written, enospc_verified: true }
      end
    end

    def lo0_skip
      verify(VMFaults.skipped_interfaces.empty?, 'The guest already has skipped PF interfaces')
      read(PF, '-n', '-O', '-f', PF_CONF)
      restore = lambda do
        execute('undo:pf-options', PF, '-O', '-f', PF_CONF) unless VMFaults.skipped_interfaces.empty?
      end
      @checks << lambda do
        verify(VMFaults.skipped_interfaces.empty?, 'PF still skips an interface')
        { lo0_skipped: false }
      end
      change('pf-skip-loopback', restore, PF, '-O', '-f', '-', input: "set skip on lo0\n")
      @observe = lambda do
        verify(VMFaults.skipped_interfaces == ['lo0'], 'PF did not skip only lo0')
        { lo0_skipped: true }
      end
    end

    def recovery_residue
      verify(@hold == 250, 'Expected the bounded recovery residue window')
      VMFaults.require_recovery!(@uid, 40)
      anchor = 'com.apple/300.AlwaysConnect'
      rules = -> { read(PF, '-a', anchor, '-sr').strip }
      verify(rules.call.empty?, 'The guest already has project firewall rules')
      rule = "block drop out quick inet proto tcp from any to any port 443\n"
      read(PF, '-n', '-a', anchor, '-f', '-', input: rule)
      arm
      token = nil
      @undo << ['pf-reference', -> { execute('undo:pf-reference', PF, '-X', token) if token }]
      # A rule that is already gone was removed by the recovery under test,
      # not by this rollback. The case needs to know which one it was.
      removed_before = nil
      clear = lambda do
        removed_before = rules.call.empty?
        execute('undo:recovery-residue', PF, '-a', anchor, '-f', '-', input: '') unless removed_before
      end
      change('recovery-residue', clear, PF, '-a', anchor, '-f', '-', input: rule)
      out, err, status = capture(PF, '-E')
      token = [out, err].join("\n")[/^\s*Token\s*:\s*(\d+)\s*$/i, 1]
      verify(status.zero? && token, 'Could not acquire a guest PF reference')
      @observe = lambda do
        verify(rules.call.start_with?('block drop out quick inet proto tcp '),
               'The stale project HTTPS rule was not loaded')
        { stale_https_rule: true }
      end
      @checks << lambda do
        verify(rules.call.empty?, 'The project HTTPS rule survived cleanup')
        { stale_https_rule_removed: true, removed_before_rollback: removed_before }
      end
    end

    def tun_crash
      verify(@hold == TUN_CRASH_HOLD, 'Unexpected TUN crash observation window')
      VMFaults.require_tun_crash_isolation!
      VMFaults.require_recovery!(@uid, @hold)
      arm
      @observe = lambda do
        previous = VMFaults.tun_crash_helper_pid
        before = VMFaults.tun_crash_route
        verify(previous && previous > 1 && before[:state] == 'utun-host',
               'The signed helper and the exact test route must be active before SIGKILL')
        VMFaults.observe_tun_crash(before, previous)
      end
    end

    # Leaves the state of DESIGN §95.10 behind: the proxy interface comes back
    # under its old name with a new index while the route journal still holds
    # the old row. A killed service keeps its journal. macOS, however, gives a
    # utun its old index together with its old name unless one opened later is
    # still there, so open one first, as a VPN connected after the proxy does.
    def tun_rebuild
      VMFaults.require_recovery!(@uid, @hold)
      previous = VMFaults.tun_crash_helper_pid
      verify(previous, 'The background service is not running')
      arm
      later = open_utun
      execute('apply:kill-service', LAUNCHCTL, 'kill', 'SIGKILL', HELPER_JOB)
      VMFaults.poll(5, 'The background service survived SIGKILL') { VMFaults.tun_crash_helper_pid != previous }
      # Read before the App asks the next service for the proxy, two seconds later.
      journal = VMFaults.proxy_route_journal_state
      @observe = -> { { later_interface: later, journal: journal } }
    end

    def open_utun
      # Darwin sys/kern_control.h: CTLIOCGINFO and a 32-byte sockaddr_ctl.
      # Unit 0 asks for the lowest free name.
      control_protocol = 2 # SYSPROTO_CONTROL
      socket = Socket.new(Socket::PF_SYSTEM, Socket::SOCK_DGRAM, control_protocol)
      @undo << ['close-utun', -> { socket.close }]
      info = [0, 'com.apple.net.utun_control'].pack('La96')
      socket.ioctl(0xc0644e03, info)
      socket.connect([32, Socket::AF_SYSTEM, 2, info.unpack1('L'), 0, 0, 0, 0, 0, 0].pack('CCSL7'))
      name = socket.getsockopt(control_protocol, 2).data.split("\0", 2).first # UTUN_OPT_IFNAME
      @checks << lambda do
        VMFaults.poll(5, 'The later utun survived closing its socket') { !VMFaults.interfaces.include?(name) }
        { later_interface_removed: true }
      end
      name
    end
  end
end

# The cut-capable cases are launched detached by the guest runner. These
# methods own their run envelope, so the runner must call them directly.
def vm_fault_run(scratch, expected: 0, seconds: 125, offline: 30)
  VMFaults.guest_account
  unless online?
    raise VMFaults::Error.new('blocked', 'Guest HTTPS preflight is unavailable')
  end
  ready = File.join(scratch, "guarded-#{SecureRandom.hex(6)}")
  args = [CLI, 'run', '--probe', PROBE, '--timeout', seconds.to_s, '--max-offline', offline.to_s]
  if block_given?
    # The signed CLI registers cleanup before its child can open the barrier.
    script = 'File.write(ARGV.fetch(0), "armed\n"); exit(STDIN.read(1) == "C" ? Integer(ARGV.fetch(1)) : 1)'
    args.concat(['--', RUBY, '-e', script, ready, expected.to_s])
  else
    args.concat(['--', '/usr/bin/true'])
  end
  Open3.popen3(*args) do |input, output, errors, process|
    stderr = Thread.new { errors.read }
    begin
      if block_given?
        wait_until(12, 'The signed CLI did not start its guarded child') { File.file?(ready) || !process.alive? }
        check(File.file?(ready), 'The signed CLI refused to arm the guarded child')
        finish = lambda do
          input.write('C')
          input.close
          vm_fault_run_report(process.value.exitstatus, stderr.value, expected)
        end
        yield finish
      else
        input.close
        output.read
        vm_fault_run_report(process.value.exitstatus, stderr.value, expected)
      end
    ensure
      input.close unless input.closed?
      stderr.join
    end
  end
end

def vm_fault_run_report(code, stderr, expected)
  check(code == expected, "Guarded run exited #{code.inspect}; expected #{expected}")
  cleanup = {
    settings: stderr.include?('设置回滚失败'),
    https: stderr.include?('未能确认外网恢复'),
    fallback: stderr.include?('无法撤销系统断网兜底')
  }
  if cleanup.values.any?
    said = stderr.lines.grep(/失败|未能|无法/).map { |line| line.gsub(%r{/\S+}, '…').strip[0, 200] }
    apps = Open3.capture2('/usr/bin/pgrep', '-x', 'AlwaysConnect').first.split.size
    crashes = Dir.glob(File.expand_path('~/Library/Logs/DiagnosticReports/AlwaysConnect*')).map { |path| File.basename(path) }
    raise VMFaults::Error.new('fail', 'Guarded run reported incomplete cleanup',
                              cleanup_errors: cleanup, said: said, app_processes: apps, app_crashes: crashes)
  end
  { exit: code }
end

def vm_loopback_skipped?
  VMFaults.inspect_guest('pf-skip').fetch('skipped').include?('lo0')
end

def vm_fault_app_pid
  out, _, code = VMFaults.capture('/usr/bin/pgrep', '-u', Process.uid.to_s, '-fx', Regexp.escape(APP_EXECUTABLE))
  check(code == 0 && out.strip.match?(/\A\d+\z/), 'Expected one running guest App process')
  Integer(out)
end

def vm_fault_failed_action(*args, limit: 20)
  out, _, code = VMFaults.capture(CLI, '--json', *args, limit: limit)
  error = JSON.parse(out).fetch('error')
  reason = error.fetch('message')
  check(code == 1 && error.fetch('code') == 'failed' && !reason.strip.empty?,
        'Expected a failed operation with a structured reason')
  { exit: code, error: error.fetch('code'), reason: reason }
end

def case_upd_02(scratch)
  observed = nil
  run = vm_fault_run(scratch) do |finish|
    pid = vm_fault_app_pid
    _, _, baseline = VMFaults.capture(CLI, '--json', 'app', 'update', 'check', limit: 35)
    unless baseline == 0
      raise VMFaults::Error.new('blocked', 'The guest App update feed was unavailable before blackhole injection')
    end
    observed = VMFaults.with_fault('blackhole', seconds: 60) do |fault|
      rejection = vm_fault_failed_action('app', 'update', 'check', limit: 35)
      check(rejection.fetch(:reason).include?('请检查网络') && vm_fault_app_pid == pid,
            'App update check did not report its network failure or the App exited')
      { fault: fault.applied, baseline_update_exit: baseline, update: rejection,
        app_pid_unchanged: true, rollback: fault.restore }
    end
    finish.call
  end
  observed.merge(run: run)
end

def case_fb_07(scratch)
  observed = nil
  run = vm_fault_run(scratch, seconds: 108, offline: 42) do |finish|
    baseline = VMFaults.inspect_guest('fallback')
    remaining = baseline.fetch('deadline') - Time.now.to_i if baseline.fetch('deadline').is_a?(Integer)
    check(remaining && remaining.between?(120, 150), 'Expected the new 150-second fallback registration')
    _, _, apple = VMFaults.capture('/usr/bin/curl', '--disable', '--noproxy', '*', '--silent',
                                  '--max-time', '6', '--output', File::NULL, 'https://www.apple.com/')
    check(apple == 0, 'The registered fallback HTTPS probe does not have an online guest baseline')
    observed = VMFaults.with_fault('clock-jump', seconds: 75, parameters: [7200]) do |fault|
      expiry = wait_until(45, 'The clock jump did not trigger one online-only fallback expiry') do
        state = VMFaults.inspect_guest('fallback')
        check(state.fetch('offline') == 0, 'Fallback tried to recover the guest network while it was online')
        state if state.fetch('deadline').nil? && state.fetch('online') == 1
      end
      { fault: fault.applied, lease_remaining_before_jump_sec: remaining, cleared: expiry.fetch('deadline').nil?,
        reachable_expiry_events: expiry.fetch('online'), recovery_events: expiry.fetch('offline'), rollback: fault.restore }
    end
    finish.call
  end
  observed.merge(run: run)
end

if $PROGRAM_NAME == __FILE__
  exit VMFaults.worker_main(ARGV)
end

# Request a host-side SIGSTOP/SIGCONT VM pause via the shared case directory.
# Shared by SLP-03, ROUTE-03 and Batch-D TIME-05.
def vm_request_host_pause(case_dir, seconds:, cycles: 1, awake_between: 1.0, timeout: 180)
  stem = "host-pause-#{SecureRandom.hex(6)}"
  req = File.join(case_dir, "#{stem}.req")
  tmp = File.join(case_dir, ".#{stem}.tmp")
  reply = File.join(case_dir, "#{stem}.reply")
  payload = JSON.generate(seconds: seconds, cycles: cycles, awake_between: awake_between)
  File.write(tmp, payload)
  File.rename(tmp, req)
  wait_until(timeout, 'Host did not complete the requested VM pause') { File.file?(reply) }
  data = JSON.parse(File.read(reply))
  unless data['status'] == 'ok'
    raise VMFaults::Error.new('inject-failed', "Host VM pause failed: #{data['detail']}")
  end
  data.fetch('observed')
ensure
  File.unlink(req) if req && File.exist?(req)
  File.unlink(reply) if reply && File.exist?(reply)
end
