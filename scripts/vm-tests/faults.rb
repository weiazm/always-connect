# Guest-only fault fixtures. Require this after guest.rb's common helpers.
# The runner launches the cases detached. For cases without their own run,
# use the guest's alwaysconnect run around the entire case.
#
# The privileged side is invoked with sudo -n from vmtest. Provision this
# reviewed file at ROOT_SCRIPT (root-owned, inside a root-only directory).
# Only the dedicated guest image should grant that invocation. Never run the
# shared input copy as root. Root opens the JSONL destination as vmtest.

require 'etc'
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
  FORWARDING = 'net.inet.ip.forwarding'.freeze
  SLOW_ANCHOR = 'com.apple/990.VMTestFault'.freeze
  TOP_ANCHOR = 'vmtest.sharing'.freeze
  BLACKHOLE_NETS = %w[0.0.0.0/1 128.0.0.0/1].freeze
  FALLBACK_DEADLINE = '/Library/Application Support/AlwaysConnect/network-fallback/pending/deadline.json'.freeze
  HELPER_JOB = 'system/com.alwaysconnect.app.helper'.freeze
  LAUNCHCTL = '/bin/launchctl'.freeze
  TUN_CRASH_TARGET = '192.0.2.55'.freeze
  TUN_CRASH_WINDOW = 25
  TUN_CRASH_HOLD = 34
  TUN_CRASH_INTERVAL = 0.05
  PHYSICAL_FAULTS = %w[link-down no-address no-route blackhole slow dns-servers search-domain router-arp observability-gateway].freeze
  FAULTS = {
    'link-down' => :link_down, 'no-address' => :no_address, 'no-route' => :no_route,
    'blackhole' => :blackhole, 'slow' => :slow,
    'dns-servers' => :dns_servers, 'search-domain' => :search_domain,
    'clock-jump' => :clock_jump, 'disk-fill' => :disk_fill, 'lo0-skip' => :lo0_skip,
    'forwarding' => :forwarding, 'top-anchor' => :top_anchor, 'bridge' => :bridge,
    'tun-crash' => :tun_crash, 'tun-reserve' => :tun_reserve,
    'router-arp' => :router_arp, 'observability-swap' => :observability_swap,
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

    def top_anchors
      read(PF, '-s', 'Anchors').lines.map(&:strip).grep(/\A[\w.-]+\z/).sort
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

    def forwarding
      Integer(read(SYSCTL, '-n', FORWARDING).strip, 10)
    end

    def inspect_state(kind, uid: nil)
      case kind
      when 'residue'
        { skipped: skipped_interfaces, anchors: top_anchors, forwarding: forwarding,
          bridges: interfaces.grep(/\Abridge(?:[1-9]\d{2,})\z/).sort }
      when 'loopback-repairs'
        lines = read('/usr/bin/tail', '-n', '400', '/Library/Logs/AlwaysConnect/helper.log').b.lines
        { count: lines.count { |line| line.include?('loopback filtering restored for proxied sites') },
          connection_reroutes: lines.count { |line| line.include?('reroute:') && line.include?('连接状态改变'.b) } }
      when 'fallback'
        fallback_state
      when 'proxy-runtime'
        proxy_runtime_state
      when 'proxy-route-journal'
        proxy_route_journal_state
      when 'hysteria-runtime'
        { entries: hysteria_runtime_entries }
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

    def hysteria_runtime_entries
      Dir.children('/Library/Application Support/AlwaysConnect-hysteria').size
    rescue Errno::ENOENT
      0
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
                 when 'link-down', 'no-address', 'no-route', 'blackhole', 'slow', 'lo0-skip', 'top-anchor', 'router-arp',
                      'observability-gateway' then 'network-path'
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

    # The block observes the live fault. Close normally to roll back now, or
    # let the independent deadline expire by calling lease.wait. Either way
    # the acknowledgement contains restoration readback.
    def with_fault(name, seconds:, parameters: [])
      args = privileged_args('--worker', name, seconds.to_s, *parameters.map(&:to_s))
      Open3.popen3(*args) do |control, output, errors, _worker|
        drain = Thread.new do
          errors.read
        rescue IOError
          nil
        end
        lease = Lease.new(control, output, seconds)
        begin
          lease.applied = receive(output, 45).fetch('observed')
          yield lease
        ensure
          if lease.applied
            lease.restore
          else
            # This also covers a lost or timed-out application handshake.
            lease.cancel
          end
          drain.join(1)
        end
      end
    end
  end

  class Lease
    attr_accessor :applied

    def initialize(control, output, seconds)
      @control = control
      @output = output
      @seconds = seconds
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
      when 'slow'
        verify(@parameters.length == 2, 'slow requires delay milliseconds and packet loss')
      when 'dns-servers', 'search-domain', 'clock-jump', 'disk-fill', 'tun-reserve'
        verify(@parameters.length == 1, "#{@name} requires one argument")
      else
        verify(@parameters.empty?, "#{@name} does not accept arguments")
      end
      return unless PHYSICAL_FAULTS.include?(@name)

      @interface, @gateway = default_route
      verify(@interface&.match?(/\Aen\d+\z/) && @gateway && IPAddr.new(@gateway).ipv4?,
             'The guest must start with a physical IPv4 default route')
      verify(interface_up?, 'The default guest interface is down')
      @address = interface_address
      verify(@address && IPAddr.new(@address).ipv4?, 'The default guest interface has no IPv4 address')
      if %w[link-down no-address no-route].include?(@name)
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
      VMFaults.poll(30, 'The guest default route or DHCP address did not recover') do
        interface_up? && default_route == [@interface, @gateway] && interface_address
      end
      { interface_up: true, same_default_route: true, ipv4_present: true }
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

    def no_route
      @checks << -> { physical_restored }
      change('remove-default-route', -> { restore_dhcp }, ROUTE, '-n', 'delete', 'default')
      @observe = lambda do
        verify(default_route.empty? && interface_address == @address,
               'The default route survived or the interface lost its address')
        { default_route_present: false, original_ipv4_present: true }
      end
    end

    def router_arp
      mask = read(IFCONFIG, @interface)[/\binet #{Regexp.escape(@address)} netmask (0x[0-9a-f]+)\b/i, 1]
      verify(mask, 'The guest IPv4 subnet is unreadable')
      subnet = IPAddr.new(@address).mask(IPAddr.new(Integer(mask, 16), Socket::AF_INET).to_s)
      verify(subnet.private? && subnet.include?(@gateway), 'Expected an isolated guest NAT subnet')
      recorded = read('/usr/sbin/arp', '-an')
      peer = (1..8).map do |offset|
        host = IPAddr.new(subnet.to_range.last.to_i - offset, Socket::AF_INET)
        host.to_s if subnet.include?(host) && ![@address, @gateway].include?(host.to_s) && !recorded.include?("(#{host})")
      end.compact.first
      verify(peer, 'No unused address in the guest NAT subnet')
      @checks << -> { physical_restored }
      restore = -> { execute('undo:restore-default-gateway', ROUTE, '-n', 'change', 'default', @gateway) }
      change('replace-default-gateway', restore, ROUTE, '-n', 'change', 'default', peer)
      @observe = lambda do
        verify(default_route == [@interface, peer], 'The guest did not select the unused router')
        { router_replaced: true }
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

    def dummynet_rules
      read(PF, '-a', SLOW_ANCHOR, '-s', 'all').lines.grep(/^\s*(?:no )?dummynet\b/)
    end

    def slow
      delay = Integer(@parameters.fetch(0), 10)
      loss = Float(@parameters.fetch(1))
      verify(delay.between?(1, 10_000) && loss.between?(0.0, 1.0), 'Use a 1–10000 ms delay and a 0–1 loss probability')
      verify(read(DNCTL, 'list').strip.empty? && dummynet_rules.empty?,
             'Dummynet must have an empty baseline')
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
        verify(count.positive? && delayed && delayed >= delay, 'Average gateway RTT did not reach the configured delay')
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
      verify(value == address.to_s && (fixtures.any? { |net| net.include?(address) } || value == @address),
             'DNS requires a canonical fixture or guest-local address')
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
      verify(offset.between?(1, 7200), 'Clock jump must be between +1 and +7200 seconds')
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

    def free_mb(path)
      row = read('/bin/df', '-m', path).lines.last.to_s.split
      verify(row[3]&.match?(/\A\d+\z/), 'Cannot determine available guest disk space')
      Integer(row[3], 10)
    end

    def disk_fill
      reserve = Integer(@parameters.fetch(0), 10)
      verify(reserve.between?(16, 4096), 'Disk reserve must be 16–4096 MiB')
      available = free_mb('/')
      amount = available - reserve
      # Clones can be sparse on the host. Require a small, pre-sized guest
      # test disk instead of growing the host's backing file without a bound.
      verify(amount.between?(51, 4096) && (free_mb('/Users/Shared') - available).abs <= 16,
             'Disk-fill needs a pre-sized guest volume with at most 4096 MiB to allocate')
      arm
      directory = Dir.mktmpdir('alwaysconnect-vm-fill-', ROOT_DIR)
      file = File.join(directory, 'vmtest-fill')
      remove = lambda do
        File.unlink(file) if File.exist?(file)
        Dir.rmdir(directory) if File.directory?(directory)
        event('undo:disk-file', 'ok')
      end
      @checks << lambda do
        free = free_mb('/')
        verify(!File.exist?(file) && free > reserve + 50, 'Disk use did not recover after removing the test file')
        { available_mib: free, test_file_present: false }
      end
      change('disk-file', remove, '/usr/sbin/mkfile', "#{amount}m", file, limit: 25)
      @observe = lambda do
        free = free_mb('/')
        verify(free <= reserve + 50 && (File.size(file) == amount * 1024 * 1024),
               'Guest disk space did not fall to the requested reserve')
        { baseline_mib: available, available_mib: free, reserved_mib: reserve }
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

    def forwarding
      verify(VMFaults.forwarding == 0, 'IP forwarding is already enabled')
      restore = lambda do
        execute('undo:forwarding', SYSCTL, '-w', "#{FORWARDING}=0") unless VMFaults.forwarding == 0
      end
      @checks << lambda do
        value = VMFaults.forwarding
        verify(value == 0, 'IP forwarding stayed enabled')
        { ipv4_forwarding: value }
      end
      change('forwarding', restore, SYSCTL, '-w', "#{FORWARDING}=1")
      @observe = lambda do
        value = VMFaults.forwarding
        verify(value == 1, 'IP forwarding was not enabled')
        { ipv4_forwarding: value }
      end
    end

    def project_rules
      %w[300.AlwaysConnect 301.AlwaysConnectProxy].map do |anchor|
        %w[rules nat].map { |kind| read(PF, '-a', "com.apple/#{anchor}", '-s', kind) }
      end.flatten
    end

    def top_anchor
      baseline = VMFaults.top_anchors
      verify(baseline == ['com.apple'], 'The guest must start with only the system top-level PF anchor')
      rules = project_rules
      read(PF, '-n', '-f', PF_CONF)
      config = File.read(PF_CONF) + "\nanchor \"#{TOP_ANCHOR}\"\n"
      read(PF, '-n', '-f', '-', input: config)
      restore = -> { execute('undo:top-anchor', PF, '-f', PF_CONF) }
      @checks << lambda do
        verify(VMFaults.top_anchors == baseline && project_rules == rules,
               'The baseline PF anchors or project rules did not recover')
        { top_anchor_present: false, project_rules_unchanged: true }
      end
      change('top-anchor', restore, PF, '-f', '-', input: config)
      @observe = lambda do
        verify(VMFaults.top_anchors == (baseline + [TOP_ANCHOR]).sort && project_rules == rules,
               'The top-level anchor did not appear or project rules changed')
        { top_anchor_present: true, project_rules_unchanged: true }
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
      clear = -> { execute('undo:recovery-residue', PF, '-a', anchor, '-f', '-', input: '') unless rules.call.empty? }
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
        { stale_https_rule_removed: true }
      end
    end

    def bridge
      verify(!VMFaults.interfaces.include?('bridge100'), 'bridge100 already exists')
      restore = lambda do
        if VMFaults.interfaces.include?('bridge100')
          execute('undo:bridge', IFCONFIG, 'bridge100', 'destroy')
        end
      end
      @checks << lambda do
        verify(!VMFaults.interfaces.include?('bridge100'), 'bridge100 survived rollback')
        { bridge100_present: false }
      end
      change('bridge', restore, IFCONFIG, 'bridge100', 'create')
      @observe = lambda do
        verify(VMFaults.interfaces.include?('bridge100'), 'bridge100 was not created')
        { bridge100_present: true }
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

    def tun_reserve
      name = @parameters.first
      verify(name.match?(/\Autun(?:0|[1-9]\d?)\z/) && !VMFaults.interfaces.include?(name),
             'The previous proxy interface slot must be free')
      verify(@hold <= 30, 'The slot reservation must be short')
      VMFaults.require_recovery!(@uid, @hold)
      arm

      # Darwin sys/kern_control.h: CTLIOCGINFO and a 32-byte sockaddr_ctl.
      control_protocol = 2 # SYSPROTO_CONTROL
      socket = Socket.new(Socket::PF_SYSTEM, Socket::SOCK_DGRAM, control_protocol)
      @undo << ['utun-reserve', -> { socket.close }]
      @checks << lambda do
        VMFaults.poll(5, 'The reserved utun survived closing its socket') { !VMFaults.interfaces.include?(name) }
        { reserved_interface_removed: true }
      end
      info = [0, 'com.apple.net.utun_control'].pack('La96')
      socket.ioctl(0xc0644e03, info)
      unit = Integer(name.delete_prefix('utun')) + 1
      address = [32, Socket::AF_SYSTEM, 2, info.unpack1('L'), unit, 0, 0, 0, 0, 0].pack('CCSL7')
      socket.connect(address)
      @observe = lambda do
        assigned = socket.getsockopt(control_protocol, 2).data.split("\0", 2).first # UTUN_OPT_IFNAME
        verify(assigned == name && VMFaults.interfaces.include?(name), 'The old utun slot was not reserved')
        { reserved_interface: assigned }
      end
    end
  end
end

# The cut-capable cases are launched detached by the guest runner. These
# methods own their run envelope, so the runner must call them directly.
def vm_fault_run(scratch, expected: 0, require_receipt: false, seconds: 125, offline: 30)
  VMFaults.guest_account
  unless online?
    raise VMFaults::Error.new('blocked', 'Guest HTTPS preflight is unavailable')
  end
  ready = File.join(scratch, "guarded-#{SecureRandom.hex(6)}")
  args = [CLI, 'run', '--probe', PROBE, '--timeout', seconds.to_s, '--max-offline', offline.to_s]
  args << '--require-host-network-restore' if require_receipt
  if block_given?
    # The signed CLI registers cleanup before its child can open the barrier.
    # For the residue cases, the case exits the child before undoing the fault
    # so the CLI sees the residue while it verifies the registration.
    child_exit = expected == 6 ? 0 : expected
    script = 'File.write(ARGV.fetch(0), "armed\n"); exit(STDIN.read(1) == "C" ? Integer(ARGV.fetch(1)) : 1)'
    args.concat(['--', RUBY, '-e', script, ready, child_exit.to_s])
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
          vm_fault_run_report(process.value.exitstatus, stderr.value, expected, require_receipt)
        end
        yield finish
      else
        input.close
        output.read
        vm_fault_run_report(process.value.exitstatus, stderr.value, expected, require_receipt)
      end
    ensure
      input.close unless input.closed?
      stderr.join
    end
  end
end

def vm_fault_run_report(code, stderr, expected, require_receipt)
  check(code == expected, "Guarded run exited #{code.inspect}; expected #{expected}")
  cleanup = {
    settings: stderr.include?('设置回滚失败'),
    https: stderr.include?('未能确认外网恢复'),
    fallback: stderr.include?('无法撤销系统断网兜底')
  }
  if cleanup.values.any?
    raise VMFaults::Error.new('fail', 'Guarded run reported incomplete cleanup', cleanup_errors: cleanup)
  end
  evidence = { exit: code }
  return evidence unless require_receipt

  armed = stderr.lines.grep(/^host-network: armed /)
  verified = stderr.lines.grep(/^host-network: verified /)
  check(armed.one? && verified.one?, 'Guarded run did not emit exactly two network receipts')
  before = JSON.parse(armed.first.delete_prefix('host-network: armed '))
  after = JSON.parse(verified.first.delete_prefix('host-network: verified '))
  digest = before.fetch('fingerprint')
  check(before['captured'] == true && after['verified'] == true &&
        digest.match?(/\A[0-9a-f]{16}\z/) && after['fingerprint'] == digest,
        'Guarded run did not verify the originally registered network fingerprint')
  evidence.merge(fingerprint: digest, restored: after.fetch('restored'), remaining: after.fetch('remaining'))
end

def vm_fault_residue
  VMFaults.inspect_guest('residue')
end

def vm_fault_clean_residue
  state = vm_fault_residue
  status = cli_json('status')
  check(status.dig('connection', 'state') == 'disconnected' && status.dig('split', 'proxy_running') == false,
        'Network residue cases require a disconnected guest with the proxy stopped')
  check(state.fetch('skipped').empty? && state.fetch('bridges').empty? &&
        state.fetch('forwarding') == 0 && !state.fetch('anchors').include?(VMFaults::TOP_ANCHOR),
        'Guest network residue baseline was not clean')
  state
end

def case_run_10(scratch)
  baseline = vm_fault_clean_residue
  receipt = vm_fault_run(scratch, require_receipt: true)
  check(receipt.fetch(:restored).empty? && receipt.fetch(:remaining).empty? && vm_fault_residue == baseline,
        'An empty test command changed the network')
  receipt.merge(network_unchanged: true)
end

def case_run_11(scratch)
  baseline = vm_fault_clean_residue
  vm_fault_run(scratch, require_receipt: true) do |finish|
    VMFaults.with_fault('lo0-skip', seconds: 80) do |loopback|
      VMFaults.with_fault('forwarding', seconds: 75) do |forwarding|
        receipt = finish.call
        restored = receipt.fetch(:restored)
        check(restored.size == 2 && restored.any? { |item| item.include?('lo0') } &&
              restored.any? { |item| item.include?('IP 转发') } && receipt.fetch(:remaining).empty? &&
              vm_fault_residue == baseline, 'Guarded run did not restore both guest changes')
        receipt.merge(fault_ids: [loopback.applied.fetch('fault_id'), forwarding.applied.fetch('fault_id')],
                      lo0_skipped_after_run: false, forwarding_after_run: 0)
      end
    end
  end
end

def vm_fault_top_anchor_case(scratch, expected)
  baseline = vm_fault_clean_residue
  result = vm_fault_run(scratch, expected: expected, require_receipt: true) do |finish|
    VMFaults.with_fault('top-anchor', seconds: 75) do |anchor|
      receipt = finish.call
      actual = vm_fault_residue
      check(receipt.fetch(:restored).empty? && receipt.fetch(:remaining).one? &&
            receipt.fetch(:remaining).first.include?(VMFaults::TOP_ANCHOR) &&
            actual.fetch('anchors') == (baseline.fetch('anchors') + [VMFaults::TOP_ANCHOR]).sort,
            'Guarded run did not report and retain the injected top-level anchor')
      receipt.merge(fault: anchor.applied, top_anchor_present_after_run: true)
    end
  end
  check(vm_fault_residue == baseline, 'The guest network did not recover after clearing the test anchor')
  result.merge(baseline_restored: true)
end

def case_run_12(scratch)
  vm_fault_top_anchor_case(scratch, 6)
end

def case_run_13(scratch)
  vm_fault_top_anchor_case(scratch, 3)
end

def case_run_14(scratch)
  baseline = vm_fault_clean_residue
  result = vm_fault_run(scratch, expected: 6, require_receipt: true) do |finish|
    VMFaults.with_fault('bridge', seconds: 80) do |bridge|
      VMFaults.with_fault('lo0-skip', seconds: 75) do |loopback|
        receipt = finish.call
        state = vm_fault_residue
        remaining = receipt.fetch(:remaining)
        check(receipt.fetch(:restored).empty? && remaining.one? &&
              remaining.first.include?('lo0') && remaining.first.include?('虚拟机共享网络还在运行') &&
              state.fetch('bridges') == ['bridge100'] && state.fetch('skipped') == ['lo0'],
              'Guarded run did not retain and report the skip while the sharing bridge existed')
        receipt.merge(fault_ids: [bridge.applied.fetch('fault_id'), loopback.applied.fetch('fault_id')],
                      bridge_present_after_run: true, lo0_skipped_after_run: true)
      end
    end
  end
  check(vm_fault_residue == baseline, 'The guest retained the test bridge or skip after cleanup')
  result.merge(baseline_restored: true)
end

def case_run_15(scratch)
  baseline = vm_fault_clean_residue
  result = VMFaults.with_fault('lo0-skip', seconds: 75) do |loopback|
    receipt = vm_fault_run(scratch, require_receipt: true)
    state = vm_fault_residue
    check(receipt.fetch(:restored).empty? && receipt.fetch(:remaining).empty? &&
          state == baseline.merge('skipped' => ['lo0']),
          'Guarded run changed or reported the skip that was already present at registration')
    receipt.merge(fault_id: loopback.applied.fetch('fault_id'), lo0_skipped_after_run: true)
  end
  check(vm_fault_residue == baseline, 'The guest retained the test skip after cleanup')
  result.merge(baseline_restored: true)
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

def case_cfg_09(scratch)
  observed = nil
  baseline_preference = nil
  run = vm_fault_run(scratch) do |finish|
    key = 'general.approval_card'
    before = setting(key)
    baseline_preference = before
    check([true, false].include?(before), 'Could not read the baseline preference')
    value = before ? 'off' : 'on'
    baseline_path = File.join(scratch, 'before.json')
    after_path = File.join(scratch, 'after.json')
    cli('config', 'export', baseline_path, '--snapshot')
    pid = vm_fault_app_pid
    observed = VMFaults.with_fault('disk-fill', seconds: 85, parameters: [24]) do |fault|
      available = fault.applied.fetch('available_mib')
      VMFaults.assert(available < 50, 'CFG-09 requires less than 50 MiB available')
      denial = vm_fault_failed_action('config', 'set', key, value)
      check(setting(key) == before && vm_fault_app_pid == pid,
            'A rejected write changed the preference or the App exited')
      restored_disk = fault.restore
      cli('config', 'export', after_path, '--snapshot')
      # Snapshot JSON key order is immaterial.
      check(JSON.parse(File.read(baseline_path)) == JSON.parse(File.read(after_path)),
            'The full configuration changed after a rejected write')
      cli('config', 'set', key, value)
      check(setting(key) == !before && vm_fault_app_pid == pid,
            'The same write did not succeed after the disk recovered')
      { fault: fault.applied, write_exit: denial.fetch(:exit), write_error: denial.fetch(:error),
        snapshot_unchanged: true, app_pid_unchanged: true, write_after_cleanup: true, rollback: restored_disk }
    end
    finish.call
  end
  check(setting('general.approval_card') == baseline_preference, 'Guarded run did not restore the original preference')
  observed.merge(run: run, preference_rolled_back: true)
end

def vm_fault_proxy_denial(address, error, status)
  return ['timeout', nil] if status.exitstatus == 28
  return [nil, nil] unless status.exitstatus == 7
  return ['no-route', nil] if error.include?('No route to host')

  # Curl can drop the underlying socket errno from its error message.
  # Confirm a generic connect failure directly against the same address.
  Socket.tcp(address.to_s, 443, connect_timeout: 5) { nil }
  [nil, nil]
rescue Errno::EHOSTUNREACH
  ['no-route', 'EHOSTUNREACH']
rescue Errno::ETIMEDOUT
  ['timeout', 'ETIMEDOUT']
rescue SystemCallError => error
  [nil, error.class.name]
end

def case_imm_05(scratch)
  observed = nil
  run = vm_fault_run(scratch) do |finish|
    repairs = -> { VMFaults.inspect_guest('loopback-repairs').fetch('count') }
    with_proxy_fixture(scratch) do
      before_start = VMFaults.inspect_guest('loopback-repairs').fetch('connection_reroutes')
      cli('split', 'proxy', 'on')
      wait_until(12, 'Only-proxy mode did not start') { proxy_running? }
      address = address_after_rule_change(PROXY_HOST, synthetic: true)
      if vm_proxy_route_tun(address)
        observed = { proxy_on: vm_tun_observe_loopback_skip(scratch, address) }
        next
      end
      request = -> { proxy_curl(scratch, '--show-error', '--resolve', "#{PROXY_HOST}:443:#{address}") }
      correct = ->(body, status) { status.success? && body.strip == PROXY_ORIGIN }
      body, _, status = request.call
      check(correct.call(body, status), 'The proxy had no working HTTPS baseline')
      # A queued reroute from enabling the proxy can repair the injected
      # fault before the first request. Let that reroute finish first.
      wait_until(8, 'The proxy startup reroute did not finish before injection') do
        VMFaults.inspect_guest('loopback-repairs').fetch('connection_reroutes') > before_start
      end

      positive = VMFaults.with_fault('lo0-skip', seconds: 50) do |fault|
        initial_count = repairs.call
        skipped_before = vm_fault_residue.fetch('skipped').include?('lo0')
        body, error, denied = request.call
        failure, socket_error = vm_fault_proxy_denial(address, error, denied)
        denial = { fault_id: fault.applied.fetch('fault_id'), denied_exit: denied.exitstatus,
                   socket_error: socket_error, proxied_https: correct.call(body, denied),
                   skipped_before_request: skipped_before,
                   skipped_after_request: vm_fault_residue.fetch('skipped').include?('lo0'),
                   log_repairs_during_request: repairs.call - initial_count }
        unless failure
          raise VMFaults::Error.new('fail', 'Proxy traffic did not fail with the expected timeout or routing error', denial)
        end
        proxy_config('proxy.rules', [PROXY_RULE, 'full:vm-unused.example'])
        count = wait_until(12, 'The rule refresh did not restore loopback filtering and log the repair') do
          actual = repairs.call
          actual if !vm_fault_residue.fetch('skipped').include?('lo0') && actual > initial_count
        end
        body, _, available = request.call
        check(correct.call(body, available), 'The same proxy target stayed unavailable after the rule refresh')
        denial.merge(denied_reason: failure, log_repairs: count - initial_count, proxied_https_recovered: true)
      end

      cli('split', 'proxy', 'off')
      wait_until(12, 'Only-proxy mode did not stop') { !proxy_running? }
      control = VMFaults.with_fault('lo0-skip', seconds: 30) do |fault|
        initial_count = repairs.call
        rules = [PROXY_RULE, 'full:vm-unused-control.example']
        proxy_config('proxy.rules', rules)
        check(setting('proxy.0.rules') == rules, 'The control rule change was not saved')
        cutoff = VMFaults.now + 4
        loop do
          check(!proxy_running? && vm_fault_residue.fetch('skipped').include?('lo0') && repairs.call == initial_count,
                'The disabled proxy modified loopback filtering')
          break if VMFaults.now >= cutoff

          sleep 0.25
        end
        { fault_id: fault.applied.fetch('fault_id'), lo0_skipped: true, log_repairs: 0 }
      end
      observed = { proxy_on: positive, proxy_off: control }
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
