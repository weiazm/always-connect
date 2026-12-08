# Guest-only protocol for sequential cases on an already prepared clone.
require 'json'
require 'securerandom'
require 'tempfile'
require 'time'

class GuestBatchWorker
  OUTPUT_ROOT = '/Volumes/My Shared Files/output'.freeze
  PLAN_ROOTS = [OUTPUT_ROOT, '/Volumes/My Shared Files/input'].freeze
  CASE_ID = /\A(?:[A-Z]+-)+[0-9]{2}\z/.freeze
  DNS_DIRECTORY = /\A\/tmp\/alwaysconnect-dns\.[A-Za-z0-9]{8}\z/.freeze
  MAX_CASES = 256
  PLAN_LIMIT = 8192
  RESET_LIMIT = 1024
  DEFAULT_RESET_TIMEOUT = 120
  CASE_STATUSES = %w[pass fail blocked inject-failed not-run].freeze

  # These entries use host-side setup, probes, permissions, or fault injection.
  # The host still owns selection and fixture compatibility for every plan.
  DETACHED_ONLY = %w[
    CFG-07 CFG-09 CFG-10 CLI-02 CLI-10 DIAG-01 DIAG-05 DIAG-12 DNS-17
    EGR-04 EGR-06 EGR-08 EGR-12 EGR-13 EGR-21 EGR-22 GEO-01 GEO-02
    HY-02 HY-04 HY-05 IMM-01 IMM-03 IMM-04 IMM-05 IMM-09 LAN-01 OWN-TUN-01 OWN-TUN-02
    PRX-01 PRX-02 PRX-06 PRX-07 PRX-09 PRX-14 RCV-01 RCV-03
    RUN-01 RUN-08 RUN-10 RUN-11 RUN-12 RUN-13 RUN-14 RUN-15
    SVC-01 UNI-02 UPD-01 UPD-02
  ].freeze

  class ProtocolError < StandardError; end

  def self.case_exit(result)
    %w[pass not-run].include?(result.fetch('status')) ? 0 : 1
  end

  def self.eligible?(id, available)
    id.is_a?(String) && CASE_ID.match?(id) && !DETACHED_ONLY.include?(id) &&
      !id.match?(/\A(?:DROP|FB|SEC)-/) && available.call(id)
  end

  def self.eligible_ids(ids, available:)
    raise ProtocolError if ids.size > MAX_CASES

    ids.uniq.select { |id| eligible?(id, available) }
  end

  def self.write_atomic(path, contents)
    Tempfile.create('.guest-batch-', File.dirname(path)) do |file|
      file.write(contents)
      file.flush
      file.fsync
      File.rename(file.path, path)
    end
  end

  def self.run(plan_path, output_path, available:, output_root: OUTPUT_ROOT, plan_roots: PLAN_ROOTS, &run_case)
    output = File.realpath(output_path)
    raise ProtocolError unless File.directory?(output) && inside?(output, File.realpath(output_root))

    stream = File.join(output, 'events.jsonl')
    File.open(stream, File::WRONLY | File::CREAT | File::EXCL, 0o600) do |events|
      worker = new(output, events)
      begin
        plan = File.realpath(plan_path)
        raise ProtocolError unless plan_roots.any? { |root| File.directory?(root) && inside?(plan, File.realpath(root)) }
        worker.load_plan(plan, available)
      rescue ProtocolError, JSON::ParserError, SystemCallError
        return worker.finish('invalid-plan', 2, 'plan-rejected')
      end
      worker.execute(&run_case)
    end
  rescue ProtocolError, SystemCallError
    warn 'Guest batch worker could not open its private output stream.'
    2
  end

  def self.inside?(path, root)
    path == root || path.start_with?(root + File::SEPARATOR)
  end

  def initialize(output, events)
    @output = output
    @events = events
    @sequence = 0
    @completed = 0
    @failed = false
  end

  def load_plan(path, available)
    plan = read_json(path, PLAN_LIMIT)
    raise ProtocolError unless plan.is_a?(Hash) && plan['schema'].eql?(1) &&
                               (plan.keys - %w[schema case_ids system_dns_dir reset_timeout_sec]).empty?
    @ids = plan['case_ids']
    raise ProtocolError unless @ids.is_a?(Array) && (1..MAX_CASES).cover?(@ids.size) && @ids.uniq == @ids &&
                               @ids.all? { |id| self.class.eligible?(id, available) }
    @dns_dir = plan['system_dns_dir']
    raise ProtocolError unless @dns_dir.nil? || (@dns_dir.is_a?(String) && DNS_DIRECTORY.match?(@dns_dir))
    @reset_timeout = plan.fetch('reset_timeout_sec', DEFAULT_RESET_TIMEOUT)
    raise ProtocolError unless @reset_timeout.is_a?(Integer) && (1..300).cover?(@reset_timeout)
  end

  def execute
    signals = {}
    %w[INT TERM].each { |signal| signals[signal] = Signal.trap(signal) { @stop_requested = true } }
    emit('worker-started', 'case_ids' => @ids)
    @ids.each do |id|
      requested = requested_stop
      return retire(requested, 'requested') if requested

      directory = File.join(@output, id)
      Dir.mkdir(directory, 0o700)
      @active_case = id
      emit('case-started', 'case_id' => id)
      path = File.join(directory, 'result.json')
      result = yield path, id, @dns_dir
      status = result.fetch('status')
      raise ProtocolError unless CASE_STATUSES.include?(status) && File.file?(path)
      exit_code = self.class.case_exit(result)
      self.class.write_atomic(File.join(directory, 'exit-code'), "#{exit_code}\n")
      @completed += 1
      @failed ||= exit_code != 0

      tainted = result['stop_clone'] == true || %w[blocked inject-failed].include?(status)
      requested = requested_stop
      needs_reset = !tainted && requested.nil?
      event = { 'case_id' => id, 'status' => status, 'exit_code' => exit_code,
                'result' => "#{id}/result.json", 'reset_required' => needs_reset, 'stop_clone' => tainted }
      event['reset_token'] = SecureRandom.hex(12) if needs_reset
      emit('case-finished', event)
      @active_case = nil
      return retire('taint', 'case-result') if tainted
      return retire(requested, 'requested') if requested

      decision, reason = wait_for_reset(directory, id, event.fetch('reset_token'))
      return retire(decision, reason) unless decision == 'continue'

      emit('reset-accepted', 'case_id' => id)
    end
    finish('complete', @failed ? 1 : 0, 'plan-complete')
  rescue SystemExit => error
    finish('tainted', 1, 'case-exited', 'case_id' => @active_case, 'case_process_exit' => error.status)
  rescue StandardError => error
    finish('tainted', 1, 'worker-error', 'case_id' => @active_case, 'error_type' => error.class.name)
  ensure
    signals.each { |signal, previous| Signal.trap(signal, previous) }
  end

  def finish(status, code, reason, details = {})
    emit('worker-finished', details.merge('status' => status, 'exit_code' => code, 'reason' => reason,
                                         'completed' => @completed))
    code
  end

  private

  def emit(type, details = {})
    @sequence += 1
    @events.write(JSON.generate(details.merge('type' => type, 'seq' => @sequence,
                                               'at' => Time.now.utc.iso8601(6))) + "\n")
    @events.flush
    @events.fsync
  end

  def retire(decision, reason)
    decision == 'stop' ? finish('stopped', 130, reason) : finish('tainted', 1, reason)
  end

  def requested_stop
    return 'taint' if File.exist?(File.join(@output, 'taint'))
    return 'stop' if @stop_requested || File.exist?(File.join(@output, 'stop'))
  end

  def wait_for_reset(directory, id, token)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + @reset_timeout
    path = File.join(directory, 'reset.json')
    loop do
      requested = requested_stop
      return [requested, 'requested'] if requested
      return ['taint', 'reset-timeout'] if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline

      begin
        ack = read_json(path, RESET_LIMIT)
        if ack.is_a?(Hash) && ack['case_id'] == id && ack['reset_token'] == token &&
           %w[continue stop taint].include?(ack['decision'])
          return [ack.fetch('decision'), 'host-reset']
        end
        return ['taint', 'invalid-reset']
      rescue Errno::ENOENT
        sleep 0.1
      rescue ProtocolError, JSON::ParserError, SystemCallError
        return ['taint', 'invalid-reset']
      end
    end
  end

  def read_json(path, limit)
    File.open(path, File::RDONLY | File::NOFOLLOW | File::NONBLOCK) do |file|
      raise ProtocolError unless file.stat.file?
      content = file.read(limit + 1).to_s
      raise ProtocolError if content.bytesize > limit

      JSON.parse(content)
    end
  end
end
