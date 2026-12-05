# Pure protocol checks. No guest entry point, subprocess, or network needed.
require 'minitest/autorun'
require 'tmpdir'
require_relative 'guest_batch_worker'

class GuestBatchWorkerTest < Minitest::Test
  def setup
    @root = Dir.mktmpdir('guest-batch-test-')
    @output = File.join(@root, 'output')
    Dir.mkdir(@output)
    @plan = File.join(@root, 'plan.json')
    @calls = []
  end

  def teardown
    FileUtils.remove_entry(@root)
  end

  def plan(ids = %w[CFG-02 CFG-03], **options)
    File.write(@plan, JSON.generate({ schema: 1, case_ids: ids, reset_timeout_sec: 2 }.merge(options)))
  end

  def run_worker(results = {})
    GuestBatchWorker.run(@plan, @output, available: ->(id) { %w[CFG-02 CFG-03 DNS-17].include?(id) },
                        output_root: @root, plan_roots: [@root]) do |path, id, dns_dir|
      @calls << [id, dns_dir]
      result = results.fetch(id, { 'status' => 'pass', 'observed' => { 'verified' => true } })
      GuestBatchWorker.write_atomic(path, JSON.generate(result) + "\n")
      result
    end
  end

  def events
    path = File.join(@output, 'events.jsonl')
    return [] unless File.file?(path)

    File.readlines(path).select { |line| line.end_with?("\n") }.map { |line| JSON.parse(line) }
  end

  def wait_case_finished(id)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 4
    loop do
      event = events.find { |row| row.values_at('type', 'case_id') == ['case-finished', id] }
      return event if event

      flunk "No case-finished event for #{id}" if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline
      sleep 0.01
    end
  end

  def reset(event, decision, token: event.fetch('reset_token'))
    case_id = event.fetch('case_id')
    path = File.join(@output, case_id, 'reset.json')
    GuestBatchWorker.write_atomic(path, JSON.generate(case_id: case_id, decision: decision, reset_token: token))
  end

  def test_sequential_results_commit_before_events_and_each_case_waits_for_host
    dns_dir = '/tmp/alwaysconnect-dns.Abc123xy'
    plan(system_dns_dir: dns_dir)
    first_result = { 'status' => 'fail', 'notes' => 'Fixture assertion', 'observed' => { 'exit' => 3 } }
    host = Thread.new do
      %w[CFG-02 CFG-03].each do |id|
        event = wait_case_finished(id)
        assert event.fetch('reset_required')
        path = File.join(@output, event.fetch('result'))
        result = JSON.parse(File.read(path))
        assert_equal event.fetch('status'), result.fetch('status')
        assert_equal event.fetch('exit_code').to_s, File.read(File.join(@output, id, 'exit-code')).strip
        assert_equal 0o600, File.stat(path).mode & 0o777
        refute File.exist?(File.join(@output, 'CFG-03')) if id == 'CFG-02'
        refute events.any? { |row| row['type'] == 'worker-finished' }
        reset(event, 'continue')
      end
    end

    assert_equal 1, run_worker('CFG-02' => first_result)
    host.value
    assert_equal [%w[CFG-02 CFG-03], [dns_dir, dns_dir]], @calls.transpose
    assert_equal first_result, JSON.parse(File.read(File.join(@output, 'CFG-02', 'result.json')))
    assert_equal %w[worker-started case-started case-finished reset-accepted case-started case-finished
                    reset-accepted worker-finished], events.map { |row| row.fetch('type') }
    assert_equal (1..8).to_a, events.map { |row| row.fetch('seq') }
    assert_equal ['complete', 1, 2], events.last.values_at('status', 'exit_code', 'completed')
    assert_equal 0o600, File.stat(File.join(@output, 'events.jsonl')).mode & 0o777
  end

  def test_stale_ack_taints_and_never_starts_the_next_case
    plan
    host = Thread.new { reset(wait_case_finished('CFG-02'), 'continue', token: 'stale-token') }
    assert_equal 1, run_worker
    host.value
    assert_equal ['tainted', 'invalid-reset'], events.last.values_at('status', 'reason')
    assert_equal [['CFG-02', nil]], @calls
    assert File.exist?(File.join(@output, 'CFG-02', 'result.json'))
  end

  def test_reset_timeout_keeps_completed_evidence
    plan(reset_timeout_sec: 1)
    assert_equal 1, run_worker
    assert_equal ['tainted', 'reset-timeout', 1], events.last.values_at('status', 'reason', 'completed')
    assert_equal [['CFG-02', nil]], @calls
    assert File.exist?(File.join(@output, 'CFG-02', 'result.json'))
  end

  def test_host_can_stop_or_taint_at_the_reset_gate
    { 'stop' => [130, 'stopped'], 'taint' => [1, 'tainted'] }.each do |decision, (exit_code, status)|
      plan
      host = Thread.new { reset(wait_case_finished('CFG-02'), decision) }
      assert_equal exit_code, run_worker
      host.value
      assert_equal [status, 'host-reset', 1], events.last.values_at('status', 'reason', 'completed')
      assert_equal [['CFG-02', nil]], @calls
      FileUtils.remove_entry(@output)
      Dir.mkdir(@output)
      @calls.clear
    end
  end

  def test_stop_marker_before_the_first_case
    plan
    File.write(File.join(@output, 'stop'), '')
    assert_equal 130, run_worker
    assert_empty @calls
    assert_equal %w[worker-started worker-finished], events.map { |row| row.fetch('type') }
    assert_equal ['stopped', 'requested', 0], events.last.values_at('status', 'reason', 'completed')
  end

  def test_cleanup_failure_or_blocked_result_retires_clone_without_reset
    [
      { 'status' => 'fail', 'stop_clone' => true, 'command_exit_code' => 1,
        'observed' => { 'before_cleanup' => { 'status' => 'pass' } } },
      { 'status' => 'blocked' }, { 'status' => 'inject-failed' }
    ].each do |result|
      plan
      assert_equal 1, run_worker('CFG-02' => result)
      assert_equal [['CFG-02', nil]], @calls
      case_event = events.find { |row| row['type'] == 'case-finished' }
      assert_equal [false, true], case_event.values_at('reset_required', 'stop_clone')
      assert_equal ['tainted', 'case-result'], events.last.values_at('status', 'reason')
      assert_equal result, JSON.parse(File.read(File.join(@output, 'CFG-02', 'result.json')))
      FileUtils.remove_entry(@output)
      Dir.mkdir(@output)
      @calls.clear
    end
  end

  def test_rejects_the_whole_plan_when_any_case_is_detached_unknown_or_unbounded
    [%w[CFG-02 DNS-17], %w[CFG-02 CFG-99], %w[CFG-02 CFG-02], ['../invalid'], [], Array.new(257, 'CFG-02')].each do |ids|
      plan(ids)
      assert_equal 2, run_worker
      assert_empty @calls
      assert_equal ['invalid-plan', 'plan-rejected'], events.last.values_at('status', 'reason')
      File.unlink(File.join(@output, 'events.jsonl'))
    end
  end

  def test_capabilities_filter_in_order_with_the_worker_predicate
    available = ->(id) { %w[CFG-02 CFG-03 DNS-17 DROP-01].include?(id) }
    supplied = %w[CFG-03 DNS-17 unknown DROP-01 CFG-99 CFG-02 CFG-03]
    assert_equal %w[CFG-03 CFG-02], GuestBatchWorker.eligible_ids(supplied, available: available)
    assert_equal [], GuestBatchWorker.eligible_ids([], available: available)
    assert_raises(GuestBatchWorker::ProtocolError) do
      GuestBatchWorker.eligible_ids(Array.new(257, 'CFG-02'), available: available)
    end
  end

  def test_reused_event_stream_is_rejected_without_overwriting_evidence
    plan(%w[CFG-02])
    File.write(File.join(@output, 'events.jsonl'), "prior evidence\n")
    _stdout, _stderr = capture_io { assert_equal 2, run_worker }
    assert_equal "prior evidence\n", File.read(File.join(@output, 'events.jsonl'))
    assert_empty @calls
  end
end
