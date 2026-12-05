# Loaded by guest.rb for the CLI-running boundary cases.
require 'securerandom'

def cli_case_abandon_snapshot
  snapshots = smoke_run_snapshots
  check(snapshots.size == 1, 'Expected one abandoned run snapshot directory')
  path = File.join(snapshots.first, 'snapshot.json')
  file = File.lstat(path)
  check(file.file? && file.uid == Process.uid && (file.mode & 0o7777) == 0o600 && file.size.positive?,
        'The abandoned run snapshot was not a private 0600 file')
  path
end

def cli_case_abandon_run(scratch)
  pid = Process.spawn(CLI, 'run', '--timeout', '30', '--max-offline', '30', '--', '/bin/sleep', '60',
                      in: File::NULL, out: File::NULL, err: File.join(scratch, 'abandon-stderr'))
  begin
    wait_until(10, 'The guarded 60-second sleep did not start') do
      output, _, process = Open3.capture3('/usr/bin/pgrep', '-P', pid.to_s, '-fx', '/bin/sleep 60')
      check([0, 1].include?(process.exitstatus), 'Could not inspect the guarded child')
      process.success? && output.strip.match?(/\A[1-9]\d*\z/)
    end
    cli_case_abandon_snapshot
    Process.kill('KILL', pid)
    _, outcome = Process.wait2(pid)
    pid = nil
    check(outcome.termsig == Signal.list.fetch('KILL'), 'The run process did not terminate by SIGKILL')
  ensure
    if pid
      cli_case_kill(pid, 'TERM')
      cli_case_wait_pid(pid, 35)
    end
  end
end

public def case_run_08(scratch)
  id = 'RUN-08'
  lifecycle_require_host(id)
  cli_case_direct
  check(smoke_run_snapshots.empty?, 'An earlier run left a rollback snapshot')
  cli_case_abandon_run(scratch)
  abandoned = cli_case_abandon_snapshot
  lifecycle_mark(id, 'abandoned')
  lifecycle_wait(id, 'fallback-observed', 120)
  check(cli_case_abandon_snapshot == abandoned, 'The abandoned snapshot changed before verification')

  # Preserve the audited file in the private control directory and retire its
  # active-run name so RUN-01 can assert that it leaves no run snapshots.
  saved_dir = File.join(CONTROL_DIR, "abandoned-run-#{SecureRandom.uuid}")
  File.rename(File.dirname(abandoned), saved_dir)
  saved = File.join(saved_dir, 'snapshot.json')
  metadata = File.lstat(saved)
  check(metadata.file? && metadata.uid == Process.uid && (metadata.mode & 0o7777) == 0o600,
        'The preserved snapshot was not private')
  smoke = case_run_01(scratch)
  { signal: 'SIGKILL', snapshot_mode: '0600',
    abandoned_snapshot: File.join('control', File.basename(File.dirname(abandoned)), 'snapshot.json'),
    preserved_snapshot: File.join('control', File.basename(saved_dir), 'snapshot.json'), run_01: smoke }
end
