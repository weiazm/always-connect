require 'open3'

def require_guest
  virtual, probe = Open3.capture2e('/usr/sbin/sysctl', '-n', 'kern.hv_vmm_present')
  marker = File.expand_path('~/.alwaysconnect-test-guest')
  stat = File.lstat(marker) if probe.success? && virtual.strip == '1' && !Process.euid.zero?
  return if stat && stat.file? && stat.uid == Process.euid && (stat.mode & 0o777) == 0o600 &&
            File.read(marker) == "alwaysconnect-test-guest\n"

  warn 'This entry point requires the dedicated virtual machine and test account.'
  exit 2
rescue Errno::ENOENT
  warn 'The dedicated virtual machine marker is missing.'
  exit 2
end
