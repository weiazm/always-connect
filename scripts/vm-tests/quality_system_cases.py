"""Guest-only signed-build comparisons and log rotation checks."""

import json

from lifecycle_cases import APP_EXEC, _guest_result, _host, _observe_detached_case, _require, _seed_hold_account
from service_cases import _app_control_available, _bundle_installer, _open, _release, _version, _lower_release


PERFORMANCE_CASES = frozenset(("PERF-01",))
LOG_DIR = "/Library/Logs/AlwaysConnect"
LOG_PREFIX = "vm-qe-log-fixture:"
LOG_LIMITS = {"helper": 4_000_000, "relay": 1_000_000, "app": 1_000_000}
METRICS = ("footprint_bytes", "cpu_percent", "idle_wakeups_per_second")


def _run(guest, output, case, variant, *, timeout):
    directory = output / variant
    directory.mkdir()
    host = _host()
    host.launch_detached(guest, "case", f"{output.name}/{variant}/result.json", case, graphical=True)
    host.wait_for_guest_case(guest, case, directory / "exit-code", timeout=timeout)
    return _guest_result(directory, 5)


def _seed_account(guest):
    account = "vm-fixture@account"
    guest.graphical_call("/usr/bin/security", "add-generic-password", "-U",
                         "-s", "com.alwaysconnect.app", "-a", "vault", "-G", json.dumps([account]),
                         "-w", json.dumps({account: "synthetic-vm-password"}), "-T", APP_EXEC)
    guest.graphical_call("/usr/bin/defaults", "write", "group.com.alwaysconnect.app",
                         "username", "-string", "vm-fixture")


def case_od_02(guest, output):
    _seed_hold_account(guest)
    guest.graphical_call("/usr/bin/defaults", "write", "group.com.alwaysconnect.app",
                         "username", "-string", "vm-fixture")
    try:
        with _observe_detached_case(guest, output, "OD-02"):
            _host().wait_for_guest_case(guest, "OD-02", output / "exit-code", timeout=135)
            return _guest_result(output, 5)
    finally:
        guest.graphical_call("/bin/sh", "-c",
                             '/usr/bin/security delete-generic-password -s com.alwaysconnect.app -a vm-fixture@account >/dev/null 2>&1 || true')
        guest.graphical_call("/bin/sh", "-c",
                             '/usr/bin/defaults delete group.com.alwaysconnect.app username >/dev/null 2>&1 || true')


def _run_perf_comparison(guest, output, case="PERF-01"):
    host = _host()
    version = (host.WORK / "input" / guest.inputs.rsplit("/", 1)[-1] / "app-version").read_text().strip()
    previous = _lower_release(version)
    with host.test_dns(guest):
        host.trust_fixture_certificate(guest)
        _bundle_installer(guest, _release(guest, previous), previous[1:])
        _open(guest)
        host.await_condition(25, "The preceding release did not start", lambda: _app_control_available(guest))
        _require(host.install(guest, app_already_open=True) == previous[1:], "The preceding signed build did not verify")
        baseline = _run(guest, output, case, "previous", timeout=75)
        _bundle_installer(guest, guest.inputs, version)
        _open(guest)
        host.await_condition(25, "The candidate did not start", lambda: _app_control_available(guest))
        _require(host.install(guest, app_already_open=True) == version and _version(guest) == version,
                 "The signed candidate did not verify")
        current = _run(guest, output, case, "candidate", timeout=75)
    result = {"previous_version": previous[1:], "candidate_version": version, "samples_per_phase": 4,
              "sample_interval_seconds": 1, "previous": baseline, "candidate": current}
    host.batch.write_report(output / "quality-observation.json", result)
    _assert_perf(baseline, current)
    return result


def _assert_perf(baseline, current):
    # These are same-guest regression tolerances. Four samples cannot characterize a long soak.
    # Idle medians were 0-2 wakeups a second and 0.0 % on 2026-12-22: a timer
    # left running ten times a second has to show.
    for phase in ("disabled", "protected_idle", "protected_active", "recovered"):
        active = phase == "protected_active"
        for process in ("app", "background_service"):
            previous, measured = (version[phase][process] for version in (baseline, current))
            limits = (12 * 1024**2 if process == "app" else 8 * 1024**2,
                      10 if active else 1, 40 if active else 6)
            for name, allowance in zip(METRICS, limits, strict=True):
                _require(measured["medians"][name] <= previous["medians"][name] + allowance,
                         f"{phase} {process} {name} exceeded the same-guest regression budget")
            growth = measured["samples"][-1]["footprint_bytes"] - measured["samples"][0]["footprint_bytes"]
            _require(growth <= limits[0], f"{phase} {process} footprint did not settle")
    for process in ("app", "background_service"):
        after = current["recovered"][process]["medians"]
        before = current["disabled"][process]["medians"]
        _require(after["footprint_bytes"] <= before["footprint_bytes"] + 8 * 1024**2,
                 f"{process} retained more than 8 MiB after the protected workload")


_LOG_SEED = r"""
directory, name, limit, prefix = ARGV
Dir.mkdir(directory, 0700) unless File.directory?(directory)
path = File.join(directory, name + '.log')
line = prefix + ' x' * 300 + "\n"
flags = File::WRONLY | File::CREAT | File::APPEND | File::NOFOLLOW
File.open(path, flags, 0600) do |file|
  ((Integer(limit) + line.bytesize) / line.bytesize).times { file.write(line) }
  file.flush
  puts file.size
end
"""

_LOG_READ = r"""
require 'json'
directory, name, prefix = ARGV
path = File.join(directory, name + '.log')
File.open(path, File::RDONLY | File::NOFOLLOW) do |file|
  synthetic = 0
  rotation_logged = false
  file.each_line do |line|
    synthetic += line.bytesize if line.start_with?(prefix)
    rotation_logged ||= line.include?('log trimmed: was')
  end
  puts JSON.generate(bytes: file.size, synthetic_bytes: synthetic, rotation_logged: rotation_logged)
end
"""


def _guest_log(guest, name, code, *args):
    if name == "helper":
        reply = guest.root("/usr/bin/ruby", "-e", code, LOG_DIR, name, *args, timeout=18)
    else:
        reply = guest.graphical_call(
            "/bin/sh", "-c", 'code=$1; name=$2; shift 2; exec /usr/bin/ruby -e "$code" "$HOME/Library/Logs/AlwaysConnect" "$name" "$@"',
            "sh", code, name, *args, timeout=18)
    return reply.stdout.strip()
