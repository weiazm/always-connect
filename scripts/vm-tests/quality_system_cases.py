"""Guest-only signed-build comparisons and log rotation checks."""

from contextlib import nullcontext
import json

from lifecycle_cases import APP_EXEC, _guest_result, _host, _observe_detached_case, _require, _seed_hold_account
from service_cases import _app_control_available, _bundle_installer, _open, _release, _version, _lower_release


PERFORMANCE_CASES = frozenset(("EGR-20", "SVC-06"))
LOG_DIR = "/Library/Logs/AlwaysConnect"
LOG_PREFIX = "vm-qe-log-fixture:"
LOG_LIMITS = {"helper": 4_000_000, "relay": 1_000_000, "app": 1_000_000}
METRICS = ("footprint_bytes", "cpu_percent", "idle_wakeups_per_second")


def _run(guest, output, case, variant, *, timeout):
    directory = output / variant
    directory.mkdir()
    host = _host()
    host.launch_detached(guest, "case", f"{case}/{variant}/result.json", case, graphical=True)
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
    with _observe_detached_case(guest, output, "OD-02"):
        _host().wait_for_guest_case(guest, "OD-02", output / "exit-code", timeout=135)
        return _guest_result(output, 5)


def _performance(guest, output, case):
    host = _host()
    version = (host.WORK / "input" / guest.inputs.rsplit("/", 1)[-1] / "app-version").read_text().strip()
    previous = _lower_release(version)
    fixture_dns = host.test_dns(guest) if case == "EGR-20" else nullcontext()
    with fixture_dns:
        if case == "EGR-20":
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
    _assert_perf(baseline, current, case)
    return result


def _assert_perf(baseline, current, case):
    # These are same-guest regression tolerances. Four samples cannot characterize a long soak.
    phases = ("idle",) if case == "SVC-06" else ("disabled", "protected_idle", "protected_active", "recovered")
    for phase in phases:
        active = phase == "protected_active"
        for process in ("app", "background_service"):
            previous, measured = (version[phase][process] for version in (baseline, current))
            limits = (12 * 1024**2 if process == "app" else 8 * 1024**2,
                      10 if active else 3, 40 if active else 15)
            for name, allowance in zip(METRICS, limits, strict=True):
                _require(measured["medians"][name] <= previous["medians"][name] + allowance,
                         f"{phase} {process} {name} exceeded the same-guest regression budget")
            growth = measured["samples"][-1]["footprint_bytes"] - measured["samples"][0]["footprint_bytes"]
            _require(growth <= limits[0], f"{phase} {process} footprint did not settle")
    if case == "EGR-20":
        for process in ("app", "background_service"):
            after = current["recovered"][process]["medians"]
            before = current["disabled"][process]["medians"]
            _require(after["footprint_bytes"] <= before["footprint_bytes"] + 8 * 1024**2,
                     f"{process} retained more than 8 MiB after the protected workload")


def case_egr_20(guest, output):
    return _performance(guest, output, "EGR-20")


def case_svc_06(guest, output):
    return _performance(guest, output, "SVC-06")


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


def case_diag_08(guest, output):
    _seed_account(guest)
    seeded = {name: int(_guest_log(guest, name, _LOG_SEED, str(limit), LOG_PREFIX))
              for name, limit in LOG_LIMITS.items()}
    _require(all(seeded[name] > limit for name, limit in LOG_LIMITS.items()), "The rotation threshold was not reached")
    with _observe_detached_case(guest, output, "DIAG-08"):
        _host().wait_for_guest_case(guest, "DIAG-08", output / "exit-code", timeout=545)
        outcome = _guest_result(output, 5)
    measured = {name: json.loads(_guest_log(guest, name, _LOG_READ, LOG_PREFIX)) for name in LOG_LIMITS}
    evidence = {"seeded_bytes": seeded, "after": measured, **outcome}
    _host().batch.write_report(output / "quality-observation.json", evidence)
    _require(measured["helper"]["rotation_logged"] and 0 < measured["helper"]["synthetic_bytes"] <= 1_000_000,
             "The background service did not trim its log and retain a bounded tail")
    for name in ("relay", "app"):
        _require(measured[name]["synthetic_bytes"] == 0, f"The {name} log did not roll over")
    for name, limit in LOG_LIMITS.items():
        _require(0 < measured[name]["bytes"] <= limit, f"The {name} log is outside its size limit")
    return evidence
