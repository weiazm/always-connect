"""CLI boundary evidence that needs the guest's root-private read API."""

import json


IMM_04_LOG = "/Library/Logs/AlwaysConnect/helper.log"
IMM_04_LOG_COUNTS = r'''
NR > after && $2 == "reroute:" && / dns=(true|false) cut=[0-9]+ failed=[0-9]+ / {
    attempts++
    if ($0 ~ / dns=true /) {
        flushes++
        if (index(substr($0, 1, index($0, " dns=") - 1), "分流规则改变")) rule_flushes++
    }
}
END { print NR+0, attempts+0, flushes+0, rule_flushes+0 }
'''


def _imm_04_log_numbers(guest, executable, *args, count):
    from lifecycle_cases import _require

    fields = guest.root(executable, *args, IMM_04_LOG).stdout.split()
    _require(len(fields) == count and all(field.isdecimal() for field in fields),
             "Could not read authenticated numeric evidence from the guest helper log")
    return tuple(map(int, fields))


def case_imm_04(guest, output):
    from lifecycle_cases import (
        HELPER, GuestCaseFailure, _await_file, _guest_result, _job_pid, _observe_detached_case, _require,
    )

    case_id = "IMM-04"
    with _observe_detached_case(guest, output, case_id):
        _await_file(output, "ready", 45)
        before_pid = _job_pid(guest, HELPER)
        _require(before_pid is not None, "The guest background service was idle before the burst")
        device, inode, size = _imm_04_log_numbers(guest, "/usr/bin/stat", "-f", "%d %i %z", count=3)
        line, _, setup_flushes, _ = _imm_04_log_numbers(
            guest, "/usr/bin/awk", "-v", "after=0", IMM_04_LOG_COUNTS, count=4)
        _require(setup_flushes > 0, "No successful reroute record in the guest helper log before the burst")
        (output / "start-burst").touch(exist_ok=False)

        _await_file(output, "burst-finished", 35)
        end_line, attempts, flushes, rule_flushes = _imm_04_log_numbers(
            guest, "/usr/bin/awk", "-v", f"after={line}", IMM_04_LOG_COUNTS, count=4)
        after_device, after_inode, after_size = _imm_04_log_numbers(
            guest, "/usr/bin/stat", "-f", "%d %i %z", count=3)
        after_pid = _job_pid(guest, HELPER)
        (output / "log-observed").touch(exist_ok=False)
        observed = _guest_result(output)
        observed.update(helper_pid_before=before_pid, helper_pid_after=after_pid,
                        reroute_attempts=attempts, dns_flushes=flushes, rule_dns_flushes=rule_flushes)
        if after_pid != before_pid:
            raise GuestCaseFailure(case_id, {"status": "fail", "observed": observed,
                                            "notes": "The guest background service PID changed during the burst"})
        if (after_device, after_inode) != (device, inode) or after_size < size or end_line < line:
            raise GuestCaseFailure(case_id, {"status": "blocked", "observed": observed,
                                            "notes": "The guest helper log changed identity or was truncated"})
        if flushes > 20:
            raise GuestCaseFailure(case_id, {"status": "fail", "observed": observed,
                                            "notes": "The helper log recorded more DNS flushes than rule changes"})
        return observed


def case_run_08(guest, output):
    from lifecycle_cases import (
        FALLBACK_ONLINE, _await_file, _boot, _expect_fallback_events, _fallback_clean,
        _file_absent, _guest_result, _guest_time, _host, _https, _launch, _lease, _require,
    )

    host = _host()
    with host.test_dns(guest, product_probe=True):
        _require(_fallback_clean(guest), "The guest already has an active fallback")
        since = _guest_time(guest, "+%Y-%m-%d %H:%M:%S")
        boot = _boot(guest)
        started = int(_guest_time(guest))
        _launch(guest, output, "RUN-08")
        _await_file(output, "abandoned", 20)
        deadline = _lease(guest, boot)
        _require(60 <= deadline - started <= 80, "The guarded invocation did not arm a 60-second registration")

        def past_observation_window():
            now = int(_guest_time(guest))
            return now if now >= deadline + 30 else None

        observed_at = host.await_condition(100, "The deadline and 30-second observation window did not elapse",
                                           past_observation_window)
        _require(_fallback_clean(guest), "The online fallback did not retire its deadline and exit")
        logs = _expect_fallback_events(guest, since, (FALLBACK_ONLINE,))
        _https(guest)
        (output / "fallback-observed").touch()
        observed = _guest_result(output, 55)
        _require(_file_absent(guest, host.FALLBACK_FILE), "RUN-01 left a root-private deadline")
        return {
            **observed,
            **logs,
            "fallback_deadline": deadline,
            "deadline_checked_at": observed_at,
            "run_01_deadline_removed": True,
        }


def case_fb_05(guest, _output):
    from lifecycle_cases import _fallback_is_clean, _fallback_status, _require

    status = _fallback_status(guest)
    _require(_fallback_is_clean(status), f"The loaded fallback job was not idle: {status}")
    return {**status, "registration_absent": True, "job_loaded": True, "pid_present": False}


def case_run_17(guest, _output):
    from lifecycle_cases import HELPER, _fallback_clean, _file_absent, _host, _https, _job_pid, _require

    host = _host()
    key = "general.approval_card"

    def approval(text):
        reply = json.loads(text)
        result = reply["result"]
        _require(reply["ok"] is True and result["key"] == key and type(result["value"]) is bool,
                 "Invalid approval card preference reply")
        return result["value"]

    def current_setting():
        result = guest.call(guest.cli, "--json", "config", "get", key, capture_output=True, timeout=10)
        return approval(result.stdout)

    script = r"""
set -eu
/usr/bin/sudo -S -p '' /bin/launchctl kickstart -k "$1" >/dev/null
"$2" config set "$3" "$4" >/dev/null
"$2" --json config get "$3"
"""
    with host.test_dns(guest, product_probe=True):
        _require(_fallback_clean(guest), "The guest already has an active fallback")
        old = _job_pid(guest, HELPER)
        _require(old is not None, "Expected a running background service before the guarded restart")
        before = current_setting()
        changed = not before
        # SSH forwards the synthetic guest password via stdin to the guarded child.
        reply = guest.call(guest.cli, "run", "--timeout", "45", "--max-offline", "45", "--",
                           "/bin/sh", "-c", script, "sh", HELPER, guest.cli, key, str(changed).lower(),
                           input=host.password() + "\n", capture_output=True, timeout=105)
        _require(reply.returncode == 0 and approval(reply.stdout) is changed,
                 "The guarded child did not exit zero after writing the new preference")
        cleanup_warnings = ("设置回滚失败", "未能确认外网恢复", "无法撤销系统断网兜底")
        _require(not any(warning in reply.stderr for warning in cleanup_warnings),
                 "The guarded restart reported a cleanup failure")
        new = _job_pid(guest, HELPER)
        _require(new is not None and new != old, "The guarded command did not restart the background service")
        _require(current_setting() is before, "The guarded restart did not restore the preference")
        http = _https(guest)
        _require(_file_absent(guest, host.FALLBACK_FILE), "The guarded restart left a root-private deadline")
        return {"run_exit": reply.returncode, "helper_restarted": True, "setting_restored": True,
                "https_status": http, "deadline_removed": True}
