"""CLI boundary evidence that needs the guest's root-private read API."""

import json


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
    from lifecycle_cases import _fallback_idle, _file_absent, _host, _require

    _require(_file_absent(guest, _host().FALLBACK_FILE), "The guest has an active fallback registration")
    _require(_fallback_idle(guest), "The loaded fallback job has a process while idle")
    return {"registration_absent": True, "job_loaded": True, "launchctl_state": "not running", "pid_present": False}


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
