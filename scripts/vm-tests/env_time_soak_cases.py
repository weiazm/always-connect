"""Host side for C-08 (ENV-*), C-09 (TIME-*) and C-10 (SOAK-*) guest cases (DESIGN §148)."""

import os

import batch
import connected_cases
from lifecycle_cases import _file_absent, _guest_result, _host, _launch, _seed_hold_account
from protection_cases import root_observer
import sleep_fixture


ENV_CASES = frozenset(f"ENV-{number:02d}" for number in range(1, 9)) | frozenset({"ENV-10", "ENV-11"})
TIME_CASES = frozenset(f"TIME-{number:02d}" for number in range(1, 6))
SOAK_CASES = frozenset({"SOAK-01", "SOAK-02"})
CASES = ENV_CASES | TIME_CASES | SOAK_CASES
# ENV-01 and ENV-05 do not establish a CSTP tunnel; they run under root_observer +
# fault_worker + proxy fixture without a staged CSTP gateway.
NO_CSTP_CASES = frozenset({"ENV-01", "ENV-05"})
CSTP_CASES = CASES - NO_CSTP_CASES


def soak_cycles(default_cycles, env=None):
    source = os.environ if env is None else env
    raw = source.get("ALWAYSCONNECT_SOAK_CYCLES", "").strip()
    if not raw:
        return default_cycles
    try:
        value = int(raw, 10)
    except ValueError as error:
        raise ValueError(f"Invalid ALWAYSCONNECT_SOAK_CYCLES: {raw!r}") from error
    if value < 1:
        raise ValueError("ALWAYSCONNECT_SOAK_CYCLES must be a positive integer")
    return value


def _run_env_or_time(guest, output, case_id, *, cuts_network=False, cstp=True,
                     client_valid_seconds=None, timeout=280):
    host = _host()
    if _file_absent(guest, connected_cases.FAULT_WORKER):
        host.provision_fault_worker(guest)
    host.trust_fixture_certificate(guest)
    if cstp:
        with host.own_tunnel_fixture(guest, output, case_id,
                                     client_valid_seconds=client_valid_seconds), \
             root_observer(guest, output, case_id):
            _launch(guest, output, case_id)
            try:
                host.wait_for_guest_case(guest, case_id, output / "exit-code", timeout=timeout)
            finally:
                if cuts_network:
                    guest.connect(same_boot=True)
            return _guest_result(output, 5)
    _seed_hold_account(guest)
    try:
        with root_observer(guest, output, case_id):
            _launch(guest, output, case_id)
            try:
                host.wait_for_guest_case(guest, case_id, output / "exit-code", timeout=timeout)
            finally:
                if cuts_network:
                    guest.connect(same_boot=True)
            return _guest_result(output, 5)
    finally:
        try:
            guest.graphical_call("/usr/bin/security", "delete-generic-password",
                                 "-s", "com.alwaysconnect.app", "-a", "vm-fixture@account")
        except Exception:
            pass


def case_env_01(guest, output):
    return _run_env_or_time(guest, output, "ENV-01", cuts_network=True, cstp=False, timeout=260)


def case_env_02(guest, output):
    return _run_env_or_time(guest, output, "ENV-02", timeout=280)


def case_env_03(guest, output):
    return _run_env_or_time(guest, output, "ENV-03", cuts_network=True, timeout=280)


def case_env_04(guest, output):
    return _run_env_or_time(guest, output, "ENV-04", timeout=280)


def case_env_05(guest, output):
    return _run_env_or_time(guest, output, "ENV-05", cuts_network=True, cstp=False, timeout=260)


def case_env_06(guest, output):
    return _run_env_or_time(guest, output, "ENV-06", timeout=280)


def case_env_07(guest, output):
    return _run_env_or_time(guest, output, "ENV-07", timeout=280)


def case_env_08(guest, output):
    return _run_env_or_time(guest, output, "ENV-08", timeout=280)


def case_env_10(guest, output):
    return _run_env_or_time(guest, output, "ENV-10", cuts_network=True, timeout=450)


def case_env_11(guest, output):
    return _run_env_or_time(guest, output, "ENV-11", cuts_network=True, timeout=280)


def case_time_01(guest, output):
    return _run_env_or_time(guest, output, "TIME-01", timeout=280)


def case_time_02(guest, output):
    return _run_env_or_time(guest, output, "TIME-02", timeout=280)


def case_time_03(guest, output):
    return _run_env_or_time(guest, output, "TIME-03", timeout=280)


def case_time_04(guest, output):
    return _run_env_or_time(guest, output, "TIME-04", client_valid_seconds=65, timeout=280)


def case_time_05(guest, output):
    def watch(guest, output):
        sleep_fixture.watch_pause_requests(guest, output, timeout=340, approve_prompts=True)

    return connected_cases._run(guest, output, "TIME-05", link_fault=True, during=watch, timeout=360)


def _run_soak(guest, output, case_id, *, default_cycles, timeout):
    cycles = soak_cycles(default_cycles)
    batch.write_report(output / "soak-config.json", {"cycles": cycles})
    return _run_env_or_time(guest, output, case_id, timeout=timeout)


def case_soak_01(guest, output):
    return _run_soak(guest, output, "SOAK-01", default_cycles=20, timeout=540)


def case_soak_02(guest, output):
    return _run_soak(guest, output, "SOAK-02", default_cycles=200, timeout=3500)
