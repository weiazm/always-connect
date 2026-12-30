"""Host side for CHAOS-01 randomized combination drill (DESIGN §141)."""

import os

import batch
import connected_cases
from lifecycle_cases import _file_absent, _guest_result, _host, _launch
from protection_cases import root_observer


CASES = frozenset({"CHAOS-01"})
DEFAULT_SEED = 20261229
DEFAULT_TOTAL_STEPS = 14
DEFAULT_OVERLAP_RATE = 0.5


def parse_overlap_flag(raw):
    text = (raw or "").strip().lower()
    if not text or text in ("0", "false", "no", "off"):
        return False
    if text in ("1", "true", "yes", "on"):
        return True
    raise ValueError(f"Invalid ALWAYSCONNECT_CHAOS_OVERLAP: {raw!r}")


def parse_overlap_rate(raw):
    text = (raw or "").strip()
    if not text:
        return None
    try:
        value = float(text)
    except ValueError as error:
        raise ValueError(f"Invalid ALWAYSCONNECT_CHAOS_OVERLAP_RATE: {raw!r}") from error
    if not (0.0 < value <= 1.0):
        raise ValueError("ALWAYSCONNECT_CHAOS_OVERLAP_RATE must be in (0.0, 1.0]")
    return round(value, 3)


def parse_skip_steps(raw):
    """Parse a comma-separated list of 1-based step numbers to skip (e.g. '3,5')."""
    text = (raw or "").strip()
    if not text:
        return []
    values = []
    for part in text.split(","):
        token = part.strip()
        if not token:
            raise ValueError(f"Empty step number in ALWAYSCONNECT_CHAOS_SKIP: {raw!r}")
        try:
            number = int(token, 10)
        except ValueError as error:
            raise ValueError(f"Invalid step number in ALWAYSCONNECT_CHAOS_SKIP: {token!r}") from error
        if number < 1:
            raise ValueError("ALWAYSCONNECT_CHAOS_SKIP step numbers must be positive integers")
        values.append(number)
    return sorted(set(values))


def chaos_parameters(env=None):
    """Parse seed, optional replay step limit, and optional skip list from env."""
    source = os.environ if env is None else env
    raw_seed = source.get("ALWAYSCONNECT_CHAOS_SEED", "").strip()
    if raw_seed:
        try:
            seed = int(raw_seed, 10)
        except ValueError as error:
            raise ValueError(f"Invalid ALWAYSCONNECT_CHAOS_SEED: {raw_seed!r}") from error
    else:
        seed = DEFAULT_SEED

    raw_steps = source.get("ALWAYSCONNECT_CHAOS_STEPS", "").strip()
    if raw_steps:
        try:
            max_steps = int(raw_steps, 10)
        except ValueError as error:
            raise ValueError(f"Invalid ALWAYSCONNECT_CHAOS_STEPS: {raw_steps!r}") from error
        if max_steps < 1:
            raise ValueError("ALWAYSCONNECT_CHAOS_STEPS must be a positive integer")
    else:
        max_steps = None

    skip_steps = parse_skip_steps(source.get("ALWAYSCONNECT_CHAOS_SKIP", ""))
    overlap_rate = parse_overlap_rate(source.get("ALWAYSCONNECT_CHAOS_OVERLAP_RATE", ""))
    overlap = parse_overlap_flag(source.get("ALWAYSCONNECT_CHAOS_OVERLAP", "")) or (overlap_rate is not None)
    return {
        "seed": seed,
        "total_steps": DEFAULT_TOTAL_STEPS,
        "max_steps": max_steps,
        "skip_steps": skip_steps,
        "overlap": overlap,
        "overlap_rate": (overlap_rate if overlap_rate is not None else DEFAULT_OVERLAP_RATE) if overlap else 0.0,
    }


def case_chaos_01(guest, output):
    host = _host()
    config = chaos_parameters()
    batch.write_report(output / "chaos-config.json", config)
    if _file_absent(guest, connected_cases.FAULT_WORKER):
        host.provision_fault_worker(guest)
    host.trust_fixture_certificate(guest)
    with host.own_tunnel_fixture(guest, output, "CHAOS-01"), root_observer(guest, output, "CHAOS-01"):
        _launch(guest, output, "CHAOS-01")
        try:
            host.wait_for_guest_case(guest, "CHAOS-01", output / "exit-code", timeout=475)
        finally:
            guest.connect(same_boot=True)
        return _guest_result(output, 5)
