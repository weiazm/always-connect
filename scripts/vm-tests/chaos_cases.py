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
RELEASE_SEEDS = (20261229, 20261230, 20261231, 20270101, 20270102, 20270103)
LONG_OVERLAP_SEEDS = tuple(20270201 + offset for offset in range(20))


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


def chaos_seed_plan(env=None):
    """Return list of chaos_parameters dicts for single-seed, release (6), or long (20 overlap) runs."""
    source = os.environ if env is None else env
    raw_seeds = source.get("ALWAYSCONNECT_CHAOS_SEEDS", "").strip()
    if raw_seeds:
        seeds = []
        for token in raw_seeds.split(","):
            item = token.strip()
            if not item:
                raise ValueError(f"Empty seed in ALWAYSCONNECT_CHAOS_SEEDS: {raw_seeds!r}")
            seeds.append(int(item, 10))
        base = chaos_parameters(source)
        return [{**base, "seed": seed} for seed in seeds]
    if source.get("ALWAYSCONNECT_CHAOS_SEED", "").strip():
        return [chaos_parameters(source)]
    tier = source.get("ALWAYSCONNECT_CHAOS_TIER", "").strip().lower()
    if tier == "release":
        base = chaos_parameters(source)
        return [{**base, "seed": seed} for seed in RELEASE_SEEDS]
    if tier == "long":
        base = chaos_parameters(source)
        rate = base["overlap_rate"] if base["overlap"] else DEFAULT_OVERLAP_RATE
        return [{**base, "seed": seed, "overlap": True, "overlap_rate": rate} for seed in LONG_OVERLAP_SEEDS]
    return [chaos_parameters(source)]


def case_chaos_01(guest, output):
    host = _host()
    plans = chaos_seed_plan()
    if _file_absent(guest, connected_cases.FAULT_WORKER):
        host.provision_fault_worker(guest)
    host.trust_fixture_certificate(guest)
    if len(plans) == 1:
        config = plans[0]
        batch.write_report(output / "chaos-config.json", config)
        with host.own_tunnel_fixture(guest, output, "CHAOS-01"), root_observer(guest, output, "CHAOS-01"):
            _launch(guest, output, "CHAOS-01")
            try:
                host.wait_for_guest_case(guest, "CHAOS-01", output / "exit-code", timeout=475)
            finally:
                guest.connect(same_boot=True)
            return _guest_result(output, 5)

    continue_on_fail = parse_overlap_flag(os.environ.get("ALWAYSCONNECT_CHAOS_CONTINUE_ON_FAIL", ""))
    seed_results = []
    failures = []
    for index, config in enumerate(plans, 1):
        seed_dir = output / f"seed-{config['seed']}"
        seed_dir.mkdir(parents=True, exist_ok=True)
        for stale in list(output.iterdir()):
            if stale.is_file() or stale.is_symlink():
                stale.unlink(missing_ok=True)
        batch.write_report(output / "chaos-config.json", config)
        batch.write_report(seed_dir / "chaos-config.json", config)
        try:
            with host.own_tunnel_fixture(guest, output, "CHAOS-01"), root_observer(guest, output, "CHAOS-01"):
                _launch(guest, output, "CHAOS-01")
                try:
                    host.wait_for_guest_case(guest, "CHAOS-01", output / "exit-code", timeout=475)
                finally:
                    guest.connect(same_boot=True)
                observed = _guest_result(output, 5)
        except Exception as error:
            for artifact in ("chaos-failure.json", "result.json", "guest.log"):
                src = output / artifact
                if src.is_file():
                    (seed_dir / artifact).write_bytes(src.read_bytes())
            if not continue_on_fail:
                raise
            detail = str(error).strip().splitlines()[0] if str(error).strip() else type(error).__name__
            failures.append({"index": index, "seed": config["seed"], "error": detail})
            seed_results.append({
                "index": index,
                "seed": config["seed"],
                "overlap": config["overlap"],
                "status": "fail",
                "error": detail,
            })
            continue
        batch.write_report(seed_dir / "observed.json", observed)
        seed_results.append({
            "index": index,
            "seed": config["seed"],
            "overlap": config["overlap"],
            "status": "pass",
            "steps_completed": observed.get("steps_completed"),
        })
    summary = {
        "seeds_total": len(plans),
        "seeds_passed": sum(1 for item in seed_results if item.get("status") == "pass"),
        "seeds_failed": len(failures),
        "overlap": any(item["overlap"] for item in plans),
        "seeds": seed_results,
    }
    if failures:
        batch.write_report(output / "chaos-sweep-summary.json", summary)
        if not continue_on_fail:
            brief = ", ".join(f"{item['seed']}({item['error'][:100]})" for item in failures)
            raise RuntimeError(f"CHAOS-01 sweep had {len(failures)}/{len(plans)} failing seeds: {brief}")
    return summary
