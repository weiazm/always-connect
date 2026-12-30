"""Partition selected guest cases into clean-image or reusable work units."""

from dataclasses import dataclass
import math
import random


ISOLATED = {"fresh-clone", "fresh-base"}
SELF_MANAGED_DNS_FIXTURES = frozenset({"own_cstp", "public_net"})
# Clone creation to first case, measured on 2026-12-12 (spec/vm-speedup.md).
DEFAULT_CLONE_SETUP_SECONDS = 48
DEFAULT_CASE_SECONDS = 90
# Keep reusable units balanced across 2 slots while staying well under 60 clones.
MAX_CASES_PER_CLONE = {"own-cstp": 8, "own-cstp-console": 6}
DEFAULT_MAX_CASES_PER_CLONE = 14
TARGET_UNIT_SECONDS = 600


def self_managed_dns(rows):
    return any(bool(set(row.get("requires", ())) & SELF_MANAGED_DNS_FIXTURES) for row in rows)


def clone_count(rows):
    isolated = sum(row.get("isolation", "shared") in ISOLATED for row in rows)
    return isolated + (len(rows) > isolated)


def planned_clone_count(smoke, parallel, tail):
    total = 0
    for unit in (*smoke, *parallel, *tail):
        total += 1 if unit.reusable else len(unit.rows)
    return total


def estimated_seconds(rows, history=None):
    """Expected wall time of a work unit or group for longest-first ordering.

    Uses the last measured duration of each case, else its declared
    timeout, plus one clone setup for the shared part and per isolated case.
    """
    history = history or {}
    measured = history.get("cases", {})
    setup = history.get("clone_setup_seconds") or DEFAULT_CLONE_SETUP_SECONDS
    cases = sum(measured.get(row["id"], row.get("timeout_sec", DEFAULT_CASE_SECONDS)) for row in rows)
    return cases + setup * clone_count(rows)


@dataclass(frozen=True)
class Unit:
    name: str
    rows: tuple
    isolation: str

    @property
    def seconds(self):
        return sum(row["timeout_sec"] for row in self.rows)

    @property
    def reusable(self):
        return self.isolation not in ISOLATED


def _bucket(row):
    fixtures = set(row["requires"])
    if "own_cstp" in fixtures:
        if row["group"] == "ui" or "console" in fixtures:
            return "own-cstp-console"
        return "own-cstp"
    if "public_net" in fixtures:
        return "public-net"
    guest_dns = bool(fixtures & {"dns", "dns_control", "product_probe"})
    # A saved credential makes the App ask for the keychain. Cases that do not
    # expect that question must not share a guest with one (PRX-10).
    if "hysteria_vault" in fixtures:
        return "vault-dns" if guest_dns else "vault-system"
    if row["group"] == "ui" or "console" in fixtures:
        return "console-dns" if guest_dns else "console-system"
    if fixtures & {"tls_cert", "dns_control", "direct_origin"}:
        return "proxy-dns" if guest_dns else "proxy-system"
    return "control-dns" if guest_dns else "control-system"


def _case_seconds(row, history):
    measured = (history or {}).get("cases", {})
    return measured.get(row["id"], row.get("timeout_sec", DEFAULT_CASE_SECONDS))


def _chunk_reusable(name, members, history):
    max_cases = MAX_CASES_PER_CLONE.get(name, DEFAULT_MAX_CASES_PER_CLONE)
    total_sec = sum(_case_seconds(row, history) for row in members)
    chunks_by_count = math.ceil(len(members) / max_cases) if len(members) > max_cases else 1
    chunks_by_time = (
        math.ceil(total_sec / TARGET_UNIT_SECONDS)
        if len(members) >= 4 and total_sec > TARGET_UNIT_SECONDS * 1.25
        else 1
    )
    chunk_count = min(max(chunks_by_count, chunks_by_time), max(1, len(members) // 2))
    if chunk_count <= 1:
        return [(name, members)]
    size = math.ceil(len(members) / chunk_count)
    return [
        (f"{name}-{index}", members[offset:offset + size])
        for index, offset in enumerate(range(0, len(members), size), 1)
    ]


def _units(rows, wave, per_case=False, history=None, rng=None):
    buckets = {}
    for row in rows:
        isolation = row["isolation"]
        if isolation == "fresh-base" or per_case and isolation == "fresh-clone":
            # Installation and uninstall cases can consume the entire guest.
            key = (row["id"], isolation)
        elif isolation == "fresh-clone":
            key = (row["group"], isolation)
        elif wave in ("smoke", "service"):
            key = (wave, "shared")
        else:
            key = (_bucket(row), "shared")
        buckets.setdefault(key, []).append(row)
    planned = []
    for (name, isolation), members in buckets.items():
        ordered = list(members)
        if rng is not None and len(ordered) > 1 and isolation not in ISOLATED:
            rng.shuffle(ordered)
        if isolation not in ISOLATED and wave == "guest":
            for chunk_name, chunk_rows in _chunk_reusable(name, ordered, history):
                planned.append(Unit(f"{wave}-{chunk_name}-{isolation}", tuple(chunk_rows), isolation))
        else:
            planned.append(Unit(f"{wave}-{name}-{isolation}", tuple(ordered), isolation))
    return planned


def waves(rows, history=None, *, per_case=False, order_seed=None):
    """per_case lets a short list of isolated cases use both guest slots."""
    rng = random.Random(order_seed) if order_seed is not None else None
    smoke, parallel, tail = [], [], []
    for row in rows:
        if row["group"] == "smoke":
            smoke.append(row)
        elif row["group"] == "service-security":
            tail.append(row)
        else:
            parallel.append(row)
    return (_units(smoke, "smoke", history=history, rng=rng),
            sorted(_units(parallel, "guest", per_case, history=history, rng=rng),
                   key=lambda unit: (-estimated_seconds(unit.rows, history), unit.name)),
            _units(tail, "service", history=history, rng=rng))
