"""Python orchestration helpers for the unified fault-injection command stubs.

Import from any test batch (甲/乙/丙/丁) to:
  1. Install all 8 controllable stubs into a scratch ALWAYSCONNECT_TEST_ROOT.
  2. Record a baseline flow's external command trace (`stub-trace.jsonl`).
  3. Generate per-call fault plans automatically (slow / fail / hang / fake_success /
     kill_before / kill_after) with zero hand-written combinatorics.
  4. Inspect stateful PF, IPv4 route table, scutil, ifconfig, and check V1/V2/V5.
"""
from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path
from typing import Any, Iterable

TOOLS = (
    "pfctl",
    "route",
    "netstat",
    "scutil",
    "ifconfig",
    "openconnect",
    "managed-proxy",
    "route-helper",
)

ALL_FAULT_MODES = (
    "slow",
    "fail",
    "hang",
    "fake_success",
    "kill_before",
    "kill_after",
)

STUB_CORE = Path(__file__).resolve().parent / "stub_core.py"


def install_stubs(
    root: Path | str,
    initial_routes: list[dict[str, Any]] | None = None,
    helper_pid: int | None = None,
    python_bin: str | None = None,
) -> Path:
    """Install executable wrappers for all 8 tools under `root` and seed state."""
    root_path = Path(root).resolve()
    root_path.mkdir(parents=True, exist_ok=True)
    (root_path / "support").mkdir(parents=True, exist_ok=True)
    py = python_bin or sys.executable or "/usr/bin/python3"

    for tool in TOOLS:
        wrapper = root_path / tool
        wrapper.write_text(
            f"#!/bin/sh\nexec '{py}' '{STUB_CORE}' '{root_path}' '{tool}' \"$@\"\n",
            encoding="utf-8",
        )
        wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    if initial_routes is not None:
        (root_path / "fake-routes.json").write_text(
            json.dumps(
                {
                    "routes": initial_routes,
                    "interfaces": {
                        "en0": {"network": "192.0.2.0/24", "ip": "192.0.2.10", "link": "link#4"},
                        "lo0": {"network": "127.0.0.0/8", "ip": "127.0.0.1", "link": "link#1"},
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    if helper_pid is not None:
        (root_path / "helper.pid").write_text(f"{helper_pid}\n", encoding="utf-8")

    return root_path


def set_faults(root: Path | str, rules: list[dict[str, Any]]) -> None:
    root_path = Path(root)
    (root_path / "fault-fired.json").write_text("[]\n", encoding="utf-8")
    tmp = root_path / f"fault-rules.json.tmp.{os.getpid()}"
    tmp.write_text(json.dumps(rules, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, root_path / "fault-rules.json")


def clear_faults(root: Path | str) -> None:
    root_path = Path(root)
    for name in ("fault-rules.json", "fault-fired.json"):
        p = root_path / name
        if p.exists():
            p.unlink()


def load_trace(root: Path | str) -> list[dict[str, Any]]:
    trace_path = Path(root) / "stub-trace.jsonl"
    if not trace_path.is_file():
        return []
    out: list[dict[str, Any]] = []
    for line in trace_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def generate_per_call_faults(
    trace: list[dict[str, Any]],
    modes: Iterable[str] = ALL_FAULT_MODES,
    tools: Iterable[str] | None = None,
    ops: Iterable[str] | None = None,
    slow_delay_sec: float = 0.5,
    hang_delay_sec: float = 10.0,
) -> list[dict[str, Any]]:
    """Expand a recorded normal-flow trace into one fault injection rule per (call, mode)."""
    tool_filter = set(tools) if tools is not None else None
    op_filter = set(ops) if ops is not None else None
    plans: list[dict[str, Any]] = []
    for rec in trace:
        tool = rec["tool"]
        op = rec["op"]
        tool_seq = int(rec["tool_seq"])
        if tool_filter is not None and tool not in tool_filter:
            continue
        if op_filter is not None and op not in op_filter:
            continue
        for mode in modes:
            rule: dict[str, Any] = {
                "id": f"{tool}#{tool_seq}:{op}:{mode}",
                "tool": tool,
                "tool_seq": tool_seq,
                "op": op,
                "mode": mode,
                "once": True,
            }
            if mode == "slow":
                rule["delay_sec"] = slow_delay_sec
            elif mode == "hang":
                rule["delay_sec"] = hang_delay_sec
            elif mode == "fail":
                rule["exit_code"] = 1
                rule["stderr"] = f"injected failure on {tool}#{tool_seq} ({op})"
            plans.append(rule)
    return plans


def read_pf_state(root: Path | str) -> dict[str, Any]:
    root_path = Path(root)
    pf_path = root_path / "pf-state.json"
    st = json.loads(pf_path.read_text(encoding="utf-8")) if pf_path.is_file() else {}
    rules_path = root_path / "current.rules"
    st["current_rules"] = rules_path.read_text(encoding="utf-8") if rules_path.is_file() else ""
    timeline_path = root_path / "pf-timeline.jsonl"
    st["timeline"] = (
        [json.loads(line) for line in timeline_path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if timeline_path.is_file()
        else []
    )
    return st


def read_route_table(root: Path | str) -> list[dict[str, Any]]:
    path = Path(root) / "fake-routes.json"
    if not path.is_file():
        return []
    return list(json.loads(path.read_text(encoding="utf-8")).get("routes", []))


def read_scutil_state(root: Path | str) -> dict[str, Any]:
    path = Path(root) / "fake-scutil.json"
    if not path.is_file():
        return {}
    return dict(json.loads(path.read_text(encoding="utf-8")).get("keys", {}))


def read_ifconfig_state(root: Path | str) -> dict[str, Any]:
    path = Path(root) / "fake-ifconfig.json"
    if not path.is_file():
        return {}
    return dict(json.loads(path.read_text(encoding="utf-8")))


def verify_v1_no_pf_gap(root: Path | str) -> tuple[bool, str]:
    """V1: Once protected, no PF flush or non-blocking load may appear before release."""
    st = read_pf_state(root)
    timeline = st["timeline"]
    first_block = next((i for i, e in enumerate(timeline) if e.get("blocking")), None)
    if first_block is None:
        return False, "PF never loaded a blocking rule"
    gaps = [e for e in timeline[first_block:] if not e.get("blocking")]
    if gaps:
        return False, f"PF gap detected after initial block: {gaps}"
    return True, "ok"


def verify_v2_clean_release(
    root: Path | str,
    expected_default_gw: str = "192.0.2.1",
    expected_default_if: str = "en0",
) -> tuple[bool, list[str]]:
    """V2: After release/disconnect, PF, tokens, direct table, routes and scutil are clean."""
    errors: list[str] = []
    pf = read_pf_state(root)
    if "block drop out quick all" in pf.get("current_rules", ""):
        errors.append("PF blocking rule still present")
    if pf.get("tokens"):
        errors.append(f"unreleased PF enable tokens: {pf['tokens']}")
    if pf.get("direct_table"):
        errors.append(f"stale <ac_direct> table entries: {pf['direct_table']}")

    routes = read_route_table(root)
    if routes:
        default_row = next((r for r in routes if r["dst"] == "default"), None)
        if not default_row or default_row["gateway"] != expected_default_gw or default_row["netif"] != expected_default_if:
            errors.append(f"default route not restored: {default_row}")

    scutil_keys = read_scutil_state(root)
    leaked_dns = [k for k in scutil_keys if "utun" in k or "AlwaysConnect" in k]
    if leaked_dns:
        errors.append(f"stale scutil keys: {leaked_dns}")

    return len(errors) == 0, errors
