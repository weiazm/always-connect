"""Selection and local progress reports for unattended VM regression batches."""

from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile


SCHEMA = 1
MODES = {"all", "resume", "rerun-failed"}
FAILURES = {"fail", "flaky", "inject-failed", "blocked"}
RESULTS = FAILURES | {"pass"}
WORKER_PROGRESS = ("vm_counts", "queued", "guest_macos", "sample_error", "host_connectivity", "host_load")


def load(work):
    """Read the authoritative state, or return None before the first batch."""
    try:
        state = json.loads((Path(work) / "regression.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    if not isinstance(state, dict) or state.get("schema") != SCHEMA:
        raise ValueError("Unsupported VM regression state schema")
    return state


def begin(work, sha, candidate, data, slots, mode, *, selected_ids=None, options=None):
    """Persist the selection before running anything. case_ids is this invocation's queue."""
    if mode not in MODES:
        raise ValueError(f"Unknown VM regression mode: {mode}")
    if type(slots) is not int or slots not in (1, 2):
        raise ValueError("VM regression needs one or two slots")
    if not isinstance(sha, str) or not sha or not isinstance(candidate, str) or not candidate:
        raise ValueError("VM regression needs a source SHA and signed candidate identifier")

    previous = load(work)
    if mode == "resume" and (
        previous is None or (previous["sha"], previous["candidate"]) != (sha, candidate)
    ):
        raise ValueError("Resume requires the saved source SHA and signed candidate")

    state = previous or {
        "schema": SCHEMA, "sha": sha, "candidate": candidate, "slots": slots,
        "selected_case_ids": [], "completed_case_ids": [], "phase": "no-op",
        "last_batch": None, "exit_code": None, "vm_counts": [], "queued": [],
    }
    old_rows = {**state.get("retired_cases", {}), **state.get("cases", {})}
    rows = {}
    for entry in data["case"]:
        if entry["method"] not in ("vm", "vm-approx"):
            continue
        case_id = entry["id"]
        if case_id in rows:
            raise ValueError(f"Duplicate VM regression case: {case_id}")
        prior = old_rows.get(case_id, {})
        harness = entry.get("harness")
        rows[case_id] = {
            "status": "not-run", "sha": None, "candidate": None, "attempts": [],
            **prior,
            "group": entry["group"], "method": entry["method"], "priority": entry["priority"],
            "harness": harness, "title": entry.get("title", case_id),
            "catalogue_notes": entry.get("notes"),
            "missing_entrance_reason": None if harness == "batch"
            else f"No individual batch entry (harness={harness or 'unspecified'})",
        }
    state["cases"] = rows
    state["real_mac_count"] = sum(entry["method"] == "real" for entry in data["case"])
    state["retired_cases"] = {case_id: row for case_id, row in old_rows.items()
                              if case_id not in rows and (row["sha"] is not None or row.get("pending_reason"))}
    eligible = [case_id for case_id, row in rows.items() if row["harness"] == "batch"]
    if mode == "resume":
        allowed = set(eligible)
        selected = [case_id for case_id in state["selected_case_ids"] if case_id in allowed]
        completed = [case_id for case_id in state["completed_case_ids"] if case_id in selected]
    else:
        filtered = set(eligible) if selected_ids is None else set(selected_ids)
        selected = [case_id for case_id in eligible if case_id in filtered and
                    (mode == "all" or rows[case_id]["status"] in FAILURES)]
        completed = []
    done = set(completed)
    case_ids = [case_id for case_id in selected if case_id not in done]
    state["case_ids"] = case_ids
    state["last_request"] = {
        "mode": mode, "sha": sha, "candidate": candidate, "slots": slots,
        "started_at": _now(), "no_op_reason": None,
    }

    if case_ids:
        state.update(sha=sha, candidate=candidate, slots=slots, phase="running", exit_code=None,
                     selected_case_ids=selected, completed_case_ids=completed, vm_counts=[], queued=[])
        if mode != "resume":
            state["guest_boots"] = {}
            state["options"] = options or {}
            state["host_mock"] = {}
        elif options is not None:
            state["options"] = {**state.get("options", {}), **options}
        state.pop("guest_macos", None)
        state.pop("sample_error", None)
    else:
        # A no-op is a request, not a new batch. Keep the previous resume point
        # and its host evidence, even when this request names a new candidate.
        state["last_request"]["no_op_reason"] = {
            "all": "The catalogue has no individual VM batch entries",
            "resume": "The saved selection has no unfinished batch entries",
            "rerun-failed": "No failed, flaky, inject-failed or blocked batch entries were selected",
        }[mode]
    return _save(work, state)


def checkpoint(work, state, worker_report):
    """Persist newly reported case results and slot samples during a batch."""
    _refresh(work, state)
    if not state["case_ids"] or state["phase"] != "running":
        return state
    _apply_report(state, worker_report)
    return _save(work, state)


def finish(work, state, batch_report, exit_code):
    """Persist final host evidence. Case results and host acceptance are independent."""
    _refresh(work, state)
    if not state["case_ids"] or state["phase"] != "running":
        return state

    _apply_report(state, batch_report)
    state["exit_code"] = exit_code
    state["phase"] = "incomplete" if _pending(state) else "finished"
    state["last_batch"] = {
        "sha": state["sha"], "candidate": state["candidate"], "exit_code": exit_code,
        "finished_at": _now(),
        "host_network": deepcopy(batch_report.get("host_network", {})),
        "host_connectivity": deepcopy(batch_report.get("host_connectivity")),
        "disk_cleanup": deepcopy(batch_report.get("disk_cleanup", {})),
        "host_cases": {case_id: deepcopy(row) for case_id, row in batch_report.get("cases", {}).items()
                       if row.get("group") == "host-batch" or case_id.startswith("HOST-")},
        "batch_report": batch_report.get("batch_report"),
        "error": batch_report.get("error"),
    }
    return _save(work, state)


def record_host_mock(work, state, results, *, stop=False):
    state["host_mock"] = results
    if stop:
        state["phase"] = "incomplete"
        state["exit_code"] = 1
    return _save(work, state)


def record_artifact_cleanup(work, state, cleanup, final_disk):
    state["last_batch"]["artifact_cleanup"] = cleanup
    state["last_batch"]["disk_cleanup"]["final"] = final_disk
    return _save(work, state)


def _refresh(work, state):
    # The parent may still hold begin()'s snapshot after the worker checkpointed.
    # Batch callers serialize writes and retain the same request for both processes.
    saved = load(work)
    if saved is None or saved["last_request"] != state["last_request"]:
        raise ValueError("VM regression state belongs to a different invocation")
    state.clear()
    state.update(saved)


def _apply_report(state, report):
    for key in ("sha", "candidate"):
        if key in report and report[key] != state[key]:
            raise ValueError(f"VM regression report does not match the active {key}")

    completed = set(state["completed_case_ids"])
    reported = report.get("cases", {})
    for case_id in state["case_ids"]:
        if case_id not in reported:
            continue
        incoming = reported[case_id]
        row = state["cases"][case_id]
        status = incoming.get("status")
        if status in RESULTS:
            row.update(status=status, sha=state["sha"], candidate=state["candidate"],
                       notes=incoming.get("notes"), attempts=deepcopy(incoming.get("attempts", [])),
                       observed=deepcopy(incoming.get("observed")), evidence=deepcopy(incoming.get("evidence", [])))
            if incoming.get("dirty_cleanup"):
                row["dirty_cleanup"] = True
                row["dirty_errors"] = deepcopy(incoming.get("dirty_errors", []))
            else:
                row.pop("dirty_cleanup", None)
                row.pop("dirty_errors", None)
            if incoming.get("env_reason"):
                row["env_reason"] = incoming["env_reason"]
            else:
                row.pop("env_reason", None)
            row.pop("pending_reason", None)
            completed.add(case_id)
        elif status == "not-run" and case_id not in completed and incoming.get("notes"):
            # Placeholder rows cannot replace an observed result or its evidence.
            row["pending_reason"] = incoming["notes"]
    state["completed_case_ids"] = [case_id for case_id in state["selected_case_ids"] if case_id in completed]
    for key in WORKER_PROGRESS:
        if key in report:
            state[key] = deepcopy(report[key])
    if "guest_boots" in report:
        state.setdefault("guest_boots", {}).update(report["guest_boots"])


def _slow_reruns(rows):
    """Attempts set aside because the machine was slow, not the App (DESIGN §179)."""
    found = []
    for case_id, row in rows.items():
        for attempt in row.get("attempts") or []:
            spike = attempt.get("host_load_spike") if attempt.get("host_busy") else None
            if spike is None:
                continue
            slow = spike.get("guest_slow") or {}
            normal, seen = slow.get("baseline_ms"), slow.get("median_ms")
            found.append({
                "id": case_id, "final_status": row["status"], "started_at": attempt.get("started_at"),
                "times_slower": round(seen / normal, 1) if normal and seen else None,
                "load1": spike.get("peak_load1"), "vm_pressure_level": spike.get("peak_vm_pressure_level"),
                "swap_used_mb": spike.get("swap_used_mb"), "swapin_mb_s": spike.get("swapin_mb_s"),
                "notes": attempt.get("notes"),
            })
    return found


def _pending(state):
    completed = set(state["completed_case_ids"])
    return [case_id for case_id in state["selected_case_ids"] if case_id not in completed]


def _summarize(state):
    rows = state["cases"]
    request = state["last_request"]
    current_key = (request["sha"], request["candidate"])
    current_rows = {case_id: row for case_id, row in rows.items()
                    if (row["sha"], row["candidate"]) == current_key}
    counts = Counter(row["status"] for row in current_rows.values())
    samples = state["vm_counts"]
    boots = state.get("guest_boots", {})
    durations = [seconds for seconds in boots.values() if seconds is not None]
    load_snap = state.get("host_load") or {}
    return {
        "selected": len(state["selected_case_ids"]), "completed": len(state["completed_case_ids"]),
        "pending_case_ids": _pending(state),
        "same_candidate_counts": {status: counts[status] for status in sorted(RESULTS)},
        "remaining_failure_ids": [case_id for case_id, row in current_rows.items() if row["status"] in FAILURES],
        "dirty_cleanup_ids": [case_id for case_id, row in current_rows.items() if row.get("dirty_cleanup")],
        "order_seed": state.get("options", {}).get("order_seed"),
        "host_load_wait_seconds": load_snap.get("total_wait_seconds", 0.0),
        "host_load_wait_warning": bool(load_snap.get("cumulative_wait_warning")),
        "host_load_wait_warning_message": load_snap.get("cumulative_wait_warning_message"),
        "host_busy_rerun_ids": list(load_snap.get("host_busy_rerun_ids", [])),
        "slow_reruns": _slow_reruns(current_rows),
        "host_sleep_rerun_ids": list(load_snap.get("host_sleep_rerun_ids", [])),
        "host_sleep_events": list(load_snap.get("sleep_events", [])),
        "missing_entrance_ids": [case_id for case_id, row in rows.items() if row["missing_entrance_reason"]],
        "slots": {"capacity": state["slots"], "last_vm_count": samples[-1]["count"] if samples else None,
                  "peak_vm_count": max((sample["count"] for sample in samples), default=None),
                  "queued_groups": state["queued"]},
        "boots": {"started": len(boots), "ssh_ready": len(durations),
                  "average_ssh_ready_seconds": round(sum(durations) / len(durations), 2) if durations else None},
    }


def machine_summary(state):
    summary = state["summary"]
    host = state["last_batch"] or {}
    current_host = host if state["phase"] != "running" and host.get("candidate") == state["candidate"] else {}
    network = current_host.get("host_network", {})
    matched = network.get("unchanged") is True
    disk = current_host.get("disk_cleanup", {}).get("final", {})
    outcomes = Counter(row["status"] for row in state.get("host_mock", {}).values())
    failures = summary["remaining_failure_ids"]
    request = state["last_request"]
    duration = datetime.fromisoformat(state["updated_at"]) - datetime.fromisoformat(request["started_at"])
    verdict = ("pending" if state["phase"] == "running" else
               "pass" if state["exit_code"] == 0 and matched and not summary["pending_case_ids"] else "fail")
    return {
        "schema": 2, "sha": state["sha"], "candidate": state["candidate"], "phase": state["phase"],
        "run_id": f"{request['started_at']}-{request['sha'][:8]}",
        "gate_verdict": verdict, "duration_sec": round(duration.total_seconds(), 2),
        "tier": state.get("options", {}).get("tier", "full"),
        "order_seed": summary.get("order_seed"),
        "dirty_cleanup_ids": summary.get("dirty_cleanup_ids", []),
        "host_load_wait_seconds": summary.get("host_load_wait_seconds", 0.0),
        "host_load_wait_warning": bool(summary.get("host_load_wait_warning")),
        "host_busy_rerun_ids": summary.get("host_busy_rerun_ids", []),
        "slow_reruns": summary.get("slow_reruns", []),
        "host_sleep_rerun_ids": summary.get("host_sleep_rerun_ids", []),
        "exit_code": state["exit_code"],
        "selected": summary["selected"], "completed": summary["completed"], "pending": len(summary["pending_case_ids"]),
        "guest": summary["same_candidate_counts"], "host_mock": dict(outcomes),
        "real_mac_pending": state.get("real_mac_count"),
        "missing_entrance_count": len(summary["missing_entrance_ids"]),
        "failure_count": len(failures), "first_failures": [
            {"id": case_id, "status": state["cases"][case_id]["status"],
             "priority": state["cases"][case_id]["priority"]}
            for case_id in failures[:8]
        ],
        "boot": summary.get("boots", {"started": 0, "ssh_ready": 0, "average_ssh_ready_seconds": None}),
        "slots": summary["slots"]["capacity"],
        "peak_vms": summary["slots"]["peak_vm_count"], "host_network": (
            "unchanged" if matched else "changed" if network.get("changes") else
            "unverified" if current_host else "pending"),
        "disk_after": {key: disk[key] for key in ("available_bytes", "base_disk_allocated_bytes",
                                                 "test_disks_allocated_bytes", "candidate_disks_allocated_bytes") if key in disk} |
                      ({"leftover_clones": len(disk["test_clones"])} if "test_clones" in disk else {}),
        "artifact_cleanup": current_host.get("artifact_cleanup"),
        "report": "regression.json",
    }


def _markdown(state):
    summary = state["summary"]
    request = state["last_request"]
    slots = summary["slots"]
    boots = summary["boots"]
    rows = state["cases"]
    counts = summary["same_candidate_counts"]
    phases = {"running": "运行中", "finished": "已收尾", "incomplete": "未完成", "no-op": "无待跑用例"}
    verdict = {"pending": "待收尾", "pass": "本次所选项通过", "fail": "待复核"}
    short = machine_summary(state)

    def ids(values):
        return "、".join(f"`{value}`" for value in values) or "无"

    def plain(value):
        return " ".join(str(value).split())

    lines = [
        "# 虚拟机回归", "",
        f"候选 `{request['sha'][:12]}` · {phases[state['phase']]} · {verdict[short['gate_verdict']]}",
        f"`{request['mode']}` · tier `{short['tier']}`"
        + (f" · order_seed `{short['order_seed']}`" if short.get("order_seed") is not None else "")
        + f" · 本次触发后 {short['duration_sec']:.1f} 秒 · 真机待另验 {short['real_mac_pending'] or 0} 条。",
        f"当前候选通过 **{counts['pass']}/{len(rows)}** 条来宾用例。",
        f"所选用例已出结果 **{summary['completed']}/{summary['selected']}**，本次启动时待跑 {len(state['case_ids'])} 条。",
        f"来宾槽位 {slots['capacity']}，观测峰值 {slots['peak_vm_count'] if slots['peak_vm_count'] is not None else '待采样'}。",
    ]
    slow = summary.get("slow_reruns") or []
    if slow:
        rerun = {item["id"] for item in slow}
        passed = sum(row["status"] == "pass" for case_id, row in rows.items() if case_id in rerun)
        lines.append(f"其中 {passed} 条是环境慢、重跑后才通过的，不算一次通过；明细见「环境慢而重跑」。")
    if summary.get("dirty_cleanup_ids"):
        lines.append(f"收拾不干净的用例（已判定失败并换克隆）：{ids(summary['dirty_cleanup_ids'])}。")
    if summary.get("host_load_wait_warning"):
        wait_sec = summary.get("host_load_wait_seconds", 0.0)
        warn_text = summary.get("host_load_wait_warning_message") or f"整轮宿主机过载等待累计 {wait_sec:.1f} 秒（已超 10 分钟）"
        lines.append(f"**[警告] {warn_text}**")
    elif summary.get("host_load_wait_seconds", 0.0) > 0:
        lines.append(f"宿主机过载等待累计 {summary['host_load_wait_seconds']:.1f} 秒（不计入用例耗时）。")
    if request["no_op_reason"]:
        lines.append("本次未启动来宾。")
    if boots["started"]:
        lines.append(f"Tart 共启动 {boots['started']} 次，{boots['ssh_ready']} 次到达 SSH 就绪。")
        if boots["average_ssh_ready_seconds"] is not None:
            lines.append(f"从启动到 SSH 就绪平均 {boots['average_ssh_ready_seconds']:.2f} 秒。")
    if state.get("host_mock"):
        mocked = list(state["host_mock"].values())
        lines.append(f"宿主机模拟通过 {sum(row['status'] == 'pass' for row in mocked)}/{len(mocked)} 条。")
        delegated = sum(row["status"] in ("partial", "deferred") for row in mocked)
        if delegated:
            lines.append(f"另有 {delegated} 条的部分或全部命令需由 CI 或真机执行。")
    if slots["queued_groups"]:
        lines.append(f"超过槽位数的组包括 {ids(slots['queued_groups'])}。")
    lines.extend(["", "## 待复核结果", ""])
    for case_id in summary["remaining_failure_ids"]:
        row = rows[case_id]
        note = f" · {plain(row['notes'])}" if row.get("notes") else ""
        lines.append(f"- `{case_id}` · {row['status']} · `{row['sha'][:12]}`{note}")
    if not summary["remaining_failure_ids"]:
        lines.append("暂无失败记录。")
    if slow:
        lines.extend(["", f"## 环境慢而重跑（{len(rerun)}）", ""])
        for item in slow:
            times = f"慢了 {item['times_slower']} 倍" if item["times_slower"] else "没有测虚拟机内的快慢"
            swap = f"，交换区已用 {item['swap_used_mb'] / 1024:.1f} GiB" if item["swap_used_mb"] is not None else ""
            speed = f"，换入 {item['swapin_mb_s']} MB/s" if item["swapin_mb_s"] is not None else ""
            lines.append(f"- `{item['id']}` · 重跑结果 {item['final_status']} · {times} · 负载 {item['load1']}，"
                         f"内存压力 {item['vm_pressure_level']} 级{swap}{speed} · {plain(item['notes'] or '')}")
    missing = summary["missing_entrance_ids"]
    lines.extend(["", f"## 缺逐条入口（{len(missing)}）", "", ids(missing)])
    pending_notes = [case_id for case_id in summary["pending_case_ids"] if rows.get(case_id, {}).get("pending_reason")]
    if pending_notes:
        lines.extend(["", "## 未执行原因", ""])
        lines.extend(f"- `{case_id}` · {plain(rows[case_id]['pending_reason'])}" for case_id in pending_notes)

    lines.extend(["", "## 最近收尾", ""])
    host = state["last_batch"]
    if host is None:
        lines.append("等待宿主机收尾。")
    else:
        network = host.get("host_network", {})
        state = "未变" if network.get("unchanged") is True else "有变化" if network.get("changes") else "待核对"
        lines.append(f"候选 `{host['sha'][:12]}` · 退出码 `{host['exit_code']}` · 宿主机网络{state}。")
        disk = host["disk_cleanup"].get("final", {})
        if "test_disks_allocated_bytes" in disk:
            lines.append(f"残留克隆 {len(disk['test_clones'])} 台，测试盘 {disk['test_disks_allocated_bytes']} 字节，"
                         f"候选镜像 {len(disk.get('candidate_images', []))} 份，"
                         f"候选盘 {disk.get('candidate_disks_allocated_bytes', 0)} 字节，"
                         f"基线占用 {disk['base_disk_allocated_bytes'] / 2**30:.1f} GiB，"
                         f"可用 {disk['available_bytes'] / 2**30:.1f} GiB。")
        if host.get("host_connectivity") and host["host_connectivity"].get("outage_count"):
            conn = host["host_connectivity"]
            lines.append(f"宿主机连通检查：共 {conn['checks']} 次，期间宿主机断网 {conn['outage_count']} 次"
                         f"（累计 {conn.get('total_outage_seconds', 0.0):.1f} 秒）。")
        if host["error"]:
            lines.append(f"执行问题 · {plain(host['error'])}")
        for case_id, row in host.get("host_cases", {}).items():
            if row["status"] == "not-run" and row.get("notes"):
                lines.append(f"- `{case_id}` · 未执行 · {plain(row['notes'])}")
        if host.get("artifact_cleanup"):
            artifacts = host["artifact_cleanup"]
            lines.append(f"历史产物回收 {artifacts['removed_count']} 项，已移除分配块 {artifacts['allocated_bytes']} 字节。")
        if host["batch_report"]:
            lines.extend(["", f"[完整批次报告]({host['batch_report']})"])
    lines.extend(["", "[机器摘要](summary.json) · [逐条结果与待跑编号](regression.json)"])
    return "\n".join(lines) + "\n"


def _now():
    return datetime.now(timezone.utc).isoformat()


def _save(work, state):
    work = Path(work)
    work.mkdir(parents=True, mode=0o700, exist_ok=True)
    state["updated_at"] = _now()
    state["summary"] = _summarize(state)
    markdown = _markdown(state)
    # JSON is authoritative. A process interrupted between the two renames
    # can resume from JSON and regenerate Markdown at the next checkpoint.
    _write_private(work / "regression.json", json.dumps(state, ensure_ascii=False, indent=2) + "\n")
    _write_private(work / "regression.md", markdown)
    _write_private(work / "summary.json", json.dumps(machine_summary(state), ensure_ascii=False, separators=(",", ":")) + "\n")
    return state


def _write_private(path, contents):
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                prefix=f".{path.name}.", delete=False) as stream:
            temporary = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
