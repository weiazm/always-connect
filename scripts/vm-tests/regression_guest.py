"""Execute one planned guest unit with guarded reuse and durable case results."""

from contextlib import ExitStack, contextmanager
import json
import re
import subprocess
import time
import uuid

import batch
import host_connectivity
import host_load
import regression_plan
import reuse_gate
import traceback


CASE_ERRORS = (RuntimeError, OSError, ValueError, subprocess.SubprocessError)
HOST_FIXTURES = {"direct_origin", "direct_origin_udp", "fault_worker", "console", "local_net_perm",
                 "graphical", "dns_switch", "proxy_startup", "hysteria_vault"}


def _case_row(row):
    return {"group": row["group"], "priority": row["priority"], "status": "not-run", "attempts": []}


@contextmanager
def prepare_fixtures(host, guest, rows):
    requirements = {item for row in rows for item in row["requires"]}
    own_dns = regression_plan.self_managed_dns(rows)
    with ExitStack() as stack:
        dns_dir = None
        if not own_dns and "dns_control" in requirements:
            dns_dir = guest.call("/usr/bin/mktemp", "-d", "/tmp/alwaysconnect-dns.XXXXXXXX",
                                 capture_output=True, timeout=8).stdout.strip()
            if not re.fullmatch(r"/tmp/alwaysconnect-dns\.[A-Za-z0-9]{8}", dns_dir):
                raise RuntimeError("Expected a private guest DNS control directory")
        if not own_dns and (requirements & {"dns", "dns_control", "product_probe"}):
            stack.enter_context(host.test_dns(guest, product_probe="product_probe" in requirements, control_dir=dns_dir))
        if "tls_cert" in requirements:
            host.trust_fixture_certificate(guest)
        if "hysteria_vault" in requirements:
            stack.enter_context(host.hysteria_vault(guest, include_rejections="hysteria_rejections" in requirements))
        if "fault_worker" in requirements and not guest.prepared_candidate:
            host.provision_fault_worker(guest)
        yield dns_dir


def _batch_capabilities(guest, rows):
    eligible = [row["id"] for row in rows if row["entry"].startswith("ruby:") and not row["cuts_network"]
                and row["isolation"] == "shared" and not (set(row["requires"]) & HOST_FIXTURES)]
    if not eligible:
        return set()
    observed = json.loads(guest.call(*guest.runner, "batch-capabilities", *eligible,
                                    capture_output=True, timeout=12).stdout)
    if not isinstance(observed, list) or any(item not in eligible for item in observed):
        raise RuntimeError("The guest returned an invalid batch capability list")
    return set(observed)


@contextmanager
def _relaunch(guest):
    directory = guest.call("/usr/bin/mktemp", "-d", "/tmp/alwaysconnect-vm-reset.XXXXXXXX",
                           capture_output=True, timeout=8).stdout.strip()
    if not re.fullmatch(r"/tmp/alwaysconnect-vm-reset\.[A-Za-z0-9]{8}", directory):
        raise RuntimeError("Expected a private guest reset directory")
    snapshot = f"{directory}/settings.json"
    try:
        guest.call(guest.cli, "config", "export", snapshot, "--snapshot", timeout=12)
        guest.call(*guest.runner, "reopen", timeout=55)
        try:
            yield
        finally:
            guest.call(*guest.runner, "reopen", timeout=55)
            guest.call(guest.cli, "config", "import", snapshot, "--snapshot", timeout=12)
    finally:
        guest.call("/bin/rm", "-f", snapshot, timeout=8)
        guest.call("/bin/rmdir", directory, timeout=8)


def _guest_batch(host, guest, output, rows, dns_dir, finish_case):
    name = "batch-" + uuid.uuid4().hex[:10]
    directory = output / name
    directory.mkdir(mode=0o700)
    ids = [row["id"] for row in rows]
    plan = {"schema": 1, "case_ids": ids, "system_dns_dir": dns_dir}
    batch.write_report(directory / "plan.json", plan)
    host.launch_detached(guest, "batch-worker", f"{name}/plan.json", f"{host.OUTPUT}/{name}")
    stream = directory / "events.jsonl"
    offset, sequence = 0, 0
    started = {}
    completed = []

    def read_event():
        nonlocal offset, sequence
        if stream.is_file():
            with stream.open("rb") as file:
                file.seek(offset)
                line = file.readline(65537)
                if len(line) > 65536:
                    raise RuntimeError("Guest batch event exceeded its limit")
                if line.endswith(b"\n"):
                    event = json.loads(line)
                    if event["seq"] != sequence + 1:
                        raise RuntimeError("Guest batch events were out of sequence")
                    sequence = event["seq"]
                    offset = file.tell()
                    return event
        if (directory / "exit-code").exists():
            raise RuntimeError("Guest batch exited without a terminal event")
        return None

    try:
        for row in rows:
            deadline = time.monotonic() + row["timeout_sec"] + 25
            case_id = row["id"]
            while True:
                wait = deadline - time.monotonic()
                if wait <= 0:
                    raise RuntimeError("Guest case exceeded its declared budget")
                event = host.await_condition(wait, "Guest batch did not report a case result", read_event)
                kind = event["type"]
                if kind == "worker-finished":
                    raise RuntimeError("Guest batch ended before all expected case reports")
                if kind == "case-started" and event["case_id"] == case_id:
                    started[case_id] = event["at"]
                if kind != "case-finished":
                    continue
                if event["case_id"] != case_id or event["result"] != f"{case_id}/result.json" or case_id not in started:
                    raise RuntimeError("Guest batch reported an unexpected case")
                result_path = directory / case_id / "result.json"
                reply = json.loads(result_path.read_text())
                if reply["status"] != event["status"]:
                    raise RuntimeError("Guest case result disagrees with its event")
                evidence = {**reply, "started_at": started[case_id], "ended_at": event["at"],
                            "evidence": [str(result_path.relative_to(host.WORK)), str(stream.relative_to(host.WORK))]}
                decision = finish_case(row, evidence, event["reset_required"])
                completed.append(case_id)
                if event["reset_required"]:
                    batch.write_report(result_path.parent / "reset.json", {
                        "case_id": case_id, "reset_token": event["reset_token"], "decision": decision,
                    })
                if decision != "continue":
                    return False
                break
        final = host.await_condition(12, "Guest batch did not finish after the final case",
                                     lambda: _terminal_event(read_event))
        return final["status"] == "complete" and completed == ids
    finally:
        if not (directory / "exit-code").exists():
            (directory / "stop").touch()


def _terminal_event(read_event):
    event = read_event()
    if event and event["type"] == "worker-finished":
        return event
    return None


def run(host, unit, *, candidate, record_boot, checkpoint, cancelled=None, defer_busy=None, prior_attempts=None):
    """Run one unit; cancelled() stops it before the next case or clone."""
    cancelled = cancelled or (lambda: False)
    if not unit.reusable:
        return host.run_group(unit.rows[0]["group"], unit.rows, candidate=candidate,
                              fresh_base=unit.isolation == "fresh-base", record_boot=record_boot,
                              checkpoint=checkpoint, cancelled=cancelled,
                              defer_busy=defer_busy, prior_attempts=prior_attempts)

    report = {"guest_macos": None, "cases": {row["id"]: _case_row(row) for row in unit.rows}}
    if prior_attempts:
        for case_id, previous in prior_attempts.items():
            if case_id in report["cases"]:
                report["cases"][case_id]["attempts"] = list(previous)
    pending = list(unit.rows)
    retry = []
    deferred_busy = []

    def record(guest, row, evidence, gate):
        case_id = row["id"]
        item = report["cases"][case_id]
        status = evidence["status"]
        if status == "not-run":
            status = "blocked"
            evidence = {**evidence, "status": status, "notes": "Registered guest case did not execute"}
        attempt = {"clone": guest.name, **evidence, "reuse_gate": gate}
        if status in host_connectivity.FAILURE_STATUSES and not evidence.get("dirty_cleanup"):
            conn = host_connectivity.active()
            outage = (
                conn.classify_failure(evidence.get("started_at"), evidence.get("ended_at"))
                if conn is not None else None
            )
            if outage is not None:
                attempt = host_connectivity.annotate_host_offline(attempt, outage)
            else:
                load_mon = host_load.active()
                sleep_ev = (
                    load_mon.classify_sleep_failure(attempt, evidence.get("started_at"), evidence.get("ended_at"))
                    if load_mon is not None else None
                )
                if sleep_ev is not None:
                    attempt = host_load.annotate_host_sleep(attempt, sleep_ev)
                else:
                    spike = (
                        load_mon.classify_timeout_failure(attempt, evidence.get("started_at"), evidence.get("ended_at"))
                        if load_mon is not None else None
                    )
                    if spike is not None:
                        attempt = host_load.annotate_host_busy(attempt, spike)
        item["attempts"].append(attempt)
        if evidence.get("dirty_cleanup"):
            # Do not hide a dirty guest behind clone swapping or retry:
            # fail the offending case immediately and record the exact residue.
            item["status"] = "fail"
            item["dirty_cleanup"] = True
            item["dirty_errors"] = list(gate.get("errors") or [])
            item["notes"] = evidence.get("notes")
            item.pop("env_reason", None)
            checkpoint({"guest_macos": report["guest_macos"], "cases": {case_id: item}})
            return
        action, final_status, notes, env_reason = host_connectivity.decide_outcome(item["attempts"])
        if action == "retry_host_offline":
            retry.append((row, True))
        elif action in ("defer_host_busy", "defer_host_sleep"):
            load_mon = host_load.active()
            if load_mon is not None:
                if action == "defer_host_sleep":
                    load_mon.record_sleep_rerun(case_id)
                else:
                    load_mon.record_busy_rerun(case_id)
            if defer_busy is not None:
                item["status"] = "not-run"
                item["notes"] = notes
                item["env_reason"] = env_reason
                defer_busy(row, list(item["attempts"]))
            else:
                deferred_busy.append(row)
        elif action == "retry_product":
            retry.append((row, False))
        else:
            item["status"] = final_status
            if notes is not None:
                item["notes"] = notes
            if env_reason is not None:
                item["env_reason"] = env_reason
            else:
                item.pop("env_reason", None)
            checkpoint({"guest_macos": report["guest_macos"], "cases": {case_id: item}})

    def on_clone(guest, output, queue):
        report["guest_macos"] = guest.call("/usr/bin/sw_vers", "-productVersion",
                                          capture_output=True, timeout=8).stdout.strip()
        with guest.reuse_ssh(), prepare_fixtures(host, guest, queue) as dns_dir:
            baseline = reuse_gate.snapshot(host, guest)
            capable = _batch_capabilities(guest, queue)
            guest.mark_phase("cases")

            def finish(row, evidence, can_reset):
                # The queue is consumed only after its result reached the
                # host, so an interrupted worker never skips a pending case.
                reusable = can_reset and evidence["status"] != "not-run"
                gate = reuse_gate.verify(host, guest, baseline) if reusable else {"ok": False, "errors": []}
                if evidence["status"] == "pass" and reusable and not gate["ok"]:
                    errors = list(gate.get("errors") or ["reuse gate failed"])
                    evidence = {
                        **evidence,
                        "status": "fail",
                        "dirty_cleanup": True,
                        "notes": f"Guest state not clean after pass: {'; '.join(errors)}",
                    }
                record(guest, row, evidence, gate)
                queue.pop(0)
                if cancelled():
                    return "cancelled"
                # Any non-pass (or dirty cleanup) retires this clone so
                # subsequent cases in the group start on a clean guest.
                if evidence["status"] != "pass" or not gate["ok"]:
                    return "taint"
                return "continue"

            while queue:
                if cancelled():
                    return
                row = queue[0]
                case_id = row["id"]
                load_mon = host_load.active()
                load_wait = (
                    load_mon.wait_until_calm(case_id=case_id, cancelled=cancelled)
                    if load_mon is not None else 0.0
                )
                if cancelled():
                    return
                if case_id in capable:
                    segment = []
                    for next_row in queue:
                        if next_row["id"] not in capable:
                            break
                        segment.append(next_row)
                    if not _guest_batch(host, guest, output, segment, dns_dir, finish):
                        return
                    continue

                started_at = batch.now()
                try:
                    if row["isolation"] == "relaunch":
                        with _relaunch(guest):
                            evidence = host.run_case(guest, output, case_id, dns_dir)
                    else:
                        evidence = host.run_case(guest, output, case_id, dns_dir)
                except CASE_ERRORS as error:
                    failure = host.failure_report(error)
                    print(f"{case_id} did not finish: {json.dumps(failure, ensure_ascii=False)}", flush=True)
                    evidence = {"status": "blocked", "failure": failure,
                                "notes": f"Guest case did not finish ({host._format_error_detail(error)})"[:250]}
                except Exception as error:
                    traceback.print_exc()
                    detail = f"{type(error).__name__}: {error}"[:180]
                    evidence = {"status": "fail", "notes": f"Unexpected harness error ({detail})"}
                clean = not evidence.get("stop_clone") and evidence["status"] not in ("blocked", "inject-failed")
                extra_wait = {"host_load_wait_seconds": load_wait} if load_wait > 0 else {}
                if finish(row, {**evidence, **extra_wait, "started_at": started_at, "ended_at": batch.now()}, clean) != "continue":
                    return

    def execute(queue):
        count = len(queue)
        clone_started = batch.now()
        try:
            host.clone_test(lambda guest, output: on_clone(guest, output, queue),
                            candidate=candidate, record_boot=record_boot)
        except Exception as error:
            if not isinstance(error, CASE_ERRORS):
                traceback.print_exc()
            else:
                print(f"Guest unit stopped: {json.dumps(host.failure_report(error), ensure_ascii=False)}", flush=True)
            # Setup failures with no observable case result block this unit
            # rather than launching a new VM for every unresolved case.
            if len(queue) == count:
                clone_ended = batch.now()
                conn = host_connectivity.active()
                outage = conn.classify_failure(clone_started, clone_ended) if conn is not None else None
                for row in queue:
                    case_id = row["id"]
                    item = report["cases"][case_id]
                    reason = str(error) if isinstance(error, reuse_gate.ReuseGateError) else type(error).__name__
                    blocked = f"Could not reuse the guest ({reason})"
                    if outage is not None:
                        attempt = host_connectivity.annotate_host_offline(
                            {"clone": None, "status": "blocked", "started_at": clone_started,
                             "ended_at": clone_ended, "notes": blocked},
                            outage,
                        )
                        item["attempts"].append(attempt)
                        action, final_status, notes, env_reason = host_connectivity.decide_outcome(item["attempts"])
                        if action == "retry_host_offline":
                            retry.append((row, True))
                            continue
                        item.update(status=final_status, notes=notes, env_reason=env_reason)
                        checkpoint({"cases": {case_id: item}})
                        continue
                    if item["attempts"] and item["attempts"][0]["status"] == "fail":
                        item.update(status="fail", notes=f"Retry unavailable. {blocked}")
                    else:
                        item.update(status="blocked", notes=blocked)
                    checkpoint({"cases": {case_id: item}})
                queue.clear()

    while pending and not cancelled():
        execute(pending)
    while retry and not cancelled():
        row, wait_online = retry.pop(0)
        if wait_online:
            conn = host_connectivity.active()
            if conn is not None:
                conn.wait_until_online(cancelled=cancelled)
        if cancelled():
            break
        execute([row])
    while deferred_busy and not cancelled():
        row = deferred_busy.pop(0)
        load_mon = host_load.active()
        if load_mon is not None:
            load_mon.wait_until_calm(case_id=row["id"], cancelled=cancelled)
        if cancelled():
            break
        execute([row])
    return report
