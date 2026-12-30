"""Host-side sleep/wake pause coordinator shared by guest cases (SLP-03, ROUTE-03, TIME-05)."""

from contextlib import suppress
import json
from pathlib import Path
import time


def _atomic_write_json(path, payload):
    path = Path(path)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def handle_pending_pause_requests(guest, case_dir):
    """Service any host-pause-*.req files placed in case_dir by the guest.

    Returns the number of requests handled during this poll.
    """
    case_dir = Path(case_dir)
    handled = 0
    for req_path in sorted(case_dir.glob("host-pause-*.req")):
        reply_path = req_path.with_suffix(".reply")
        if reply_path.exists():
            continue
        try:
            payload = json.loads(req_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # Guest may still be writing without atomic rename; retry next tick.
            continue
        seconds = payload.get("seconds", 10)
        cycles = payload.get("cycles", 1)
        awake_between = payload.get("awake_between", 1.0)
        try:
            observed = guest.pause(seconds, cycles=cycles, awake_between=awake_between)
            _atomic_write_json(reply_path, {"status": "ok", "observed": observed})
        except Exception as error:
            _atomic_write_json(reply_path, {"status": "error", "detail": f"{type(error).__name__}: {error}"})
        finally:
            with suppress(OSError):
                req_path.unlink()
        handled += 1
    return handled


def watch_pause_requests(guest, case_dir, *, timeout=275, poll_interval=0.25, on_idle=None, approve_prompts=False):
    """Poll case_dir for guest pause requests until exit-code appears or timeout expires."""
    case_dir = Path(case_dir)
    exit_code = case_dir / "exit-code"
    deadline = time.monotonic() + timeout
    next_vault = 0.0
    handled = 0
    while time.monotonic() < deadline:
        handled += handle_pending_pause_requests(guest, case_dir)
        if exit_code.is_file():
            return handled
        if approve_prompts:
            if guest.approve_cstp_key():
                print("Approved the disposable guest's CSTP signing key", flush=True)
            now = time.monotonic()
            if now >= next_vault:
                if guest.approve_fixture_vault():
                    print("Approved the disposable guest's fixture vault", flush=True)
                next_vault = now + 2.0
            guest.approve_local_network_prompt()
        if on_idle is not None:
            on_idle()
        time.sleep(poll_interval)
    raise RuntimeError(f"Guest case did not finish within {timeout}s while watching pause requests")
