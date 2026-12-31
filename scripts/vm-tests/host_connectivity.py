"""Read-only host connectivity monitor for VM test batches (DESIGN §141).

Periodically probes the same public HTTPS URL that guest cases use without
touching the host App, helper, or any network setting. When a guest case fails
and the host itself was offline within ±30s of that attempt, the attempt is
annotated as an environment failure (``环境：宿主机断网``) and automatically
re-run instead of being counted as a product failure.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import subprocess
from threading import Event, Lock, Thread
import time


DEFAULT_PROBE_URL = "https://example.org/"
DEFAULT_INTERVAL_SECONDS = 5.0
OUTAGE_MARGIN_SECONDS = 30.0
HOST_OFFLINE_LABEL = "环境：宿主机断网"
HOST_BUSY_LABEL = "宿主机繁忙"
HOST_SLEEP_LABEL = "宿主机睡眠"
MAX_HOST_OFFLINE_RETRIES = 2
MAX_HOST_BUSY_RERUNS = 1
MAX_HOST_SLEEP_RERUNS = 1
RECOVERY_WAIT_SECONDS = 60.0
FAILURE_STATUSES = frozenset(("fail", "blocked", "inject-failed"))

_ACTIVE_LOCK = Lock()
_ACTIVE_MONITOR = None


def _utc_now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.astimezone(timezone.utc).isoformat()


def _parse_iso(value):
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc)
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def default_probe(url=DEFAULT_PROBE_URL, timeout=4.0):
    """Read-only public HTTPS check on the host without touching App or settings."""
    try:
        result = subprocess.run(
            (
                "/usr/bin/curl", "--disable", "--noproxy", "*", "--silent",
                "--fail", "--max-time", str(int(max(1, round(timeout)))),
                "--output", "/dev/null", url,
            ),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout + 2.0,
        )
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def active():
    with _ACTIVE_LOCK:
        return _ACTIVE_MONITOR


@contextmanager
def use(monitor):
    global _ACTIVE_MONITOR
    with _ACTIVE_LOCK:
        previous = _ACTIVE_MONITOR
        _ACTIVE_MONITOR = monitor
    try:
        yield monitor
    finally:
        with _ACTIVE_LOCK:
            _ACTIVE_MONITOR = previous


class HostConnectivityMonitor:
    """Background read-only connectivity probe with outage interval tracking."""

    def __init__(
        self,
        *,
        probe=default_probe,
        probe_url=DEFAULT_PROBE_URL,
        interval_seconds=DEFAULT_INTERVAL_SECONDS,
        margin_seconds=OUTAGE_MARGIN_SECONDS,
        recovery_wait_seconds=RECOVERY_WAIT_SECONDS,
        now_fn=_utc_now,
    ):
        self._probe = probe
        self.probe_url = probe_url
        self.interval_seconds = float(interval_seconds)
        self.margin_seconds = float(margin_seconds)
        self.recovery_wait_seconds = float(recovery_wait_seconds)
        self._now = now_fn
        self._lock = Lock()
        self._stop = Event()
        self._thread = None
        self._checks = 0
        self._failures = 0
        self._last_ok = None
        self._last_checked_at = None
        self._outages = []
        self._open_outage = None

    def start(self):
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self
            self._stop.clear()
            self._thread = Thread(target=self._loop, name="host-connectivity", daemon=True)
            self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(2.0, self.interval_seconds + 2.0))
        with self._lock:
            self._thread = None
            if self._open_outage is not None:
                now = self._now()
                self._open_outage["ended_at"] = _iso(now)
                self._open_outage["duration_seconds"] = round(
                    max(0.0, (now - _parse_iso(self._open_outage["started_at"])).total_seconds()), 2
                )
                self._open_outage["ongoing"] = True

    def __enter__(self):
        return self.start()

    def __exit__(self, *_exc):
        self.stop()

    def _loop(self):
        while not self._stop.is_set():
            self.check_now()
            self._stop.wait(self.interval_seconds)

    def check_now(self):
        try:
            ok = bool(self._probe(self.probe_url))
        except TypeError:
            ok = bool(self._probe())
        except Exception:
            ok = False
        stamp = self._now()
        stamp_iso = _iso(stamp)
        with self._lock:
            self._checks += 1
            self._last_ok = ok
            self._last_checked_at = stamp_iso
            if not ok:
                self._failures += 1
                if self._open_outage is None:
                    outage = {
                        "started_at": stamp_iso,
                        "ended_at": None,
                        "failed_checks": 1,
                        "duration_seconds": 0.0,
                    }
                    self._open_outage = outage
                    self._outages.append(outage)
                else:
                    self._open_outage["failed_checks"] += 1
                    started = _parse_iso(self._open_outage["started_at"])
                    self._open_outage["duration_seconds"] = round(max(0.0, (stamp - started).total_seconds()), 2)
            elif self._open_outage is not None:
                started = _parse_iso(self._open_outage["started_at"])
                self._open_outage["ended_at"] = stamp_iso
                self._open_outage["duration_seconds"] = round(max(0.0, (stamp - started).total_seconds()), 2)
                self._open_outage.pop("ongoing", None)
                self._open_outage = None
        return ok

    def overlaps_outage(self, started_at, ended_at, *, margin_seconds=None):
        """Return the matching outage dict if host was offline within ±margin of [started_at, ended_at]."""
        margin = self.margin_seconds if margin_seconds is None else float(margin_seconds)
        start_dt = _parse_iso(started_at)
        end_dt = _parse_iso(ended_at) or start_dt
        if start_dt is None or end_dt is None:
            return None
        if end_dt < start_dt:
            start_dt, end_dt = end_dt, start_dt
        win_start = start_dt.timestamp() - margin
        win_end = end_dt.timestamp() + margin
        now_ts = self._now().timestamp()
        with self._lock:
            for outage in reversed(self._outages):
                out_start = _parse_iso(outage["started_at"])
                if out_start is None:
                    continue
                out_end = _parse_iso(outage.get("ended_at"))
                out_start_ts = out_start.timestamp()
                out_end_ts = out_end.timestamp() if out_end is not None else now_ts
                if out_start_ts <= win_end and out_end_ts >= win_start:
                    return dict(outage)
        return None

    def classify_failure(self, started_at, ended_at, *, margin_seconds=None):
        """Run an immediate probe on failure so brand-new outages are caught right away."""
        existing = self.overlaps_outage(started_at, ended_at, margin_seconds=margin_seconds)
        if existing is not None:
            return existing
        self.check_now()
        return self.overlaps_outage(started_at, ended_at, margin_seconds=margin_seconds)

    def wait_until_online(self, *, timeout=None, cancelled=None, poll_interval=2.0):
        """Wait briefly for host connectivity to return before auto-retrying a case."""
        with self._lock:
            if self._last_ok is True:
                return True
        limit = self.recovery_wait_seconds if timeout is None else float(timeout)
        deadline = time.monotonic() + max(0.0, limit)
        while True:
            if cancelled and cancelled():
                return False
            if self.check_now():
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            if self._stop.wait(min(poll_interval, remaining)):
                return False

    def snapshot(self):
        with self._lock:
            outages = [dict(item) for item in self._outages]
            total_outage_seconds = round(sum(item.get("duration_seconds", 0.0) for item in outages), 2)
            return {
                "probe_url": self.probe_url,
                "interval_seconds": self.interval_seconds,
                "margin_seconds": self.margin_seconds,
                "checks": self._checks,
                "failures": self._failures,
                "outage_count": len(outages),
                "total_outage_seconds": total_outage_seconds,
                "outages": outages,
                "last_ok": self._last_ok,
                "last_checked_at": self._last_checked_at,
            }


def annotate_host_offline(attempt, outage):
    """Mark a failed attempt as caused by a host network outage."""
    annotated = dict(attempt)
    annotated["env_reason"] = HOST_OFFLINE_LABEL
    annotated["host_outage"] = dict(outage)
    original = (annotated.get("notes") or "").strip()
    if original and not original.startswith(HOST_OFFLINE_LABEL):
        annotated["notes"] = f"{HOST_OFFLINE_LABEL}（原失败信息：{original}）"
    elif not original:
        annotated["notes"] = HOST_OFFLINE_LABEL
    return annotated


def decide_outcome(
    attempts,
    *,
    max_host_retries=MAX_HOST_OFFLINE_RETRIES,
    max_host_busy_reruns=MAX_HOST_BUSY_RERUNS,
    max_host_sleep_reruns=MAX_HOST_SLEEP_RERUNS,
):
    """Decide whether to retry or finalize a case from its attempt history.

    Returns ``(action, final_status, notes, env_reason)`` where ``action`` is
    one of ``"retry_host_offline"``, ``"defer_host_busy"``, ``"defer_host_sleep"``,
    ``"retry_product"``, or ``"final"``. Host-offline, host-busy, and host-sleep
    attempts never count as product failures and do not mark a subsequent pass
    as ``"flaky"``.
    """
    last = attempts[-1]
    status = last["status"]
    host_offline_count = sum(1 for item in attempts if item.get("env_reason") == HOST_OFFLINE_LABEL)
    host_busy_count = sum(1 for item in attempts if item.get("env_reason") == HOST_BUSY_LABEL)
    host_sleep_count = sum(1 for item in attempts if item.get("env_reason") == HOST_SLEEP_LABEL)
    env_labels = (HOST_OFFLINE_LABEL, HOST_BUSY_LABEL, HOST_SLEEP_LABEL)
    product_attempts = [item for item in attempts if item.get("env_reason") not in env_labels]

    if last.get("env_reason") == HOST_OFFLINE_LABEL:
        if host_offline_count <= max_host_retries:
            return ("retry_host_offline", None, last.get("notes"), HOST_OFFLINE_LABEL)
        if product_attempts:
            prior = product_attempts[-1]
            return ("final", prior["status"], last.get("notes") or prior.get("notes"), HOST_OFFLINE_LABEL)
        return ("final", "blocked", last.get("notes") or HOST_OFFLINE_LABEL, HOST_OFFLINE_LABEL)

    if last.get("env_reason") == HOST_SLEEP_LABEL:
        if host_sleep_count <= max_host_sleep_reruns:
            return ("defer_host_sleep", None, last.get("notes"), HOST_SLEEP_LABEL)
        if product_attempts:
            prior = product_attempts[-1]
            return ("final", prior["status"], last.get("notes") or prior.get("notes"), HOST_SLEEP_LABEL)
        return ("final", status, last.get("notes") or HOST_SLEEP_LABEL, HOST_SLEEP_LABEL)

    if last.get("env_reason") == HOST_BUSY_LABEL:
        if host_busy_count <= max_host_busy_reruns:
            return ("defer_host_busy", None, last.get("notes"), HOST_BUSY_LABEL)
        if product_attempts:
            prior = product_attempts[-1]
            return ("final", prior["status"], last.get("notes") or prior.get("notes"), HOST_BUSY_LABEL)
        return ("final", status, last.get("notes") or HOST_BUSY_LABEL, HOST_BUSY_LABEL)

    if status == "pass":
        had_product_failure = any(item["status"] != "pass" for item in product_attempts)
        return ("final", "flaky" if had_product_failure else "pass", last.get("notes"), None)

    if status == "fail" and len(product_attempts) == 1:
        return ("retry_product", None, last.get("notes"), None)

    return ("final", status, last.get("notes"), None)
