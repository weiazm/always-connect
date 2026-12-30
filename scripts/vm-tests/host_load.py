"""Read-only host load & swap monitor for VM test batches.

Checks 1-minute load average and macOS swap pressure (``sysctl vm.swapusage``)
before each guest case starts: when the host is busy (e.g. another heavy local
test is running), waits up to 10 minutes before starting the case and tracks
wait time separately so case durations stay accurate.

Also samples host load in the background during execution: if a case fails with
a timeout-class error while host load or swap spiked, marks that attempt as
``宿主机繁忙`` (preserving the original first attempt record) so the runner can
defer the case to the end of the batch for a clean rerun.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import os
import re
import subprocess
from threading import Event, Lock, Thread
import time


HOST_BUSY_LABEL = "宿主机繁忙"
HOST_SLEEP_LABEL = "宿主机睡眠"
DEFAULT_MAX_LOAD1 = 24.0
DEFAULT_MAX_SWAP_PCT = 90.0
DEFAULT_MIN_SWAP_FREE_MB = 512.0
DEFAULT_SPIKE_LOAD1 = 24.0
DEFAULT_SPIKE_SWAP_PCT = 92.0
DEFAULT_SPIKE_SWAP_FREE_MB = 384.0
DEFAULT_MAX_WAIT_SECONDS = 600.0
DEFAULT_POLL_INTERVAL = 10.0
DEFAULT_SAMPLE_INTERVAL = 5.0
SPIKE_MARGIN_SECONDS = 15.0
DEFAULT_SLEEP_JUMP_SECONDS = 15.0
SLEEP_MARGIN_SECONDS = 30.0
MAX_HOST_BUSY_RERUNS = 1
MAX_HOST_SLEEP_RERUNS = 1
FAILURE_STATUSES = frozenset(("fail", "blocked", "inject-failed"))

_SWAP_FIELD = re.compile(r"\b(total|used|free)\s*=\s*([0-9]+(?:\.[0-9]+)?)([KMGTP]?)", re.I)
_UNIT_TO_MB = {"K": 1.0 / 1024.0, "M": 1.0, "G": 1024.0, "T": 1024.0 * 1024.0, "": 1.0 / (1024.0 * 1024.0)}

_TIMEOUT_PATTERNS = (
    re.compile(r"\btimed?\s*out\b", re.I),
    re.compile(r"\bwithin\s+(?:\d+(?:\.\d+)?\s*(?:s|sec|seconds?)\b|(?:one|two|three|four|five|ten|fifteen|twenty|thirty|forty|fifty|sixty)\s+seconds?\b)", re.I),
    re.compile(r"\bexceeded\s+its\s+declared\s+budget\b", re.I),
    re.compile(
        r"\bdid\s+not\s+(?:come\s+back|restore|settle|report|start|finish|become|appear|"
        r"disappear|confirm|turn|recover|activate|return|answer|respond|reconnect|reopen|"
        r"exit|reach|receive|stop|adopt)\b",
        re.I,
    ),
)
_NON_TIMEOUT_GUARDS = (
    re.compile(r"\bleaked?\b", re.I),
    re.compile(r"\bforbidden\b", re.I),
    re.compile(r"\banchor\s+cleared\b", re.I),
    re.compile(r"\bPF\s+rules?\s+remain\b", re.I),
    re.compile(r"\bunexpectedly\b", re.I),
    re.compile(r"\bstole\s+foreground\s+focus\b", re.I),
    re.compile(r"\bGuest\s+state\s+not\s+clean\b", re.I),
)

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
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_swapusage(text):
    """Parse ``sysctl -n vm.swapusage`` output into MiB figures."""
    found = {}
    for key, number, unit in _SWAP_FIELD.findall(text or ""):
        scale = _UNIT_TO_MB.get(unit.upper(), 1.0)
        found[key.lower()] = round(float(number) * scale, 2)
    total = found.get("total", 0.0)
    used = found.get("used", 0.0)
    free = found.get("free", max(0.0, total - used))
    used_pct = round((used / total) * 100.0, 1) if total > 0 else 0.0
    return {
        "swap_total_mb": total,
        "swap_used_mb": used,
        "swap_free_mb": free,
        "swap_used_pct": used_pct,
    }


def default_probe():
    """Read-only sample of macOS 1-minute load average and swap usage."""
    try:
        load1 = round(float(os.getloadavg()[0]), 2)
    except OSError:
        load1 = 0.0
    swap = {"swap_total_mb": 0.0, "swap_used_mb": 0.0, "swap_free_mb": 0.0, "swap_used_pct": 0.0}
    try:
        reply = subprocess.run(
            ("/usr/sbin/sysctl", "-n", "vm.swapusage"),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=3.0,
        )
        if reply.returncode == 0:
            swap = parse_swapusage(reply.stdout)
    except (OSError, subprocess.SubprocessError):
        pass
    return {"load1": load1, **swap}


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


def is_timeout_failure(attempt):
    """Return True if a failed attempt looks like a timeout rather than a logic/leak assertion."""
    if not isinstance(attempt, dict):
        return False
    if attempt.get("dirty_cleanup"):
        return False
    if attempt.get("status") not in FAILURE_STATUSES:
        return False
    if attempt.get("error_type") in ("TimeoutExpired", "TimeoutError"):
        return True
    notes = str(attempt.get("notes") or "")
    if not notes:
        return False
    if any(guard.search(notes) for guard in _NON_TIMEOUT_GUARDS):
        return False
    return any(pattern.search(notes) for pattern in _TIMEOUT_PATTERNS)


def annotate_host_busy(attempt, spike):
    """Mark a timeout failure attempt as caused by high host load/swap pressure."""
    annotated = dict(attempt)
    annotated["env_reason"] = HOST_BUSY_LABEL
    annotated["host_busy"] = True
    annotated["host_load_spike"] = dict(spike)
    original = (annotated.get("notes") or "").strip()
    detail = f"load1={spike['peak_load1']:.1f}, swap={spike['peak_swap_used_pct']:.1f}%"
    if original and not original.startswith(HOST_BUSY_LABEL):
        annotated["notes"] = f"{HOST_BUSY_LABEL}（{detail}；原失败信息：{original}）"
    elif not original:
        annotated["notes"] = f"{HOST_BUSY_LABEL}（{detail}）"
    return annotated


def annotate_host_sleep(attempt, event):
    """Mark a failed attempt as overlapping a host sleep/wake event."""
    annotated = dict(attempt)
    annotated["env_reason"] = HOST_SLEEP_LABEL
    annotated["host_sleep"] = True
    annotated["host_sleep_event"] = dict(event)
    original = (annotated.get("notes") or "").strip()
    detail = f"时钟跳变 {event['jump_seconds']:.1f}s"
    if original and not original.startswith(HOST_SLEEP_LABEL):
        annotated["notes"] = f"{HOST_SLEEP_LABEL}（{detail}；原失败信息：{original}）"
    elif not original:
        annotated["notes"] = f"{HOST_SLEEP_LABEL}（{detail}）"
    return annotated


class HostLoadMonitor:
    """Background read-only host load, swap & sleep monitor with pre-case throttling."""

    def __init__(
        self,
        *,
        probe=default_probe,
        max_load1=DEFAULT_MAX_LOAD1,
        max_swap_pct=DEFAULT_MAX_SWAP_PCT,
        min_swap_free_mb=DEFAULT_MIN_SWAP_FREE_MB,
        spike_load1=DEFAULT_SPIKE_LOAD1,
        spike_swap_pct=DEFAULT_SPIKE_SWAP_PCT,
        spike_swap_free_mb=DEFAULT_SPIKE_SWAP_FREE_MB,
        max_wait_seconds=DEFAULT_MAX_WAIT_SECONDS,
        poll_interval=DEFAULT_POLL_INTERVAL,
        sample_interval=DEFAULT_SAMPLE_INTERVAL,
        margin_seconds=SPIKE_MARGIN_SECONDS,
        sleep_jump_seconds=DEFAULT_SLEEP_JUMP_SECONDS,
        sleep_margin_seconds=SLEEP_MARGIN_SECONDS,
        now_fn=_utc_now,
        mono_fn=time.monotonic,
        sleep_fn=None,
    ):
        self._probe = probe
        self.max_load1 = float(max_load1)
        self.max_swap_pct = float(max_swap_pct)
        self.min_swap_free_mb = float(min_swap_free_mb)
        self.spike_load1 = float(spike_load1)
        self.spike_swap_pct = float(spike_swap_pct)
        self.spike_swap_free_mb = float(spike_swap_free_mb)
        self.max_wait_seconds = float(max_wait_seconds)
        self.poll_interval = float(poll_interval)
        self.sample_interval = float(sample_interval)
        self.margin_seconds = float(margin_seconds)
        self.sleep_jump_seconds = float(sleep_jump_seconds)
        self.sleep_margin_seconds = float(sleep_margin_seconds)
        self._now = now_fn
        self._mono = mono_fn
        self._sleep = sleep_fn
        self._lock = Lock()
        self._stop = Event()
        self._thread = None
        self._samples = []
        self._checks = 0
        self._busy_samples = 0
        self._peak_load1 = 0.0
        self._peak_swap_pct = 0.0
        self._total_wait_seconds = 0.0
        self._waits = []
        self._busy_reruns = []
        self._sleep_events = []
        self._sleep_reruns = []
        self._last_wall = None
        self._last_mono = None

    def is_busy(self, sample):
        if sample.get("load1", 0.0) >= self.max_load1:
            return True
        total = sample.get("swap_total_mb", 0.0)
        if total > 0 and (
            sample.get("swap_used_pct", 0.0) >= self.max_swap_pct
            or sample.get("swap_free_mb", total) < self.min_swap_free_mb
        ):
            return True
        return False

    def is_spike(self, sample):
        if sample.get("load1", 0.0) >= self.spike_load1:
            return True
        total = sample.get("swap_total_mb", 0.0)
        if total > 0 and (
            sample.get("swap_used_pct", 0.0) >= self.spike_swap_pct
            or sample.get("swap_free_mb", total) < self.spike_swap_free_mb
        ):
            return True
        return False

    def start(self):
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self
            self._stop.clear()
            self._thread = Thread(target=self._loop, name="host-load", daemon=True)
            self._thread.start()
        return self

    def stop(self):
        self._stop.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=max(2.0, self.sample_interval + 2.0))
        with self._lock:
            self._thread = None

    def __enter__(self):
        return self.start()

    def __exit__(self, *_exc):
        self.stop()

    def _loop(self):
        while not self._stop.is_set():
            self.sample_now()
            self._stop.wait(self.sample_interval)

    def sample_now(self):
        try:
            raw = dict(self._probe())
        except Exception:
            raw = {"load1": 0.0, "swap_total_mb": 0.0, "swap_used_mb": 0.0, "swap_free_mb": 0.0, "swap_used_pct": 0.0}
        stamp = self._now()
        mono = float(self._mono())
        entry = {
            "at": _iso(stamp),
            "ts": stamp.timestamp(),
            "load1": round(float(raw.get("load1", 0.0)), 2),
            "swap_total_mb": round(float(raw.get("swap_total_mb", 0.0)), 2),
            "swap_used_mb": round(float(raw.get("swap_used_mb", 0.0)), 2),
            "swap_free_mb": round(float(raw.get("swap_free_mb", 0.0)), 2),
            "swap_used_pct": round(float(raw.get("swap_used_pct", 0.0)), 1),
        }
        with self._lock:
            if self._last_wall is not None and self._last_mono is not None:
                wall_delta = stamp.timestamp() - self._last_wall.timestamp()
                mono_delta = max(0.0, mono - self._last_mono)
                jump = wall_delta - mono_delta
                if jump >= self.sleep_jump_seconds:
                    self._sleep_events.append({
                        "started_at": _iso(self._last_wall),
                        "ended_at": _iso(stamp),
                        "jump_seconds": round(jump, 1),
                        "source": "clock_jump",
                    })
                    if len(self._sleep_events) > 100:
                        self._sleep_events = self._sleep_events[-100:]
            self._last_wall = stamp
            self._last_mono = mono
            self._checks += 1
            if self.is_busy(entry):
                self._busy_samples += 1
            self._peak_load1 = max(self._peak_load1, entry["load1"])
            self._peak_swap_pct = max(self._peak_swap_pct, entry["swap_used_pct"])
            self._samples.append(entry)
            # Retain recent 3 hours at 5s interval (~2160 samples).
            if len(self._samples) > 3000:
                self._samples = self._samples[-3000:]
        return entry

    def wait_until_calm(self, *, case_id=None, max_wait_seconds=None, poll_interval=None, cancelled=None):
        """Wait before starting a case while host load or swap is over threshold.

        Returns the waited duration in seconds (0.0 if already calm). Wait time
        is recorded separately from case durations.
        """
        sample = self.sample_now()
        if not self.is_busy(sample):
            return 0.0
        limit = self.max_wait_seconds if max_wait_seconds is None else float(max_wait_seconds)
        step = self.poll_interval if poll_interval is None else float(poll_interval)
        if limit <= 0:
            return 0.0
        started = time.monotonic()
        initial = sample
        timed_out = False
        while True:
            if cancelled and cancelled():
                break
            elapsed = time.monotonic() - started
            remaining = limit - elapsed
            if remaining <= 0:
                timed_out = True
                break
            nap = min(step, remaining)
            if self._sleep is not None:
                self._sleep(nap)
            elif self._stop.wait(nap):
                break
            sample = self.sample_now()
            if not self.is_busy(sample):
                break
        waited = round(max(0.0, time.monotonic() - started), 2)
        with self._lock:
            self._total_wait_seconds = round(self._total_wait_seconds + waited, 2)
            if len(self._waits) < 200:
                self._waits.append({
                    "case_id": case_id,
                    "waited_seconds": waited,
                    "initial_load1": initial["load1"],
                    "final_load1": sample["load1"],
                    "initial_swap_used_pct": initial["swap_used_pct"],
                    "final_swap_used_pct": sample["swap_used_pct"],
                    "timed_out": timed_out,
                })
        return waited

    def spike_during(self, started_at, ended_at, *, margin_seconds=None):
        """Return spike summary if host load or swap spiked during [started_at, ended_at]."""
        margin = self.margin_seconds if margin_seconds is None else float(margin_seconds)
        start_dt = _parse_iso(started_at)
        end_dt = _parse_iso(ended_at) or start_dt
        if start_dt is None or end_dt is None:
            return None
        if end_dt < start_dt:
            start_dt, end_dt = end_dt, start_dt
        win_start = start_dt.timestamp() - margin
        win_end = end_dt.timestamp() + margin
        with self._lock:
            window = [item for item in self._samples if win_start <= item["ts"] <= win_end]
        if not window:
            return None
        spiking = [item for item in window if self.is_spike(item)]
        if not spiking:
            return None
        return {
            "peak_load1": round(max(item["load1"] for item in spiking), 2),
            "peak_swap_used_pct": round(max(item["swap_used_pct"] for item in spiking), 1),
            "min_swap_free_mb": round(min(item["swap_free_mb"] for item in spiking), 2),
            "samples": len(spiking),
        }

    def sleep_during(self, started_at, ended_at, *, margin_seconds=None):
        """Return matching host sleep event if [started_at, ended_at] overlapped a sleep."""
        margin = self.sleep_margin_seconds if margin_seconds is None else float(margin_seconds)
        start_dt = _parse_iso(started_at)
        end_dt = _parse_iso(ended_at) or start_dt
        if start_dt is None or end_dt is None:
            return None
        if end_dt < start_dt:
            start_dt, end_dt = end_dt, start_dt
        win_start = start_dt.timestamp() - margin
        win_end = end_dt.timestamp() + margin
        with self._lock:
            for event in reversed(self._sleep_events):
                ev_start = _parse_iso(event["started_at"])
                ev_end = _parse_iso(event["ended_at"])
                if ev_start is None or ev_end is None:
                    continue
                if ev_start.timestamp() <= win_end and ev_end.timestamp() >= win_start:
                    return dict(event)
        return None

    def classify_sleep_failure(self, attempt, started_at, ended_at):
        """Classify any non-dirty failure overlapping a detected host sleep event."""
        if not isinstance(attempt, dict) or attempt.get("dirty_cleanup"):
            return None
        if attempt.get("status") not in FAILURE_STATUSES:
            return None
        self.sample_now()
        return self.sleep_during(started_at, ended_at)

    def classify_timeout_failure(self, attempt, started_at, ended_at):
        """Classify a timeout failure as host-busy if host load/swap spiked during execution."""
        if not is_timeout_failure(attempt):
            return None
        self.sample_now()
        return self.spike_during(started_at, ended_at)

    def record_busy_rerun(self, case_id):
        with self._lock:
            if case_id not in self._busy_reruns:
                self._busy_reruns.append(case_id)

    def record_sleep_rerun(self, case_id):
        with self._lock:
            if case_id not in self._sleep_reruns:
                self._sleep_reruns.append(case_id)

    def snapshot(self):
        with self._lock:
            return {
                "max_load1": self.max_load1,
                "max_swap_pct": self.max_swap_pct,
                "spike_load1": self.spike_load1,
                "spike_swap_pct": self.spike_swap_pct,
                "max_wait_seconds": self.max_wait_seconds,
                "checks": self._checks,
                "busy_samples": self._busy_samples,
                "peak_load1": self._peak_load1,
                "peak_swap_used_pct": self._peak_swap_pct,
                "total_wait_seconds": self._total_wait_seconds,
                "wait_count": len(self._waits),
                "host_busy_rerun_ids": list(self._busy_reruns),
                "host_sleep_rerun_ids": list(self._sleep_reruns),
                "sleep_event_count": len(self._sleep_events),
                "sleep_events": list(self._sleep_events[-20:]),
                "waits": list(self._waits[-50:]),
            }
