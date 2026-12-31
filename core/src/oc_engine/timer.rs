//! Single per-engine timer scheduler (DESIGN §158).
//!
//! Replaces per-timer `thread::Builder::spawn + thread::sleep` in
//! `oc_engine::lifecycle` (which leaked up to 30+ sleeping threads across rapid
//! connect/disconnect cycles in SOAK-01 and silently dropped reconnect timers
//! if `spawn` failed).
//!
//! Timing semantics match the previous `thread::sleep(Duration)` exactly:
//! - Deadlines are tracked on monotonic `Instant` (`CLOCK_UPTIME_RAW` on macOS,
//!   which pauses during system sleep) and waited via `Condvar::wait_timeout`.
//! - Sleep-inclusive real-time deadlines (`now_ms`) and awake-only counters
//!   (`credential_sent_awake_ms`) remain owned by `lifecycle::recheck_deadlines`
//!   on `Event::Woke` / `Event::NetworkChanged`.
//! - At most one `"ac-engine-timer"` thread exists per engine: 0 threads before
//!   the first timer is armed, 0 CPU wakeups while idle (`Condvar::wait`),
//!   immediate removal on cancel/replace, and immediate exit on engine stop or
//!   drop.
//! - If spawning the timer thread fails (`EAGAIN`/`ENOMEM`), the scheduler logs
//!   a warning and switches to fallback mode so `Shared::run` waits on
//!   `Inbox::recv_until(next_due)` directly on the existing `"ac-engine"`
//!   thread—no reconnect or safety timer is ever silently dropped.

use super::{inbox::Inbox, Event, Shared, Timer};
use crate::lock_order::{LockRank, OrderedCondvar, OrderedMutex};
use crate::network_guard;
use std::sync::{Arc, Weak};
#[cfg(test)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum TimerKey {
    Named(Timer),
    Respawn,
    OfflineDeadline,
    OfflineRecheck,
    NetWatch,
    StopKill { pid: i32, generation: u64 },
    Once(u64),
}

struct TimerEntry {
    key: TimerKey,
    due: Instant,
    seq: u64,
    event: Event,
}

struct TimerState {
    entries: Vec<TimerEntry>,
    next_seq: u64,
    closed: bool,
    worker_gen: u64,
    active_gen: Option<u64>,
    fallback_active: bool,
    live_workers: usize,
    spawn_count: u64,
}

struct TimerInner {
    state: OrderedMutex<TimerState>,
    wake: OrderedCondvar,
    #[cfg(test)]
    fail_spawn: AtomicBool,
}

pub(super) struct TimerScheduler {
    inner: Arc<TimerInner>,
}

impl Default for TimerScheduler {
    fn default() -> Self {
        Self {
            inner: Arc::new(TimerInner {
                state: OrderedMutex::new(
                    LockRank::OcEngineTimer,
                    TimerState {
                        entries: Vec::new(),
                        next_seq: 0,
                        closed: false,
                        worker_gen: 0,
                        active_gen: None,
                        fallback_active: false,
                        live_workers: 0,
                        spawn_count: 0,
                    },
                ),
                wake: OrderedCondvar::new(),
                #[cfg(test)]
                fail_spawn: AtomicBool::new(false),
            }),
        }
    }
}

impl Drop for TimerScheduler {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct WorkerExitGuard {
    inner: Arc<TimerInner>,
    my_gen: u64,
}

impl Drop for WorkerExitGuard {
    fn drop(&mut self) {
        let mut st = self.inner.state.lock().unwrap();
        st.live_workers = st.live_workers.saturating_sub(1);
        if st.active_gen == Some(self.my_gen) {
            st.active_gen = None;
        }
    }
}

fn delay_duration(secs: f64) -> Duration {
    if secs.is_finite() && secs > 0.0 {
        Duration::from_secs_f64(secs)
    } else {
        Duration::ZERO
    }
}

impl TimerScheduler {
    /// Schedules `event` under `key` to fire after `secs` seconds. Any prior
    /// entry with the same `key` is replaced immediately.
    pub(super) fn schedule(
        &self,
        shared: &Arc<Shared>,
        key: TimerKey,
        secs: f64,
        event: Event,
    ) {
        let due = Instant::now() + delay_duration(secs);
        let spawn_gen = {
            let mut st = self.inner.state.lock().unwrap();
            if st.closed {
                return;
            }
            st.entries.retain(|e| e.key != key);
            st.next_seq = st.next_seq.wrapping_add(1);
            let seq = st.next_seq;
            st.entries.push(TimerEntry { key, due, seq, event });
            if st.active_gen.is_none() {
                st.worker_gen = st.worker_gen.wrapping_add(1);
                let my_gen = st.worker_gen;
                st.active_gen = Some(my_gen);
                st.live_workers += 1;
                st.spawn_count += 1;
                st.fallback_active = false;
                Some(my_gen)
            } else {
                None
            }
        };

        if let Some(my_gen) = spawn_gen {
            let inner = Arc::clone(&self.inner);
            let weak = Arc::downgrade(shared);
            let spawn_result = self.spawn_worker(my_gen, inner, weak);
            if let Err(err) = spawn_result {
                network_guard::log(&format!(
                    "[engine] timer thread spawn failed ({err}); falling back to engine loop timer wait"
                ));
                {
                    let mut st = self.inner.state.lock().unwrap();
                    st.live_workers = st.live_workers.saturating_sub(1);
                    if st.active_gen == Some(my_gen) {
                        st.active_gen = None;
                    }
                    if !st.closed {
                        st.fallback_active = true;
                    }
                }
                shared.inbox.wake();
            }
        } else {
            self.inner.wake.notify_all();
        }
    }

    fn spawn_worker(
        &self,
        my_gen: u64,
        inner: Arc<TimerInner>,
        weak: Weak<Shared>,
    ) -> std::io::Result<()> {
        #[cfg(test)]
        if self.inner.fail_spawn.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "injected timer thread spawn failure",
            ));
        }
        std::thread::Builder::new()
            .name("ac-engine-timer".into())
            .stack_size(64 * 1024)
            .spawn(move || worker_loop(my_gen, inner, weak))
            .map(|_| ())
    }

    /// Allocates a unique `TimerKey::Once` for one-shot events without a fixed slot.
    pub(super) fn next_once_key(&self) -> TimerKey {
        let mut st = self.inner.state.lock().unwrap();
        st.next_seq = st.next_seq.wrapping_add(1);
        TimerKey::Once(st.next_seq)
    }

    /// Immediately removes any pending timer matching `key` and wakes the worker.
    pub(super) fn cancel(&self, key: TimerKey, inbox: &Inbox) {
        let wake_inbox = {
            let mut st = self.inner.state.lock().unwrap();
            let before = st.entries.len();
            st.entries.retain(|e| e.key != key);
            st.fallback_active && st.entries.len() != before
        };
        self.inner.wake.notify_all();
        if wake_inbox {
            inbox.wake();
        }
    }

    /// Immediately removes all pending timers while keeping the scheduler reusable.
    pub(super) fn cancel_all(&self, inbox: &Inbox) {
        let wake_inbox = {
            let mut st = self.inner.state.lock().unwrap();
            st.entries.clear();
            st.fallback_active
        };
        self.inner.wake.notify_all();
        if wake_inbox {
            inbox.wake();
        }
    }

    /// Clears all pending timers and wakes the worker thread so it exits
    /// immediately (called when an engine reaches a terminal/stopped state).
    pub(super) fn stop_worker(&self, inbox: &Inbox) {
        let wake_inbox = {
            let mut st = self.inner.state.lock().unwrap();
            st.entries.clear();
            st.active_gen = None;
            st.worker_gen = st.worker_gen.wrapping_add(1);
            let was_fallback = st.fallback_active;
            st.fallback_active = false;
            was_fallback
        };
        self.inner.wake.notify_all();
        if wake_inbox {
            inbox.wake();
        }
    }

    /// Permanently closes the scheduler and wakes any active worker to exit.
    pub(super) fn shutdown(&self) {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.closed = true;
            st.entries.clear();
            st.active_gen = None;
            st.worker_gen = st.worker_gen.wrapping_add(1);
            st.fallback_active = false;
        }
        self.inner.wake.notify_all();
    }

    /// Fallback path for `Shared::run`: delivers all due timers into `inbox`
    /// in `(due, seq)` order when spawning the dedicated timer thread failed.
    pub(super) fn deliver_due_fallback(&self, inbox: &Inbox) {
        let due_events = {
            let mut st = self.inner.state.lock().unwrap();
            if !st.fallback_active || st.entries.is_empty() {
                return;
            }
            pop_due_sorted(&mut st.entries, Instant::now())
        };
        for event in due_events {
            inbox.send(event);
        }
    }

    /// Fallback path for `Shared::run`: returns the earliest pending timer
    /// deadline if fallback mode is active.
    pub(super) fn fallback_next_due(&self) -> Option<Instant> {
        let st = self.inner.state.lock().unwrap();
        if !st.fallback_active {
            return None;
        }
        st.entries.iter().map(|e| e.due).min()
    }

    #[cfg(test)]
    pub(super) fn set_fail_spawn_for_test(&self, fail: bool) {
        self.inner.fail_spawn.store(fail, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(super) fn live_worker_count(&self) -> usize {
        self.inner.state.lock().unwrap().live_workers
    }

    #[cfg(test)]
    pub(super) fn worker_spawn_count(&self) -> u64 {
        self.inner.state.lock().unwrap().spawn_count
    }

    #[cfg(test)]
    pub(super) fn pending_count(&self) -> usize {
        self.inner.state.lock().unwrap().entries.len()
    }
}

fn pop_due_sorted(entries: &mut Vec<TimerEntry>, now: Instant) -> Vec<Event> {
    let mut ready = Vec::new();
    let mut i = 0;
    while i < entries.len() {
        if entries[i].due <= now {
            ready.push(entries.swap_remove(i));
        } else {
            i += 1;
        }
    }
    ready.sort_by_key(|e| (e.due, e.seq));
    ready.into_iter().map(|e| e.event).collect()
}

fn worker_loop(my_gen: u64, inner: Arc<TimerInner>, weak: Weak<Shared>) {
    let _guard = WorkerExitGuard {
        inner: Arc::clone(&inner),
        my_gen,
    };
    loop {
        let ready_events = {
            let mut st = inner.state.lock().unwrap();
            if st.closed || st.active_gen != Some(my_gen) {
                return;
            }
            let Some(earliest) = st.entries.iter().map(|e| e.due).min() else {
                drop(inner.wake.wait(st).unwrap());
                continue;
            };
            let now = Instant::now();
            if earliest <= now {
                pop_due_sorted(&mut st.entries, now)
            } else {
                drop(inner.wake.wait_timeout(st, earliest - now).unwrap());
                continue;
            }
        };
        if ready_events.is_empty() {
            continue;
        }
        let Some(shared) = weak.upgrade() else {
            return;
        };
        for event in ready_events {
            shared.inbox.send(event);
        }
    }
}

#[cfg(test)]
#[path = "timer_tests.rs"]
mod tests;
