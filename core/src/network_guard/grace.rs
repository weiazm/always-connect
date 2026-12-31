//! The clock that gives the network back when the App stays away, and what
//! keeps it going when no thread can start (DESIGN §25.2, §169).

use super::{log, Guard, State};
use std::sync::Arc;
use std::time::Instant;

/// Counts from the moment the App went away. `ticking`: a thread waits for it.
#[derive(Clone, Copy)]
pub(super) struct Grace {
    pub(super) generation: u64,
    pub(super) deadline: Instant,
    pub(super) ticking: bool,
}

impl Guard {
    pub(super) fn start_grace(self: &Arc<Self>, s: &mut State) {
        if s.grace.is_some() {
            return;
        }
        s.grace_generation += 1;
        s.grace = Some(Grace {
            generation: s.grace_generation,
            deadline: Instant::now() + self.settings.grace,
            ticking: false,
        });
        self.run_grace(s);
    }

    /// Gives a grace clock that has no thread one, for the time it has left.
    fn run_grace(self: &Arc<Self>, s: &mut State) {
        let Some(Grace { generation, deadline, ticking: false }) = s.grace else { return };
        let me = Arc::clone(self);
        let started = crate::threads::start("ac-guard-grace", 64 * 1024, move || {
            let mut st = me.state.lock().unwrap();
            loop {
                if st.grace.is_none_or(|g| g.generation != generation) {
                    return; // cancelled or replaced
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                st = me.grace_wake.wait_timeout(st, left).unwrap().0;
            }
            me.grace_expired(st);
        });
        match started {
            Ok(()) => if let Some(clock) = s.grace.as_mut() { clock.ticking = true; },
            Err(error) => log(&format!("guard: grace thread did not start ({error}); the service check takes over")),
        }
    }

    /// The service's regular check: a grace clock whose thread could not start
    /// gets one for the time left, or ends here once that time is up (§169).
    pub fn check_grace(self: &Arc<Self>) {
        let mut s = self.state.lock().unwrap();
        let Some(Grace { deadline, ticking: false, .. }) = s.grace else { return };
        if deadline <= Instant::now() {
            self.grace_expired(s);
        } else {
            self.run_grace(&mut s);
        }
    }

    fn grace_expired(&self, mut s: crate::lock_order::OrderedMutexGuard<'_, State>) {
        s.grace = None;
        if s.owner_present {
            return;
        }
        drop(s);
        log(&format!("guard: no App for {} s, releasing", self.settings.grace.as_secs()));
        let hook = self.on_grace_expired.lock().unwrap().clone();
        if let Some(hook) = hook {
            let run = Arc::clone(&hook);
            if crate::threads::start("ac-guard-release", 512 * 1024, move || run()).is_err() {
                hook();
            }
        }
    }
}
