//! Our addresses for proxied names are handed out only once the interface,
//! firewall and routes that carry them are in place (DESIGN §178). A
//! connection opened before that follows the previous route into the VPN and
//! stays there until its program gives up.

use super::Routing;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Starting takes a few tenths of a second (two firewall loads with drop
/// protection on). After this long the lookup goes unanswered; the Mac asks
/// again by itself.
const LONGEST_WAIT: Duration = Duration::from_secs(2);
/// Lookups waiting at once. Each keeps one DNS worker; others need theirs.
const MOST_WAITING: usize = 16;

#[derive(Default)]
struct State {
    holds: usize,
    waiting: usize,
}

#[derive(Default)]
pub(super) struct Readiness {
    state: Mutex<State>,
    changed: Condvar,
}

/// Answers wait while this exists.
pub(super) struct Hold(Arc<Routing>);

impl Drop for Hold {
    fn drop(&mut self) {
        self.0.readiness.state.lock().unwrap().holds -= 1;
        self.0.readiness.changed.notify_all();
    }
}

impl Routing {
    pub(super) fn hold_answers(self: &Arc<Self>) -> Hold {
        self.readiness.state.lock().unwrap().holds += 1;
        Hold(self.clone())
    }

    /// False when the routes did not come in time: the caller then gives no
    /// answer at all, never an address that leads elsewhere.
    pub(crate) fn wait_until_routed(&self) -> bool {
        let deadline = Instant::now() + LONGEST_WAIT;
        let mut state = self.readiness.state.lock().unwrap();
        if state.holds == 0 { return true; }
        if state.waiting >= MOST_WAITING { return false; }
        state.waiting += 1;
        while state.holds > 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() { break; }
            state = self.readiness.changed.wait_timeout(state, left).unwrap().0;
        }
        state.waiting -= 1;
        state.holds == 0
    }
}
