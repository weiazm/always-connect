//! Do the names people use right now get an answer at all (DESIGN §134.5)?
//! Nothing is asked for this: it only watches the lookups that come in
//! anyway, so an idle Mac pays nothing. Several different names in a row
//! without one answer is a suspicion, which the App then checks for real.

use std::ffi::c_int;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// This many different names, and not one answered.
const NAMES: usize = 3;
/// How long a name counts after it was last asked for.
const WINDOW: Duration = Duration::from_secs(8);
/// A lookup this old without an answer counts as unanswered already.
const PATIENCE: Duration = Duration::from_secs(2);
/// An answer later than this finds nobody waiting any more.
const TOO_LATE: Duration = Duration::from_secs(5);
/// Told at most this often.
const QUIET: Duration = Duration::from_secs(8);
/// Enough to judge by; a burst of names must not grow it.
const KEPT: usize = 16;

struct Asked {
    name: u64,
    first: Instant,
    last: Instant,
    failed: bool,
}

#[derive(Default)]
struct State {
    waiting: Vec<Asked>,
    told: Option<Instant>,
}

impl State {
    fn asked(&mut self, name: u64, now: Instant) {
        self.waiting.retain(|asked| now.duration_since(asked.last) < WINDOW);
        if let Some(asked) = self.waiting.iter_mut().find(|asked| asked.name == name) {
            asked.last = now;
        } else if self.waiting.len() < KEPT {
            self.waiting.push(Asked { name, first: now, last: now, failed: false });
        }
    }

    fn ended(&mut self, name: u64, outcome: Outcome, asked_at: Instant, now: Instant) {
        match outcome {
            Outcome::Answered if now.duration_since(asked_at) < TOO_LATE => self.waiting.clear(),
            Outcome::OwnAddress => self.waiting.retain(|asked| asked.name != name),
            _ => if let Some(asked) = self.waiting.iter_mut().find(|asked| asked.name == name) { asked.failed = true; },
        }
    }

    fn suspicious(&self, now: Instant) -> bool {
        self.waiting.iter().filter(|asked| now.duration_since(asked.last) < WINDOW
            && (asked.failed || now.duration_since(asked.first) >= PATIENCE)).count() >= NAMES
    }

    fn tell(&mut self, now: Instant) -> bool {
        if !self.suspicious(now) || self.told.is_some_and(|at| now.duration_since(at) < QUIET) { return false; }
        self.told = Some(now);
        true
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Outcome {
    /// A server's own word, an unknown name included.
    Answered,
    /// Our address for a proxied name: no server was asked, so it says
    /// nothing about the others.
    OwnAddress,
    Unanswered,
}

#[derive(Default)]
pub(super) struct Unanswered(Mutex<State>);

impl Unanswered {
    /// Runs one lookup and notes how it ended.
    pub(super) fn watch<T>(&self, name: &str, lookup: impl FnOnce() -> T, outcome: impl FnOnce(&T) -> Outcome) -> T {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        name.hash(&mut hasher);
        let (name, asked_at) = (hasher.finish(), Instant::now());
        self.note(|state| state.asked(name, asked_at));
        let result = lookup();
        let outcome = outcome(&result);
        self.note(|state| state.ended(name, outcome, asked_at, Instant::now()));
        result
    }

    fn note(&self, change: impl FnOnce(&mut State)) {
        let tell = {
            let mut state = self.0.lock().unwrap();
            change(&mut state);
            state.tell(Instant::now())
        };
        if tell { if let Some(listener) = LISTENER.get() { listener(1); } }
    }

    pub(super) fn suspicious(&self) -> bool { self.0.lock().unwrap().suspicious(Instant::now()) }
}

type Listener = extern "C" fn(c_int);
static LISTENER: OnceLock<Listener> = OnceLock::new();

/// Called from a DNS worker when names go unanswered; must not block.
#[no_mangle]
pub extern "C" fn ac_names_unanswered_listener(listener: Listener) {
    let _ = LISTENER.set(listener);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(start: Instant, seconds: f64) -> Instant { start + Duration::from_secs_f64(seconds) }

    #[test]
    fn three_names_without_an_answer_are_suspicious_once() {
        let (start, mut state) = (Instant::now(), State::default());
        for name in 1..=2 { state.asked(name, start); state.ended(name, Outcome::Unanswered, start, start); }
        state.asked(1, at(start, 1.0));
        assert!(!state.suspicious(at(start, 1.0)), "two names may well be two dead sites");
        state.asked(3, at(start, 1.0));
        assert!(!state.suspicious(at(start, 1.5)), "the third is still being asked for");
        assert!(state.tell(at(start, 3.0)) && !state.tell(at(start, 5.0)), "told once, not on every lookup");
        assert!(!state.suspicious(at(start, 9.5)), "names nobody asks for any more say nothing");
    }

    #[test]
    fn one_timely_answer_ends_the_suspicion() {
        let (start, mut state) = (Instant::now(), State::default());
        for name in 1..=4 { state.asked(name, start); state.ended(name, Outcome::Unanswered, start, start); }
        assert!(state.suspicious(start));
        state.asked(5, start);
        state.ended(5, Outcome::Answered, start, at(start, 6.7));
        assert!(state.suspicious(at(start, 6.7)), "an answer after the browser gave up helps nobody");
        state.ended(5, Outcome::Answered, at(start, 6.8), at(start, 7.0));
        assert!(!state.suspicious(at(start, 7.0)));
    }

    #[test]
    fn a_proxied_name_says_nothing_about_the_others() {
        let (start, mut state) = (Instant::now(), State::default());
        for name in 1..=3 { state.asked(name, start); state.ended(name, Outcome::Unanswered, start, start); }
        state.asked(9, start);
        state.ended(9, Outcome::OwnAddress, start, start);
        assert!(state.suspicious(start) && state.waiting.len() == 3);
    }

    #[test]
    fn a_burst_of_names_stays_small() {
        let (start, mut state) = (Instant::now(), State::default());
        for name in 0..10_000 { state.asked(name, start); }
        assert_eq!(state.waiting.len(), KEPT);
    }
}
