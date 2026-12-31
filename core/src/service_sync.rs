//! Bounded retry state machine for re-reading background service status and
//! drop-protection hold state after a service restart or transient XPC miss
//! (DESIGN §162).

/// Retry delays in milliseconds after an initial failed attempt (9 retries,
/// ~22 s total window across cold-starts, launchd re-registration, or swaps).
const SCHEDULE_MS: [u32; 9] = [500, 1_000, 1_000, 1_500, 2_000, 3_000, 3_000, 5_000, 5_000];

#[derive(Debug, PartialEq, Eq)]
pub enum SyncDecision {
    Ignore,
    Synced,
    Exhausted,
    RetryAfterMs(u32),
}

#[derive(Default)]
pub struct ServiceSync {
    generation: u32,
    active: bool,
    attempt: usize,
}

impl ServiceSync {
    fn next_generation(&mut self) -> u32 {
        self.generation = self.generation.wrapping_add(1);
        if self.generation == 0 {
            self.generation = 1;
        }
        self.generation
    }

    /// Starts a new sync cycle whose first attempt runs immediately.
    pub fn begin(&mut self) -> u32 {
        self.active = true;
        self.attempt = 0;
        self.next_generation()
    }

    /// Records the outcome of one `(getStatus, getNetworkHeld)` probe for
    /// `generation`. Retries until both succeed or the bounded schedule ends.
    pub fn on_result(&mut self, generation: u32, status_ok: bool, held_ok: bool) -> SyncDecision {
        if !self.active || generation == 0 || generation != self.generation {
            return SyncDecision::Ignore;
        }
        if status_ok && held_ok {
            self.active = false;
            return SyncDecision::Synced;
        }
        if let Some(&delay) = SCHEDULE_MS.get(self.attempt) {
            self.attempt += 1;
            SyncDecision::RetryAfterMs(delay)
        } else {
            self.active = false;
            SyncDecision::Exhausted
        }
    }

    /// Stops any in-flight sync and invalidates pending callbacks (e.g. a new
    /// reset started, or the App is quitting).
    pub fn cancel(&mut self) {
        self.active = false;
        self.attempt = 0;
        self.next_generation();
    }

    /// Marks the state as already confirmed by an external authoritative read
    /// (e.g. an XPC push + successful `getNetworkHeld`), ending retries.
    pub fn note_synced(&mut self) {
        if self.active {
            self.active = false;
            self.attempt = 0;
            self.next_generation();
        }
    }

    pub fn active(&self) -> bool {
        self.active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_success_stops_immediately() {
        let mut sync = ServiceSync::default();
        let gen = sync.begin();
        assert!(sync.active());
        assert_eq!(sync.on_result(gen, true, true), SyncDecision::Synced);
        assert!(!sync.active());
        assert_eq!(sync.on_result(gen, false, false), SyncDecision::Ignore);
    }

    #[test]
    fn partial_or_missed_probes_retry_until_synced_or_exhausted() {
        let mut sync = ServiceSync::default();
        let gen = sync.begin();
        assert_eq!(sync.on_result(gen, false, false), SyncDecision::RetryAfterMs(500));
        assert_eq!(sync.on_result(gen, true, false), SyncDecision::RetryAfterMs(1_000));
        assert!(sync.active());
        assert_eq!(sync.on_result(gen, true, true), SyncDecision::Synced);
        assert!(!sync.active());

        let gen2 = sync.begin();
        for &expected in &SCHEDULE_MS {
            assert_eq!(sync.on_result(gen2, false, false), SyncDecision::RetryAfterMs(expected));
            assert!(sync.active());
        }
        assert_eq!(sync.on_result(gen2, false, false), SyncDecision::Exhausted);
        assert!(!sync.active());
    }

    #[test]
    fn newer_generation_or_cancel_ignores_stale_callbacks() {
        let mut sync = ServiceSync::default();
        let gen1 = sync.begin();
        let gen2 = sync.begin();
        assert_ne!(gen1, gen2);
        assert_eq!(sync.on_result(gen1, false, false), SyncDecision::Ignore);
        assert!(sync.active());
        sync.cancel();
        assert!(!sync.active());
        assert_eq!(sync.on_result(gen2, true, true), SyncDecision::Ignore);
    }

    #[test]
    fn external_authoritative_sync_stops_pending_retries() {
        let mut sync = ServiceSync::default();
        let gen = sync.begin();
        assert_eq!(sync.on_result(gen, true, false), SyncDecision::RetryAfterMs(500));
        sync.note_synced();
        assert!(!sync.active());
        assert_eq!(sync.on_result(gen, false, false), SyncDecision::Ignore);
    }
}
