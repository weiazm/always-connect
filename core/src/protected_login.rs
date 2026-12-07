//! Protected-login retry state when the background service does not answer in time (DESIGN §69.10).

pub const RETRY_LIMIT: u32 = 2;
pub const RETRY_DELAY_MS: u32 = 1500;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ProtectedLoginRetry {
    retries: u32,
    pending: bool,
}

impl ProtectedLoginRetry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an unanswered protected-login request. Returns the retry delay in
    /// milliseconds when another attempt should be scheduled, or `None` once the
    /// retry limit is exhausted (resetting the counter for a later manual start).
    pub fn on_no_answer(&mut self) -> Option<u32> {
        if self.retries < RETRY_LIMIT {
            self.retries += 1;
            self.pending = true;
            Some(RETRY_DELAY_MS)
        } else {
            self.retries = 0;
            self.pending = false;
            None
        }
    }

    /// Consume a scheduled retry timer. Returns `true` only if a retry was still pending.
    pub fn on_timer_fire(&mut self) -> bool {
        if self.pending {
            self.pending = false;
            true
        } else {
            false
        }
    }

    /// Clear retry state when the service answers, the user disconnects, or a fresh manual start runs.
    pub fn reset(&mut self) {
        self.retries = 0;
        self.pending = false;
    }

    pub fn retries(&self) -> u32 {
        self.retries
    }

    pub fn pending(&self) -> bool {
        self.pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_twice_then_stops_and_resets() {
        let mut state = ProtectedLoginRetry::new();
        assert_eq!(state.retries(), 0);
        assert!(!state.pending());

        assert_eq!(state.on_no_answer(), Some(RETRY_DELAY_MS));
        assert_eq!(state.retries(), 1);
        assert!(state.pending());
        assert!(state.on_timer_fire());
        assert!(!state.pending());
        assert!(!state.on_timer_fire());

        assert_eq!(state.on_no_answer(), Some(RETRY_DELAY_MS));
        assert_eq!(state.retries(), 2);
        assert!(state.pending());
        assert!(state.on_timer_fire());
        assert!(!state.pending());

        assert_eq!(state.on_no_answer(), None);
        assert_eq!(state.retries(), 0);
        assert!(!state.pending());
    }

    #[test]
    fn reset_cancels_pending_timer_and_clears_count() {
        let mut state = ProtectedLoginRetry::new();
        assert_eq!(state.on_no_answer(), Some(RETRY_DELAY_MS));
        state.reset();
        assert_eq!(state.retries(), 0);
        assert!(!state.pending());
        assert!(!state.on_timer_fire());
    }
}
