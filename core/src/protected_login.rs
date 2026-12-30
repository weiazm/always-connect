//! Retry temporary failures before the VPN engine starts (DESIGN §106).

const RETRY_LIMIT: u32 = 2;
const RETRY_DELAY_MS: u32 = 1_500;
const PREVIOUS_STOP_LIMIT: u32 = 10;
const PREVIOUS_STOP_DELAY_MS: u32 = 1_000;
const MAX_AUTOMATIC_DELAY_MS: u32 = 30_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum WaitFor {
    Service,
    PhysicalNetwork,
    PreviousStop,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TimerAction {
    Ignore,
    Retry,
    Wait(u32),
}

#[derive(Default)]
pub struct ProtectedLoginRetry {
    retries: u32,
    stop_retries: u32,
    pending: Option<WaitFor>,
}

impl ProtectedLoginRetry {
    pub fn wait(&mut self, reason: WaitFor, automatic: bool) -> Option<u32> {
        if matches!(reason, WaitFor::PreviousStop) {
            if !automatic && self.stop_retries >= PREVIOUS_STOP_LIMIT {
                self.reset();
                return None;
            }
            self.pending = Some(WaitFor::PreviousStop);
            if self.stop_retries < PREVIOUS_STOP_LIMIT {
                self.stop_retries += 1;
                return Some(PREVIOUS_STOP_DELAY_MS);
            }
            return Some(self.back_off());
        }
        if !automatic && (matches!(reason, WaitFor::PhysicalNetwork) || self.retries >= RETRY_LIMIT) {
            self.reset();
            return None;
        }
        self.pending = Some(reason);
        if automatic {
            Some(self.back_off())
        } else {
            self.retries += 1;
            Some(RETRY_DELAY_MS)
        }
    }

    pub fn on_timer_fire(&mut self, physical_ready: bool) -> TimerAction {
        match self.pending {
            None => TimerAction::Ignore,
            Some(WaitFor::PhysicalNetwork) if !physical_ready => TimerAction::Wait(self.back_off()),
            Some(_) => {
                self.pending = None;
                TimerAction::Retry
            }
        }
    }

    fn back_off(&mut self) -> u32 {
        let delay = (RETRY_DELAY_MS << self.retries.min(5)).min(MAX_AUTOMATIC_DELAY_MS);
        self.retries = self.retries.saturating_add(1);
        delay
    }

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn waiting_for_network(&self) -> bool {
        matches!(self.pending, Some(WaitFor::PhysicalNetwork))
    }

    pub fn waiting_for_previous_stop(&self) -> bool {
        matches!(self.pending, Some(WaitFor::PreviousStop))
    }
}

#[cfg(test)]
mod tests {
    use super::{TimerAction::*, WaitFor::*, *};

    #[test]
    fn manual_start_retries_service_twice_but_never_waits_for_network() {
        let mut retry = ProtectedLoginRetry::default();
        for _ in 0..2 {
            assert_eq!(retry.wait(Service, false), Some(1_500));
            assert_eq!(retry.on_timer_fire(false), Retry);
            assert_eq!(retry.on_timer_fire(true), Ignore);
        }
        assert_eq!(retry.wait(Service, false), None);
        assert_eq!(retry.wait(PhysicalNetwork, false), None);
        assert_eq!(retry.wait(Service, false), Some(1_500));
    }

    #[test]
    fn automatic_start_waits_for_late_service_then_late_network() {
        let mut retry = ProtectedLoginRetry::default();
        for delay in [1_500, 3_000, 6_000, 12_000, 24_000, 30_000, 30_000] {
            assert_eq!(retry.wait(Service, true), Some(delay));
            assert_eq!(retry.on_timer_fire(false), Retry);
        }
        for _ in 0..2 {
            assert_eq!(retry.wait(PhysicalNetwork, true), Some(30_000));
            assert!(retry.waiting_for_network());
            assert_eq!(retry.on_timer_fire(false), Wait(30_000));
            assert_eq!(retry.on_timer_fire(true), Retry);
            assert!(!retry.pending());
        }
        retry.reset();
        assert_eq!(retry.wait(Service, true), Some(1_500));
    }

    #[test]
    fn cancel_discards_queued_network_and_service_timers() {
        let mut retry = ProtectedLoginRetry::default();
        for reason in [Service, PhysicalNetwork, PreviousStop] {
            assert!(retry.wait(reason, true).is_some());
            retry.reset();
            assert_eq!(retry.on_timer_fire(true), Ignore);
            assert!(!retry.pending());
            assert!(!retry.waiting_for_previous_stop());
        }
    }

    #[test]
    fn manual_previous_stop_waits_1s_up_to_10s_independently_of_service_budget() {
        let mut retry = ProtectedLoginRetry::default();
        for _ in 0..10 {
            assert_eq!(retry.wait(PreviousStop, false), Some(1_000));
            assert!(retry.pending());
            assert!(retry.waiting_for_previous_stop());
            assert!(!retry.waiting_for_network());
            assert_eq!(retry.on_timer_fire(false), Retry);
            assert_eq!(retry.on_timer_fire(true), Ignore);
        }
        // Exceeding 10 s stops retrying and resets state.
        assert_eq!(retry.wait(PreviousStop, false), None);
        assert!(!retry.pending());
        assert!(!retry.waiting_for_previous_stop());

        // Waiting 5 s for a previous stop must not consume the 3 s service-unresponsive budget.
        for _ in 0..5 {
            assert_eq!(retry.wait(PreviousStop, false), Some(1_000));
            assert_eq!(retry.on_timer_fire(true), Retry);
        }
        for _ in 0..2 {
            assert_eq!(retry.wait(Service, false), Some(1_500));
            assert!(!retry.waiting_for_previous_stop());
            assert_eq!(retry.on_timer_fire(true), Retry);
        }
        assert_eq!(retry.wait(Service, false), None);
    }
}
