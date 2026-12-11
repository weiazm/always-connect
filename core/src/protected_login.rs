//! Retry temporary failures before the VPN engine starts (DESIGN §106).

const RETRY_LIMIT: u32 = 2;
const RETRY_DELAY_MS: u32 = 1_500;
const MAX_AUTOMATIC_DELAY_MS: u32 = 30_000;

#[derive(Clone, Copy)]
pub enum WaitFor {
    Service,
    PhysicalNetwork,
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
    pending: Option<WaitFor>,
}

impl ProtectedLoginRetry {
    pub fn wait(&mut self, reason: WaitFor, automatic: bool) -> Option<u32> {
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
        for reason in [Service, PhysicalNetwork] {
            assert_eq!(retry.wait(reason, true), Some(1_500));
            retry.reset();
            assert_eq!(retry.on_timer_fire(true), Ignore);
        }
    }
}
