//! Narrow DTLS bootstrap login-flow allowance and its wakeable expiry thread
//! (extracted from `network_guard.rs`, DESIGN §158).

use super::{text, Guard, State};
use std::sync::Arc;
use std::time::{Duration, Instant};

impl Guard {
    /// Only amend the narrow login policy of this exact engine. Returning to
    /// TCP-only must never overwrite a newer normal tunnel or another owner.
    pub(crate) fn allow_login_flow(
        self: &Arc<Self>,
        holder: &str,
        flow: &crate::relay::DatagramFlow,
    ) -> bool {
        let mut state = self.state.lock().unwrap();
        let Some(record) = state.record.as_ref() else {
            return false;
        };
        if !state.owner_present
            || record.holder != holder
            || Self::is_stale(&state, holder)
            || Self::is_suppressed(&state, holder)
            || record.connected
            || !record.inputs.tunnel_if.is_empty()
            || record.inputs.login_port.is_none()
        {
            return false;
        }
        if record.inputs.negotiated_flow.as_ref() == Some(flow) {
            return true;
        }
        let mut next = record.inputs.clone();
        next.negotiated_flow = Some(flow.clone());
        if text(false, &next).is_none() {
            return false;
        }
        // Arm expiry before loading; wakes immediately via `dtls_wake` when
        // the tunnel connects, disconnects, or replaces the login flow (§158).
        state.dtls_flow_generation = state.dtls_flow_generation.wrapping_add(1);
        let gen = state.dtls_flow_generation;
        self.dtls_wake.notify_all();
        let (guard, expiry_holder, flow) =
            (Arc::downgrade(self), holder.to_owned(), flow.clone());
        if std::thread::Builder::new()
            .name("ac-dtls-bootstrap".into())
            .stack_size(64 * 1024)
            .spawn(move || {
                let still = |s: &State| {
                    s.dtls_flow_generation == gen
                        && s.record.as_ref().is_some_and(|r| {
                            r.holder == expiry_holder
                                && r.inputs.negotiated_flow.as_ref() == Some(&flow)
                        })
                };
                let deadline = Instant::now() + Duration::from_secs(15);
                while let Some(guard) = guard.upgrade() {
                    let s = guard.state.lock().unwrap();
                    if !still(&s) {
                        return;
                    }
                    let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    let _ = guard.dtls_wake.wait_timeout(s, left);
                }
                while let Some(guard) = guard.upgrade() {
                    if guard.expire_login_flow(&expiry_holder, &flow) {
                        return;
                    }
                    let s = guard.state.lock().unwrap();
                    if !still(&s) {
                        return;
                    }
                    let _ = guard.dtls_wake.wait_timeout(s, Duration::from_secs(1));
                }
            })
            .is_err()
        {
            return false;
        }
        self.apply_locked(&mut state, holder, false, &next).is_none()
    }

    pub(crate) fn expire_login_flow(
        self: &Arc<Self>,
        holder: &str,
        flow: &crate::relay::DatagramFlow,
    ) -> bool {
        let mut s = self.state.lock().unwrap();
        let Some(record) = s.record.as_ref() else {
            return true;
        };
        if record.holder != holder || record.inputs.negotiated_flow.as_ref() != Some(flow) {
            return true;
        }
        let mut inputs = record.inputs.clone();
        inputs.negotiated_flow = None;
        self.apply_locked(&mut s, holder, false, &inputs).is_none()
    }
}
