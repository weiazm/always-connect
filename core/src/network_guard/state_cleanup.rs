//! Unified pre-existing PF state cleanup for all blocking-rule loads
//! (DESIGN §159).
//!
//! XNU `pf_test(PF_OUT)` evaluates `pf_test_state_tcp` before `pf_test_rule`:
//! any surviving state on a physical interface bypasses `block drop out quick
//! all` and can transmit both teardown packets and live user data.
//!
//! `State.states_cleared` tracks whether old states have been cleared for the
//! currently active blocking ruleset. Any transition into blocking mode,
//! restart adoption, external PF loss, or allowlist/direct-table tightening
//! resets it to `false`; any successful blocking-rule load clears once while
//! `false` and flips it to `true` only on clean confirmation (keeping `false`
//! + `OLD_STATE_NOTICE` on failure so the next blocking load retries).

use super::{log, Guard, Inputs, State, OLD_STATE_FLUSH_LIMIT, OLD_STATE_NOTICE};
use std::time::{Duration, Instant};

impl Guard {
    pub(super) fn allowlist_shrank(prev: &Inputs, next: &Inputs) -> bool {
        let prev_direct = prev.direct_table && !prev.block_direct;
        let next_direct = next.direct_table && !next.block_direct;
        prev.allow_networks
            .iter()
            .any(|net| !next.allow_networks.contains(net))
            || prev
                .gateway_ips
                .iter()
                .any(|gw| !next.gateway_ips.contains(gw))
            || (prev_direct && !next_direct)
            || (prev.negotiated_flow.is_some() && next.negotiated_flow != prev.negotiated_flow)
    }

    /// Update `state.states_cleared` immediately before loading `(connected, next)`.
    pub(super) fn prepare_state_cleanup_for_load(
        state: &mut State,
        connected: bool,
        next: &Inputs,
    ) {
        if connected {
            state.states_cleared = false;
            return;
        }
        let still_covered = state.confirmed
            && state.record.as_ref().is_some_and(|prior| {
                !prior.connected && !Self::allowlist_shrank(&prior.inputs, next)
            });
        if !still_covered {
            state.states_cleared = false;
        }
    }

    pub(super) fn ensure_blocking_states_cleared_default(&self, state: &mut State, inputs: &Inputs) -> bool {
        self.ensure_blocking_states_cleared_locked(
            state,
            inputs,
            Instant::now() + Duration::from_secs(2),
        )
    }

    pub(super) fn ensure_blocking_states_cleared_locked(
        &self,
        state: &mut State,
        inputs: &Inputs,
        deadline: Instant,
    ) -> bool {
        if state.states_cleared {
            return true;
        }
        let policy = if inputs.tunnel_if.is_empty() {
            let Some(port) = inputs.login_port else {
                return false;
            };
            crate::pf_verify::BlockingPolicy::new(
                &inputs.physical_if,
                &inputs.gateway_ips,
                port,
                &inputs.allow_networks,
            )
        } else {
            let direct: Vec<String> = if inputs.direct_table && !inputs.block_direct {
                state.direct.iter().cloned().collect()
            } else {
                Vec::new()
            };
            crate::pf_verify::BlockingPolicy::for_tunnel(
                &inputs.physical_if,
                &inputs.gateway_ips,
                &inputs.allow_networks,
                &direct,
            )
        };
        let exact = match policy {
            Ok(policy) => {
                crate::pf_verify::clear_states(&policy, |args| state.pf.audit(args, deadline))
            }
            Err(err) => Err(err),
        };
        let (cleared, notice) = match exact {
            Ok(()) => (true, None),
            Err(exact) => {
                let flush_deadline = Instant::now() + OLD_STATE_FLUSH_LIMIT;
                match crate::pf_verify::flush_states(|args| state.pf.audit(args, flush_deadline)) {
                    Ok(()) => {
                        log(&format!(
                            "guard: old connections cleared as a whole ({exact:?})"
                        ));
                        (true, None)
                    }
                    Err(flush) => {
                        log(&format!(
                            "guard: old connections not all cleared ({exact:?}, {flush:?}); blocking rules stay active"
                        ));
                        (false, Some(OLD_STATE_NOTICE.to_owned()))
                    }
                }
            }
        };
        state.states_cleared = cleared;
        *self.old_state_notice.lock().unwrap() = notice;
        cleared
    }
}
