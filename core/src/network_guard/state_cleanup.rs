//! Pre-existing PF state cleanup when entering or tightening blocking mode
//! outside the pre-login `verify_login_locked` path (DESIGN §159).
//!
//! XNU `pf_test(PF_OUT)` evaluates `pf_test_state_tcp` before `pf_test_rule`:
//! any surviving state on a physical interface bypasses `block drop out quick
//! all` and can transmit both teardown packets and live user data.

use super::{log, Guard, Inputs, State, OLD_STATE_FLUSH_LIMIT, OLD_STATE_NOTICE};
use std::time::{Duration, Instant};

impl Guard {
    pub(super) fn allowlist_shrank(prev: &Inputs, next: &Inputs) -> bool {
        prev.allow_networks
            .iter()
            .any(|net| !next.allow_networks.contains(net))
            || prev
                .gateway_ips
                .iter()
                .any(|gw| !next.gateway_ips.contains(gw))
            || (!prev.block_direct && next.block_direct)
    }

    pub(super) fn clear_blocking_states_locked(&self, state: &State, inputs: &Inputs) {
        let deadline = Instant::now() + Duration::from_secs(2);
        let policy = if inputs.tunnel_if.is_empty() {
            let Some(port) = inputs.login_port else {
                return;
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
        let notice = match exact {
            Ok(()) => None,
            Err(exact) => {
                let flush_deadline = Instant::now() + OLD_STATE_FLUSH_LIMIT;
                match crate::pf_verify::flush_states(|args| state.pf.audit(args, flush_deadline)) {
                    Ok(()) => {
                        log(&format!(
                            "guard: old connections cleared as a whole ({exact:?})"
                        ));
                        None
                    }
                    Err(flush) => {
                        log(&format!(
                            "guard: old connections not all cleared ({exact:?}, {flush:?}); blocking rules stay active"
                        ));
                        Some(OLD_STATE_NOTICE.to_owned())
                    }
                }
            }
        };
        *self.old_state_notice.lock().unwrap() = notice;
    }
}
