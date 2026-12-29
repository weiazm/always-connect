//! Re-evaluating already-established relay connections when rules change
//! (DESIGN §139, F-26).

use super::{is_fake, ResolvedTarget, RouteVia, Routing, Target};
use crate::egress_control::EgressRuleStamp;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

impl Routing {
    pub(crate) fn reconcile_egress_proxies(&self, changed: &[usize]) {
        let Some(gate) = self.egress.read().unwrap().clone() else { return; };
        let table = self.table();
        let mut active: std::collections::HashSet<usize> = table.servers.iter().enumerate()
            .filter_map(|(i, s)| s.is_some().then_some(i))
            .collect();
        active.extend(table.managed.keys().copied());
        gate.reconcile_proxies(&active, changed);
    }

    pub(crate) fn egress_rule_for(
        &self,
        target: &Target,
        resolved_ips: &[Ipv4Addr],
        is_local: bool,
    ) -> Option<EgressRuleStamp> {
        let gate = self.egress.read().unwrap().clone()?;
        let host = match target {
            Target::Name(n) => n.as_str(),
            Target::Ip(_) => "",
        };
        let ips: Vec<IpAddr> = match target {
            Target::Ip(ip) => vec![IpAddr::V4(*ip)],
            Target::Name(_) => resolved_ips.iter().copied().map(IpAddr::V4).collect(),
        };
        gate.rule_stamp_for(host, &ips, is_local)
    }

    /// Re-evaluates the route for an already-established connection to `ip`.
    /// Unlike `target(ip)` for new connections, an unchanged DNS policy does
    /// not cut a live stream just because its cached answer expired or rotated
    /// to another CDN address.
    pub(crate) fn target_for_existing(
        &self,
        ip: Ipv4Addr,
        existing: &ResolvedTarget,
    ) -> Option<ResolvedTarget> {
        let table = self.table();
        if is_fake(ip) {
            let Target::Name(ref expected_name) = existing.target else { return None; };
            let pool_entry = self.pool.lock().unwrap().entry_peek(ip);
            let addresses = match pool_entry {
                Some((pool_name, pool_addrs)) => {
                    if pool_name != *expected_name {
                        return None;
                    }
                    if !existing.resolved_ips.is_empty() {
                        existing.resolved_ips.clone()
                    } else {
                        pool_addrs
                    }
                }
                None => existing.resolved_ips.clone(),
            };
            let current_dns = table.dns_for_name(expected_name).map(|(_, p)| Arc::downgrade(p));
            let same_dns = match (&existing.dns_policy, &current_dns) {
                (Some(old), Some(cur)) => old.ptr_eq(cur),
                (None, None) => true,
                _ => false,
            };
            if !same_dns {
                return None;
            }
            if let Some(chain) = table.name_chain(expected_name, &addresses, true) {
                let via = self.resolve_chain_via(&table, &chain).ok()?;
                return Some(ResolvedTarget {
                    target: Target::Name(expected_name.clone()),
                    via,
                    resolved_ips: addresses,
                    pin: existing.pin,
                    dns_policy: current_dns,
                    chain,
                });
            }
            if self.local_egress_active() {
                let target = Target::Name(expected_name.clone());
                if self.is_egress_protected(&target, &addresses) {
                    return Some(ResolvedTarget {
                        target,
                        via: RouteVia::Local,
                        resolved_ips: addresses,
                        pin: None,
                        dns_policy: None,
                        chain: Vec::new(),
                    });
                }
            }
            return None;
        }
        let chain = table.ip_chain(ip)?;
        let via = self.resolve_chain_via(&table, &chain).ok()?;
        Some(ResolvedTarget {
            target: Target::Ip(ip),
            via,
            resolved_ips: vec![ip],
            pin: None,
            dns_policy: None,
            chain,
        })
    }
}
