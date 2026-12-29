//! Per-rule exit-protection identity and diffing (DESIGN §139, F-26).
//!
//! Updating a site list or editing an unrelated protection rule must not cut
//! already-established connections whose rule policy did not change; sites
//! newly covered by a rule, moved to another rule, or whose rule policy
//! changed are cut immediately.

use super::{EgressConfig, Group, LocalPolicy, Unverified};
use crate::egress_gate::ProtectedSites;
use std::net::IpAddr;

/// Effective policy of the single protection rule governing a connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EgressRuleStamp {
    pub group_id: u32,
    pub expect: Vec<String>,
    pub unverified: Unverified,
    pub dns: Option<crate::rule_dns::Config>,
    pub local_policy: Option<LocalPolicy>,
}

impl EgressRuleStamp {
    pub(crate) fn from_group(group: &Group, local_policy: Option<LocalPolicy>) -> Self {
        let mut expect: Vec<String> = group.expect.iter().map(|c| c.to_ascii_uppercase()).collect();
        expect.sort_unstable();
        expect.dedup();
        Self {
            group_id: group.id,
            expect,
            unverified: group.unverified,
            dns: group.dns.clone(),
            local_policy,
        }
    }
}

/// Difference between two exit-protection configurations, evaluated per target
/// for in-tunnel connections during reroute.
pub struct ProtectionDiff {
    old_cfg: Option<EgressConfig>,
    old_sites: Option<ProtectedSites>,
    new_cfg: Option<EgressConfig>,
    new_sites: Option<ProtectedSites>,
}

impl ProtectionDiff {
    pub fn between(old: Option<&EgressConfig>, new: Option<&EgressConfig>) -> Self {
        let active = |cfg: Option<&EgressConfig>| -> (Option<EgressConfig>, Option<ProtectedSites>) {
            match cfg.filter(|c| c.active()) {
                Some(c) => (Some(c.clone()), Some(c.protected_sites())),
                None => (None, None),
            }
        };
        let (old_cfg, old_sites) = active(old);
        let (new_cfg, new_sites) = active(new);
        Self { old_cfg, old_sites, new_cfg, new_sites }
    }

    fn stamp(cfg: Option<&EgressConfig>, sites: Option<&ProtectedSites>, host: &str, ip: IpAddr) -> Option<EgressRuleStamp> {
        let (cfg, sites) = (cfg?, sites?);
        let id = sites.group_for_addresses(host, std::iter::once(ip))?;
        let group = cfg.enabled_group(id)?;
        Some(EgressRuleStamp::from_group(group, None))
    }

    /// True when an in-tunnel connection already flagged `intent.protected`
    /// must be reset because its governing protection rule was added or changed.
    pub fn changed_for_tunnel(&self, host: &str, ip: IpAddr) -> bool {
        let Some(new_cfg) = self.new_cfg.as_ref() else { return false; };
        let Some(new_stamp) = Self::stamp(Some(new_cfg), self.new_sites.as_ref(), host, ip) else {
            // `intent.protected` was true for this IP (e.g. another name sharing a
            // CDN IP), so we cannot prove its rule stayed unchanged: fail closed.
            return true;
        };
        let old_stamp = Self::stamp(self.old_cfg.as_ref(), self.old_sites.as_ref(), host, ip);
        old_stamp.as_ref() != Some(&new_stamp)
    }
}
