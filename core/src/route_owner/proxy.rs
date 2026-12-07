//! IPv4 routes for the split proxy. Forwarding routes belong to the
//! interface, while the covering reject routes survive a helper crash.

use super::{interface_index, invalid, lock, read, recorded_boot, Kernel, System, Tunnel};
use crate::direct_routes::{
    self,
    table::{DefaultRoute, Table},
};
use crate::dns_forwarder::{cidr_range, ipv4, subtract_networks, SplitRules};
use crate::split_proxy::FAKE_NETWORK;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::Ipv4Addr;
use std::path::Path;

pub(crate) const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 249);
pub(crate) const PEER: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 250);
pub(crate) const PROBE: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 254);
pub(crate) const PROBE_PORT: u16 = 9;
pub(crate) const PROBE_REPLY: u8 = 0xac;
const VERSION: &str = "proxy-routes-v2";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Prefix {
    start: u32,
    end: u32,
}

impl Prefix {
    fn read(text: &str) -> Option<Self> {
        let (start, end) = if text.contains('/') {
            let (start, end) = cidr_range(text)?;
            if start == 0 && end == u32::MAX {
                return None;
            }
            (start, end)
        } else {
            let address = ipv4(text)?;
            (address, address)
        };
        Some(Self { start, end })
    }

    fn contains(self, other: Self) -> bool {
        self.start <= other.start && self.end >= other.end
    }

    fn width(self) -> u32 {
        self.end - self.start
    }

    fn cidr(self) -> String {
        format!(
            "{}/{}",
            Ipv4Addr::from(self.start),
            self.width().leading_zeros()
        )
    }

    fn route_args(self) -> (&'static str, String) {
        if self.start == self.end {
            ("-host", Ipv4Addr::from(self.start).to_string())
        } else {
            ("-net", self.cidr())
        }
    }

    fn halves(self) -> Option<[Self; 2]> {
        if self.start == self.end {
            return None;
        }
        let middle = self.start + self.width() / 2;
        Some([
            Self {
                start: self.start,
                end: middle,
            },
            Self {
                start: middle + 1,
                end: self.end,
            },
        ])
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Via {
    Reject,
    Tunnel,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Plan(BTreeMap<Prefix, Via>);

impl Plan {
    pub(crate) fn new(
        proxied: &[String],
        direct: &[String],
        attached: &[(u32, u32)],
        endpoints: &[Ipv4Addr],
    ) -> Self {
        let fake = Prefix::read(FAKE_NETWORK).expect("valid fake-address pool");
        let direct: Vec<_> = direct
            .iter()
            .filter_map(|entry| Prefix::read(entry))
            .collect();
        let mut resolved = Vec::new();

        for proxy in proxied.iter().filter_map(|entry| Prefix::read(entry)) {
            let mut cut: Vec<_> = direct
                .iter()
                .filter(|route| proxy.contains(**route) && **route != proxy)
                .map(|route| format!("ipcidr:{}", route.cidr()))
                .collect();
            for &(start, end) in attached {
                let lan = Prefix { start, end };
                if lan.contains(proxy) || proxy.contains(lan) {
                    cut.push(format!("ipcidr:{}", lan.cidr()));
                }
            }
            cut.extend(endpoints.iter().map(|ip| format!("ipcidr:{ip}/32")));
            cut.push(format!("ipcidr:{FAKE_NETWORK}"));
            let pieces = subtract_networks(
                std::iter::once(proxy.cidr().as_str()),
                &SplitRules::new(&cut),
            );
            resolved.extend(pieces.iter().filter_map(|entry| Prefix::read(entry)));
        }

        // Prefixes are disjoint or nested. Keep the largest at each start.
        // Do not merge siblings: that could steal a less-specific direct route.
        resolved.sort_unstable_by_key(|prefix| (prefix.start, std::cmp::Reverse(prefix.end)));
        let mut routes = BTreeMap::from([(fake, Via::Tunnel)]);
        let mut covered: Option<Prefix> = None;
        for prefix in resolved {
            if covered.is_some_and(|prior| prior.contains(prefix)) {
                continue;
            }
            covered = Some(prefix);
            if let Some(halves) = prefix.halves() {
                routes.insert(prefix, Via::Reject);
                routes.extend(halves.into_iter().map(|half| (half, Via::Tunnel)));
            } else {
                routes.insert(prefix, Via::Tunnel);
            }
        }
        Self(routes)
    }

    pub(crate) fn count(&self) -> usize {
        self.0.len()
    }

    fn with_legacy_cover(&self, split: bool) -> Cow<'_, Self> {
        if !split {
            return Cow::Borrowed(self);
        }
        let fake = Prefix::read(FAKE_NETWORK).expect("valid fake-address pool");
        let [low, high] = fake.halves().expect("synthetic pool is a network");
        let mut plan = self.clone();
        if plan.0.remove(&fake) == Some(Via::Tunnel) {
            plan.0.extend([(low, Via::Tunnel), (high, Via::Tunnel)]);
        }
        Cow::Owned(plan)
    }

    pub(crate) fn forwards(&self, address: Ipv4Addr) -> bool {
        let address = u32::from(address);
        self.0
            .range(
                ..=Prefix {
                    start: address,
                    end: u32::MAX,
                },
            )
            .rev()
            .find(|(_, via)| **via == Via::Tunnel)
            .is_some_and(|(prefix, _)| address <= prefix.end)
    }

    /// Addresses that cannot be covered by a less-specific reject without
    /// touching another rule. This is the input for a future PF backstop.
    pub(crate) fn unparked_hosts(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.0.iter().filter_map(|(prefix, via)| {
            let host = prefix.width() == 0 && *via == Via::Tunnel;
            let parent = Prefix {
                start: prefix.start & !1,
                end: prefix.start | 1,
            };
            (host && self.0.get(&parent) != Some(&Via::Reject))
                .then(|| Ipv4Addr::from(prefix.start))
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Target {
    Reject,
    Tunnel { name: String, index: u32 },
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Owned {
    prefix: Prefix,
    target: Target,
}

impl Owned {
    fn render(&self) -> String {
        let prefix = self.prefix.cidr();
        match &self.target {
            Target::Reject => format!("reject {prefix}\n"),
            Target::Tunnel { name, index } => format!("tun {prefix} {name} {index}\n"),
        }
    }

    fn parse(line: &str) -> io::Result<Self> {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        let (prefix, target) = match fields.as_slice() {
            ["reject", prefix] => (*prefix, Target::Reject),
            ["tun", prefix, name, index] if super::is_tunnel(name) => (
                *prefix,
                Target::Tunnel {
                    name: (*name).into(),
                    index: index
                        .parse()
                        .ok()
                        .filter(|index| *index > 0)
                        .ok_or_else(invalid)?,
                },
            ),
            _ => return Err(invalid()),
        };
        Ok(Self {
            prefix: Prefix::read(prefix).ok_or_else(invalid)?,
            target,
        })
    }

    fn matches(&self, row: DefaultRoute<'_>) -> bool {
        // The two protocol flags identify entries installed by this ledger,
        // including an add interrupted before the final readback.
        if !['U', 'S', '1', '2']
            .iter()
            .all(|flag| row.flags.contains(*flag))
            || row.flags.contains(['G', 'B', 'D'])
        {
            return false;
        }
        match &self.target {
            Target::Reject => row.interface == "lo0" && row.flags.contains('R'),
            Target::Tunnel { name, index } => {
                row.interface == name
                    && !row.flags.contains('R')
                    && (row.gateway == format!("link#{index}")
                        || row.gateway == name
                        || row
                            .gateway
                            .parse()
                            .is_ok_and(|gateway: Ipv4Addr| gateway == LOCAL || gateway == PEER))
            }
        }
    }

    fn write_route(&self, kernel: &impl Kernel, action: &str) {
        let (kind, destination) = self.prefix.route_args();
        let mut args = vec!["-n", action, kind, &destination];
        if action != "delete" {
            match &self.target {
                Target::Reject => args.extend(["-interface", "127.0.0.1", "-reject"]),
                Target::Tunnel { name, .. } => args.extend(["-interface", name]),
            }
            args.extend(["-proto1", "-proto2"]);
        }
        // route(8) can report errors with status zero. Read back the table.
        kernel.route(&args);
    }
}

fn load(text: &str, boot: &str) -> io::Result<BTreeSet<Owned>> {
    if text.is_empty() || recorded_boot(text) != Some(boot) {
        return Ok(BTreeSet::new());
    }
    let mut lines = text.lines().skip(1);
    if lines.next() != Some(VERSION) {
        return Err(invalid());
    }
    lines.map(Owned::parse).collect()
}

/// Sanitized counts for the diagnostics bundle: `(boot_matched, active_routes, pending_cleanup)`.
pub(crate) fn journal_summary(text: &str, boot: &str) -> (bool, usize, usize) {
    if text.is_empty() {
        return (true, 0, 0);
    }
    if boot.is_empty() || recorded_boot(text) != Some(boot) {
        return (false, 0, 1);
    }
    match load(text, boot) {
        Ok(rows) => {
            let pending = rows
                .iter()
                .filter(|row| matches!(row.target, Target::Reject))
                .count();
            (true, rows.len(), pending)
        }
        Err(_) => (false, 0, 1),
    }
}

fn save(journal: &Path, boot: &str, rows: &BTreeSet<Owned>) -> io::Result<()> {
    if rows.is_empty() {
        return match std::fs::remove_file(journal) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        };
    }
    let mut text = format!("boot {boot}\n{VERSION}\n");
    for row in rows {
        text.push_str(&row.render());
    }
    direct_routes::atomic_journal(journal, &text)
}

fn reconcile(
    journal: &Path,
    boot: &str,
    wanted: BTreeSet<Owned>,
    kernel: &impl Kernel,
) -> io::Result<()> {
    let _lock = lock(journal.parent().ok_or_else(invalid)?)?;
    let known = load(&read(journal)?, boot)?;
    reconcile_locked(journal, boot, wanted, known, kernel)
}

fn reconcile_locked(
    journal: &Path,
    boot: &str,
    wanted: BTreeSet<Owned>,
    mut known: BTreeSet<Owned>,
    kernel: &impl Kernel,
) -> io::Result<()> {
    for park in [true, false] {
        let _audit = crate::network_log::RouteBatch::begin(crate::network_log::RouteScope::Proxy);
        let text = kernel.table().ok_or_else(invalid)?;
        let current = Table::parse(&text).ok_or_else(invalid)?;
        let mut writes = Vec::new();
        for record in wanted
            .iter()
            .filter(|row| (row.target == Target::Reject) == park)
        {
            let route = current
                .exact_route(&record.prefix.cidr())
                .ok_or_else(invalid)?;
            match route {
                Some(row) if record.matches(row) && known.contains(record) => (),
                Some(row)
                    if known
                        .iter()
                        .any(|prior| prior.prefix == record.prefix && prior.matches(row)) =>
                {
                    writes.push((record, "change"))
                }
                Some(_) => {
                    crate::network_guard::log(&format!("[route] write proxy-tun destination={} result=foreign-owner", record.prefix.cidr()));
                    return Err(io::Error::other("proxy route conflicts with another owner"))
                }
                None => writes.push((record, "add")),
            }
        }
        if writes.is_empty() {
            continue;
        }
        known.extend(writes.iter().map(|(record, _)| (*record).clone()));
        save(journal, boot, &known)?;
        for (record, verb) in &writes {
            record.write_route(kernel, verb);
        }
        let text = kernel.table().ok_or_else(invalid)?;
        let confirmed = Table::parse(&text).ok_or_else(invalid)?;
        for (record, _) in writes {
            if !confirmed
                .exact_route(&record.prefix.cidr())
                .flatten()
                .is_some_and(|route| record.matches(route))
            {
                crate::network_guard::log(&format!("[route] readback proxy-tun destination={} result=unconfirmed", record.prefix.cidr()));
                return Err(io::Error::other(if park {
                    "proxy reject route was not confirmed"
                } else {
                    "proxy interface route was not confirmed"
                }));
            }
        }
    }

    // Remove forwarding routes before removing their covering rejection.
    let mut stale: Vec<_> = known.difference(&wanted).collect();
    stale.sort_unstable_by_key(|row| row.target == Target::Reject);
    if !stale.is_empty() {
        let _audit = crate::network_log::RouteBatch::begin(crate::network_log::RouteScope::Proxy);
        let text = kernel.table().ok_or_else(invalid)?;
        let current = Table::parse(&text).ok_or_else(invalid)?;
        // An interface route reads back by name only. A recreated utun can
        // reuse the name with another index; its routes are not this record's.
        let mut replaced = Vec::new();
        for record in &stale {
            let row = current
                .exact_route(&record.prefix.cidr())
                .ok_or_else(invalid)?;
            if !row.is_some_and(|row| record.matches(row)) {
                continue;
            }
            if let Target::Tunnel { name, index } = &record.target {
                match kernel.identities(&Tunnel {
                    name: name.clone(),
                    index: *index,
                    address: LOCAL,
                }) {
                    super::Identity::Matches => (),
                    super::Identity::Gone => {
                        replaced.push(*record);
                        continue;
                    }
                    super::Identity::Unknown => return Err(invalid()),
                }
            }
            record.write_route(kernel, "delete");
        }
        let text = kernel.table().ok_or_else(invalid)?;
        let after = Table::parse(&text).ok_or_else(invalid)?;
        for record in stale {
            if replaced.contains(&record) {
                continue;
            }
            if after
                .exact_route(&record.prefix.cidr())
                .ok_or_else(invalid)?
                .is_some_and(|route| record.matches(route))
            {
                crate::network_guard::log(&format!("[route] delete proxy-tun destination={} result=still-present", record.prefix.cidr()));
                return Err(invalid());
            }
        }
        known = wanted;
        save(journal, boot, &known)?;
    }
    Ok(())
}

fn legacy_loopback_cover(table: &Table<'_>) -> bool {
    table.exact_route(FAKE_NETWORK).flatten().is_some_and(|row| {
        row.gateway == "127.0.0.1" && row.interface == "lo0"
            && ['U', 'G', 'S'].iter().all(|flag| row.flags.contains(*flag))
            && !row.flags.contains(['1', '2', 'B', 'D', 'R'])
    })
}

pub(crate) fn sync(journal: &Path, boot: &str, name: &str, plan: &Plan) -> io::Result<usize> {
    let index = interface_index(name)
        .filter(|_| super::is_tunnel(name))
        .ok_or_else(invalid)?;
    let tunnel = Tunnel {
        name: name.to_owned(),
        index,
        address: LOCAL,
    };
    if System.identities(&tunnel) != super::Identity::Matches {
        return Err(io::Error::other(
            "proxy interface identity was not confirmed",
        ));
    }
    sync_plan(journal, boot, &tunnel, plan, &System)
}

fn sync_plan(
    journal: &Path,
    boot: &str,
    tunnel: &Tunnel,
    plan: &Plan,
    kernel: &impl Kernel,
) -> io::Result<usize> {
    let _lock = lock(journal.parent().ok_or_else(invalid)?)?;
    let known = load(&read(journal)?, boot)?;
    let text = kernel.table().ok_or_else(invalid)?;
    let current = Table::parse(&text).ok_or_else(invalid)?;
    let mut legacy = legacy_loopback_cover(&current);
    if legacy {
        let _audit = crate::network_log::RouteBatch::begin(crate::network_log::RouteScope::Proxy);
        kernel.route(&["-n", "delete", "-net", FAKE_NETWORK, "127.0.0.1"]);
        let text = kernel.table().ok_or_else(invalid)?;
        let after = Table::parse(&text).ok_or_else(invalid)?;
        legacy = legacy_loopback_cover(&after);
    }
    // A failed removal still allows the two narrower routes to carry traffic.
    let effective = plan.with_legacy_cover(legacy);
    let wanted = effective
        .0
        .iter()
        .map(|(prefix, via)| Owned {
            prefix: *prefix,
            target: match via {
                Via::Reject => Target::Reject,
                Via::Tunnel => Target::Tunnel {
                    name: tunnel.name.clone(),
                    index: tunnel.index,
                },
            },
        })
        .collect();
    reconcile_locked(journal, boot, wanted, known, kernel)?;
    Ok(effective.count())
}

pub(crate) fn verified(name: &str, plan: &Plan, installed: usize) -> bool {
    let Some(index) = interface_index(name) else {
        return false;
    };
    let kernel = System;
    let tunnel = Tunnel {
        name: name.into(),
        index,
        address: LOCAL,
    };
    if kernel.identities(&tunnel) != super::Identity::Matches {
        return false;
    }
    let Some(text) = kernel.table() else {
        return false;
    };
    let Some(table) = Table::parse(&text) else {
        return false;
    };
    let effective = plan.with_legacy_cover(installed == plan.count() + 1);
    installed == effective.count() && effective.0.iter().all(|(prefix, via)| {
        let owned = Owned {
            prefix: *prefix,
            target: match via {
                Via::Reject => Target::Reject,
                Via::Tunnel => Target::Tunnel {
                    name: name.into(),
                    index,
                },
            },
        };
        table
            .exact_route(&prefix.cidr())
            .flatten()
            .is_some_and(|row| owned.matches(row))
    })
}

pub(crate) fn restore(journal: &Path, boot: Option<&str>, no_routes: bool) -> String {
    let Ok(text) = read(journal) else {
        return "unconfirmed".into();
    };
    if text.is_empty() {
        return "none".into();
    }
    if text.lines().nth(1) != Some(VERSION) {
        return direct_routes::undo_at_start(journal, boot, no_routes);
    }
    let Some(boot) = boot.filter(|value| recorded_boot(&text) == Some(*value) && !no_routes) else {
        return if std::fs::remove_file(journal).is_ok() {
            "dropped"
        } else {
            "unconfirmed"
        }
        .into();
    };
    if reconcile(journal, boot, BTreeSet::new(), &System).is_ok() {
        "removed proxy routes"
    } else {
        "unconfirmed"
    }
    .into()
}

/// On a same-boot restart only the forwarding interface is obsolete. Keep
/// its existing crash protection until the new owner applies its rules or
/// the daemon's normal idle/stop path explicitly releases it.
pub(crate) fn restore_at_start(
    journal: &Path,
    boot: Option<&str>,
    no_routes: bool,
) -> (String, bool) {
    let Ok(text) = read(journal) else {
        return ("unconfirmed".into(), false);
    };
    let current = boot.filter(|boot| recorded_boot(&text) == Some(*boot) && !no_routes);
    let Some(boot) = current.filter(|_| text.lines().nth(1) == Some(VERSION)) else {
        return (restore(journal, boot, no_routes), false);
    };
    let Ok(mut parked) = load(&text, boot) else {
        return ("unconfirmed".into(), false);
    };
    parked.retain(|route| route.target == Target::Reject);
    let held = !parked.is_empty();
    let result = reconcile(journal, boot, parked, &System);
    (
        if result.is_err() {
            "unconfirmed"
        } else if held {
            "retained proxy rejects"
        } else {
            "removed proxy routes"
        }
        .into(),
        held,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_the_synthetic_pool_only_for_the_legacy_loopback_cover() {
        const HEADER: &str = "Destination Gateway Flags Netif\n";
        let original = plan(&[], &[], &[], &[]);
        for (row, split) in [
            ("", false),
            ("198.19.128/17 127.0.0.1 UGSc lo0\n", true),
            ("198.19.128/17 127.0.0.1 UGS12 lo0\n", false),
            ("198.19.128/17 192.0.2.1 UGSc en0\n", false),
            ("198.19.128/17 127.0.0.1 UGScI lo0\n", false),
        ] {
            let routes = format!("{HEADER}{row}");
            let table = Table::parse(&routes).unwrap();
            assert_eq!(legacy_loopback_cover(&table), split);
            let effective = original.with_legacy_cover(split);
            assert_eq!(effective.count(), if split { 2 } else { 1 });
            for address in [Ipv4Addr::new(198, 19, 128, 1), PROBE] {
                assert!(effective.forwards(address));
            }
        }
    }

    fn plan(proxied: &[&str], direct: &[&str], lan: &[&str], endpoints: &[&str]) -> Plan {
        Plan::new(
            &proxied
                .iter()
                .map(|entry| entry.to_string())
                .collect::<Vec<_>>(),
            &direct
                .iter()
                .map(|entry| entry.to_string())
                .collect::<Vec<_>>(),
            &lan.iter()
                .map(|entry| cidr_range(entry).unwrap())
                .collect::<Vec<_>>(),
            &endpoints
                .iter()
                .map(|ip| ip.parse().unwrap())
                .collect::<Vec<_>>(),
        )
    }

    fn path(plan: &Plan, address: &str, tunnel_alive: bool) -> Option<Via> {
        let address = Prefix::read(address).unwrap();
        plan.0
            .iter()
            .filter(|(prefix, via)| {
                prefix.contains(address) && (tunnel_alive || **via == Via::Reject)
            })
            .min_by_key(|(prefix, _)| prefix.width())
            .map(|(_, via)| *via)
    }

    #[test]
    fn proxy_tie_wins_and_longer_direct_prefix_is_preserved() {
        let plan = plan(
            &["203.0.113.254/24"],
            &["203.0.113.0/24", "203.0.113.128/25"],
            &[],
            &[],
        );
        for alive in [false, true] {
            assert_eq!(path(&plan, "203.0.113.129", alive), None);
            assert_eq!(
                path(&plan, "203.0.113.64", alive),
                Some(if alive { Via::Tunnel } else { Via::Reject })
            );
        }
        assert!(!plan
            .0
            .contains_key(&Prefix::read("203.0.113.128/25").unwrap()));
    }

    #[test]
    fn nested_proxy_reclaims_a_direct_prefix_but_not_the_attached_network() {
        let plan = plan(
            &["203.0.113.0/24", "203.0.113.192/26"],
            &["203.0.113.128/25"],
            &["203.0.113.192/27"],
            &["203.0.113.254"],
        );
        for alive in [false, true] {
            for address in ["203.0.113.129", "203.0.113.200", "203.0.113.254"] {
                assert_eq!(path(&plan, address, alive), None, "{address}");
            }
        }
        assert_eq!(path(&plan, "203.0.113.230", true), Some(Via::Tunnel));
        assert_eq!(path(&plan, "203.0.113.230", false), Some(Via::Reject));
    }

    #[test]
    fn one_bit_networks_keep_real_default_untouched_and_hosts_have_no_parking() {
        let plan = plan(&["0.0.0.0/1", "198.51.100.42/32"], &[], &[], &[]);
        assert_eq!(path(&plan, "100.64.0.1", true), Some(Via::Tunnel));
        assert_eq!(path(&plan, "100.64.0.1", false), Some(Via::Reject));
        assert_eq!(path(&plan, "192.0.2.1", true), None);
        assert_eq!(path(&plan, "198.51.100.42", true), Some(Via::Tunnel));
        assert_eq!(path(&plan, "198.51.100.42", false), None);
        assert_eq!(path(&plan, "198.19.128.1", false), None);
    }

    #[test]
    fn typed_journal_checks_boot_and_route_ownership() {
        let text =
            "boot current\nproxy-routes-v2\nreject 203.0.113.0/25\ntun 203.0.113.0/26 utun7 42\n";
        assert!(load(text, "previous").unwrap().is_empty());
        let records = load(text, "current").unwrap();
        let parked = records
            .iter()
            .find(|row| row.target == Target::Reject)
            .unwrap();
        let forwarded = records
            .iter()
            .find(|row| row.target != Target::Reject)
            .unwrap();
        assert!(parked.matches(DefaultRoute {
            gateway: "127.0.0.1",
            interface: "lo0",
            flags: "URS12"
        }));
        assert!(!parked.matches(DefaultRoute {
            gateway: "127.0.0.1",
            interface: "lo0",
            flags: "URS"
        }));
        assert!(forwarded.matches(DefaultRoute {
            gateway: "link#42",
            interface: "utun7",
            flags: "US12"
        }));
        assert!(!forwarded.matches(DefaultRoute {
            gateway: "link#43",
            interface: "utun7",
            flags: "US12"
        }));
        assert!(load(&text.replace("utun7", "en0"), "current").is_err());
    }

    /// Interface routes read back by name, as `netstat -rn` shows them.
    struct NameOnly {
        rows: std::cell::RefCell<BTreeMap<String, String>>,
        index: u32,
        legacy: std::cell::Cell<bool>,
        can_delete_legacy: bool,
    }

    impl Kernel for NameOnly {
        fn table(&self) -> Option<String> {
            let mut text = String::from("Destination Gateway Flags Netif Expire\n");
            if self.legacy.get() {
                text.push_str("198.19.128/17 127.0.0.1 UGSc lo0\n");
            }
            for (prefix, name) in self.rows.borrow().iter() {
                text.push_str(&format!("{prefix} {name} US12c {name}\n"));
            }
            Some(text)
        }
        fn interface_exists(&self, _: &str) -> bool {
            true
        }
        fn identities(&self, tunnel: &Tunnel) -> super::super::Identity {
            if tunnel.index == self.index {
                super::super::Identity::Matches
            } else {
                super::super::Identity::Gone
            }
        }
        fn physical(&self, _: &Table<'_>, _: Option<&super::super::Physical>) -> Option<super::super::Physical> {
            None
        }
        fn route(&self, args: &[&str]) -> bool {
            let mut rows = self.rows.borrow_mut();
            match args {
                ["-n", "delete", "-net", FAKE_NETWORK, "127.0.0.1"] => {
                    if self.can_delete_legacy {
                        self.legacy.set(false);
                    }
                    // The route tool exit status alone is not proof.
                    true
                }
                ["-n", "add", _, prefix, "-interface", name, ..] => {
                    rows.insert((*prefix).into(), (*name).into()).is_none()
                }
                ["-n", "delete", _, prefix] => rows.remove(*prefix).is_some(),
                _ => false,
            }
        }
        fn remove_dns(&self, _: &str) -> bool {
            true
        }
    }

    #[test]
    fn removes_the_legacy_loopback_cover_or_keeps_a_working_split_cover() {
        let tunnel = Tunnel {
            name: "utun4".into(),
            index: 37,
            address: LOCAL,
        };
        let plan = plan(&[], &[], &[], &[]);
        for can_delete_legacy in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let journal = dir.path().join("proxy-routes");
            let kernel = NameOnly {
                rows: Default::default(),
                index: tunnel.index,
                legacy: true.into(),
                can_delete_legacy,
            };
            let prefixes = if can_delete_legacy {
                vec![FAKE_NETWORK]
            } else {
                vec!["198.19.128.0/18", "198.19.192.0/18"]
            };
            for _ in 0..2 {
                assert_eq!(sync_plan(&journal, "b1", &tunnel, &plan, &kernel).unwrap(), prefixes.len());
                assert_eq!(kernel.legacy.get(), !can_delete_legacy);
                let routes = kernel.rows.borrow();
                assert!(routes.keys().map(String::as_str).eq(prefixes.iter().copied()));
                assert!(routes.values().all(|name| name == &tunnel.name));
            }
            reconcile(&journal, "b1", BTreeSet::new(), &kernel).unwrap();
            assert!(kernel.rows.borrow().is_empty());
            assert_eq!(kernel.legacy.get(), !can_delete_legacy);
        }
    }

    #[test]
    fn recreated_tunnel_with_reused_name_replaces_the_old_records() {
        // The old utun4 is gone with its routes; the new utun4 has another
        // index. Its route must not read back as the old record's leftover.
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("proxy-routes");
        std::fs::write(
            &journal,
            format!("boot b1\n{VERSION}\ntun 198.19.128.0/18 utun4 36\ntun 198.19.192.0/18 utun4 36\n"),
        )
        .unwrap();
        let kernel = NameOnly {
            rows: Default::default(),
            index: 37,
            legacy: false.into(),
            can_delete_legacy: false,
        };
        let wanted: BTreeSet<_> = ["198.19.128.0/18", "198.19.192.0/18"]
            .iter()
            .map(|prefix| Owned {
                prefix: Prefix::read(prefix).unwrap(),
                target: Target::Tunnel {
                    name: "utun4".into(),
                    index: 37,
                },
            })
            .collect();
        reconcile(&journal, "b1", wanted.clone(), &kernel).unwrap();
        assert_eq!(kernel.rows.borrow().len(), 2);
        assert_eq!(load(&read(&journal).unwrap(), "b1").unwrap(), wanted);
        // The next check finds everything in place.
        reconcile(&journal, "b1", wanted, &kernel).unwrap();
        // Release removes the current routes.
        reconcile(&journal, "b1", BTreeSet::new(), &kernel).unwrap();
        assert!(kernel.rows.borrow().is_empty());
        assert!(!journal.exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "needs root on an isolated macOS CI runner"]
    fn runner_proxy_routes_survive_interface_loss_as_rejects() {
        assert_eq!(std::env::var("GITHUB_ACTIONS").as_deref(), Ok("true"));
        assert_eq!(unsafe { libc::geteuid() }, 0);
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("proxy-routes");
        // Hard failure still removes only the routes tagged by this test.
        struct Retire<'a>(&'a Path);
        impl Drop for Retire<'_> {
            fn drop(&mut self) {
                restore(self.0, Some("ci"), false);
            }
        }
        let _retire = Retire(&journal);
        let before = System.table().unwrap();
        assert_eq!(Table::parse(&before).unwrap().contains(FAKE_NETWORK), Some(false));
        struct LegacyFixture;
        impl Drop for LegacyFixture {
            fn drop(&mut self) {
                if System.table().as_deref().and_then(Table::parse).as_ref().is_some_and(legacy_loopback_cover) {
                    System.route(&["-n", "delete", "-net", FAKE_NETWORK, "127.0.0.1"]);
                }
            }
        }
        let _legacy = LegacyFixture;
        assert!(System.route(&["-n", "add", "-net", FAKE_NETWORK, "127.0.0.1"]));
        let legacy = System.table().unwrap();
        assert!(legacy_loopback_cover(&Table::parse(&legacy).unwrap()));
        let tun = crate::tun::darwin::open().unwrap();
        tun.configure_ipv4(LOCAL, PEER, 1500).unwrap();
        let plan = plan(&["203.0.113.0/24", "192.0.2.2/32"], &[], &[], &[]);
        if let Err(error) = sync(&journal, "ci", tun.name(), &plan) {
            let relevant = System
                .table()
                .unwrap()
                .lines()
                .filter(|line| {
                    line.starts_with("203.0.113")
                        || line.starts_with("192.0.2.2")
                        || line.starts_with("198.19")
                })
                .map(str::to_owned)
                .collect::<Vec<_>>();
            panic!(
                "{error}. Expected: {:?}. Kernel: {relevant:?}",
                std::fs::read_to_string(&journal)
            );
        }
        let initial = System.table().unwrap();
        let table = Table::parse(&initial).unwrap();
        assert!(!legacy_loopback_cover(&table));
        assert_eq!(table.exact_route(FAKE_NETWORK).flatten().unwrap().interface, tun.name());
        for half in ["198.19.128.0/18", "198.19.192.0/18"] {
            assert_eq!(table.contains(half), Some(false));
        }
        let destination = "203.0.113.8".parse().unwrap();
        assert_eq!(
            table.effective(destination).flatten().unwrap().interface,
            tun.name()
        );
        let host = "192.0.2.2".parse().unwrap();
        assert_eq!(
            table.effective(host).flatten().unwrap().interface,
            tun.name()
        );
        drop(tun);
        let end = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let after = System.table().unwrap();
            let table = Table::parse(&after).unwrap();
            if table.exact_route("203.0.113.0/25") == Some(None)
                && table.exact_route("192.0.2.2/32") == Some(None)
            {
                assert!(table
                    .exact_route("203.0.113.0/24")
                    .flatten()
                    .unwrap()
                    .flags
                    .contains('R'));
                break;
            }
            assert!(
                std::time::Instant::now() < end,
                "utun routes did not retire after close"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(
            restore_at_start(&journal, Some("ci"), false),
            ("retained proxy rejects".into(), true)
        );
        let restart = System.table().unwrap();
        assert!(Table::parse(&restart)
            .unwrap()
            .exact_route("203.0.113.0/24")
            .flatten()
            .unwrap()
            .flags
            .contains('R'));
        assert_eq!(restore(&journal, Some("ci"), false), "removed proxy routes");
        let clean = System.table().unwrap();
        assert_eq!(
            Table::parse(&clean).unwrap().exact_route("203.0.113.0/24"),
            Some(None)
        );
    }
}
