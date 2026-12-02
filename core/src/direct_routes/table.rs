//! One numeric IPv4 routing-table snapshot. A scoped entry cannot stand in
//! for the unscoped route the split installs for ordinary applications.
use std::collections::HashMap;
use std::net::Ipv4Addr;

type Prefix = (Ipv4Addr, u8);

fn prefix(value: &str) -> Option<Prefix> {
    let (ip, mask) = match value.split_once('/') {
        Some((ip, mask)) => (ip, Some(mask.parse::<u8>().ok()?)),
        None => (value, None),
    };
    let mut octets = [0; 4];
    let mut count = 0;
    for label in ip.split('.') {
        *octets.get_mut(count)? = label.parse().ok()?;
        count += 1;
    }
    let mask = mask.unwrap_or(count as u8 * 8);
    let bits = match mask { 0 => 0, 1..=32 => u32::MAX << (32 - mask), _ => return None };
    Some(((u32::from_be_bytes(octets) & bits).into(), mask))
}

#[derive(Clone, Copy)]
struct Row<'a> { gateway: &'a str, interface: &'a str, usable: bool, is_static: bool, forwards: bool }

#[derive(Default)]
struct Entry<'a> { unscoped: Option<Row<'a>>, ambiguous: bool }

pub(crate) struct Table<'a> { entries: HashMap<Prefix, Entry<'a>> }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Path { Matches, Missing, Gateway, Interface, Unusable, Unknown }

impl<'a> Table<'a> {
    pub(crate) fn parse(text: &'a str) -> Option<Self> { Self::read(text, None) }

    #[cfg(test)]
    pub(super) fn for_entry(text: &'a str, dst: &str) -> Option<Self> {
        Self::read(text, Some(prefix(dst)?))
    }

    fn read(text: &'a str, only: Option<Prefix>) -> Option<Self> {
        let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
        let header: Vec<_> = lines.find(|l| l.split_whitespace().next() == Some("Destination"))?
            .split_whitespace().collect();
        let column = |name| header.iter().position(|w| *w == name);
        let gateway = column("Gateway")?;
        let flags = column("Flags")?;
        let interface = column("Netif")?;
        let mut entries = HashMap::new();
        for line in lines {
            let mut fields = line.split_whitespace();
            let dst = fields.next()?;
            if dst == "default" { continue; }
            let key = prefix(dst)?;
            let mut via = None;
            let mut mode = None;
            let mut dev = None;
            for (i, value) in fields.enumerate() {
                if i + 1 == gateway { via = Some(value); }
                if i + 1 == flags { mode = Some(value); }
                if i + 1 == interface { dev = Some(value); }
            }
            let (via, mode, dev) = (via?, mode?, dev?);
            if only.is_some_and(|wanted| wanted != key) { continue; }
            let entry = entries.entry(key).or_insert_with(Entry::default);
            if mode.contains('I') { continue; }
            let forwards = mode.contains('G') && !mode.contains('R') && !mode.contains('B');
            let row = Row { gateway: via, interface: dev, usable: forwards && mode.contains('U'), forwards,
                is_static: mode.contains('S') && !mode.contains('D') };
            entry.ambiguous |= entry.unscoped.replace(row).is_some();
        }
        Some(Self { entries })
    }

    pub(crate) fn contains(&self, dst: &str) -> Option<bool> { Some(self.entries.contains_key(&prefix(dst)?)) }

    /// Only an unambiguous, usable static gateway route has the signature
    /// of an entry we created. A matching dynamic successor is never ours.
    pub(super) fn owned_signature(&self, dst: &str, gateway: &str) -> Option<bool> {
        let Some(entry) = self.entries.get(&prefix(dst)?) else { return Some(false) };
        if entry.ambiguous { return None; }
        Some(entry.unscoped.is_some_and(|r| r.usable && r.is_static && r.gateway == gateway))
    }

    /// A static gateway route on a physical (en*) interface whose next hop
    /// lies on none of the networks the Mac is attached to (§80). After a
    /// network change such a route cannot deliver a packet for anyone; it is
    /// only left over from a previous network.
    pub(crate) fn stranded(&self, dst: &str, attached: &[(u32, u32)]) -> bool {
        let Some(entry) = prefix(dst).and_then(|key| self.entries.get(&key)) else { return false };
        let Some(row) = entry.unscoped.filter(|_| !entry.ambiguous) else { return false };
        let Ok(next) = row.gateway.parse::<Ipv4Addr>() else { return false };
        let next = u32::from(next);
        row.forwards && row.is_static && row.interface.starts_with("en")
            && !attached.iter().any(|&(lo, hi)| lo <= next && next <= hi)
    }

    /// Ownership proof for cleanup: our live signature, or the same static
    /// route stranded on a dead next hop (it lost "U" with its network, but
    /// still carries the gateway we recorded; §80).
    pub(super) fn retirable(&self, dst: &str, gateway: &str, attached: &[(u32, u32)]) -> Option<bool> {
        match self.owned_signature(dst, gateway)? {
            true => Some(true),
            false => Some(self.stranded_on(dst, gateway, attached)),
        }
    }

    /// Our recorded next hop, stranded; never judged with no network at all.
    pub(super) fn stranded_on(&self, dst: &str, gateway: &str, attached: &[(u32, u32)]) -> bool {
        !attached.is_empty() && self.stranded(dst, attached) && self.next_hop(dst) == Some(gateway)
    }

    fn next_hop(&self, dst: &str) -> Option<&'a str> {
        let entry = self.entries.get(&prefix(dst)?)?;
        entry.unscoped.filter(|_| !entry.ambiguous).map(|row| row.gateway)
    }

    pub(crate) fn path(&self, dst: &str, gateway: &str, interface: Option<&str>) -> Path {
        let Some(key) = prefix(dst) else { return Path::Unknown };
        let Some(entry) = self.entries.get(&key) else { return Path::Missing };
        if entry.ambiguous { return Path::Unknown; }
        let Some(row) = entry.unscoped else { return Path::Missing };
        if !row.usable { return Path::Unusable; }
        if row.gateway != gateway { return Path::Gateway; }
        if interface.is_some_and(|expected| expected != row.interface) { return Path::Interface; }
        Path::Matches
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_unscoped_matches_only_and_unknown_is_not_absence() {
        let text = "Destination Gateway Flags Refs Use Netif Expire\n10.20/16 192.0.2.1 UGS 1 0 en0\n203.0.113.1 192.0.2.1 UGHSI 1 0 en0\n203.0.113.1 192.0.2.2 UGHS 1 0 en0\n203.0.113.2 link#1 UHLWI 0 0 en0\n";
        let t = Table::parse(text).unwrap();
        assert_eq!(t.path("10.20.0.0/16", "192.0.2.1", Some("en0")), Path::Matches);
        assert_eq!(t.path("10.20.0.1","192.0.2.1",None),Path::Missing);
        assert_eq!(t.path("203.0.113.1","192.0.2.1",Some("en0")),Path::Gateway);
        assert_eq!(t.path("203.0.113.1/32","192.0.2.2",Some("en1")),Path::Interface);
        assert_eq!(t.contains("203.0.113.2"),Some(true));
        assert!(Table::parse("permission denied").is_none());
        assert!(Table::parse(&format!("{text}invalid line")).is_none());
        assert!(prefix("10.20/invalid").is_none());
    }

    #[test]
    fn only_static_physical_routes_with_an_off_link_next_hop_are_stranded() {
        let home = [(0xC633_6400, 0xC633_64FF)]; // 198.51.100.0/24
        let text = "Destination Gateway Flags Refs Use Netif Expire
            203.0.113.1 192.0.2.1 UGHS 1 0 en0
203.0.113.2 198.51.100.1 UGHS 1 0 en0
            203.0.113.3 192.0.2.1 GHS 1 0 en0
203.0.113.4 192.0.2.1 UGH 1 0 en0
            203.0.113.5 192.0.2.1 UGHS 1 0 utun4
203.0.113.6 192.0.2.1 UGHRS 1 0 en0
            203.0.113.7 192.0.2.1 UGHS 1 0 en0
203.0.113.7 192.0.2.2 UGHS 1 0 en0
            203.0.113.8 link#4 UHS 1 0 en0
10.20/16 192.0.2.1 UGS 1 0 en7
";
        let t = Table::parse(text).unwrap();
        assert!(t.stranded("203.0.113.1", &home));
        assert!(!t.stranded("203.0.113.2", &home), "a next hop on the current network is live");
        assert!(t.stranded("203.0.113.3", &home), "a route the kernel no longer marks up is still left over");
        assert!(!t.stranded("203.0.113.4", &home), "dynamic routes are never taken over");
        assert!(!t.stranded("203.0.113.5", &home), "tunnel routes are never taken over");
        assert!(!t.stranded("203.0.113.6", &home), "reject routes are deliberate");
        assert!(!t.stranded("203.0.113.7", &home), "ambiguous entries are unknown");
        assert!(!t.stranded("203.0.113.8", &home));
        assert!(!t.stranded("203.0.113.9", &home), "absent is not stranded");
        assert!(t.stranded("10.20.0.0/16", &home));
        assert!(!t.stranded("203.0.113.1", &[(0xC000_0200, 0xC000_02FF)]), "still on the old network");
        // Cleanup proof: the recorded gateway, live or stranded; never a
        // different next hop, and never "stranded" with no network at all.
        assert_eq!(t.retirable("203.0.113.1", "192.0.2.1", &home), Some(true));
        assert_eq!(t.retirable("203.0.113.3", "192.0.2.1", &home), Some(true));
        assert_eq!(t.retirable("203.0.113.3", "192.0.2.9", &home), Some(false));
        assert_eq!(t.retirable("203.0.113.3", "192.0.2.1", &[]), Some(false));
        assert_eq!(t.retirable("203.0.113.7", "192.0.2.1", &home), None);
        assert_eq!(t.retirable("203.0.113.9", "192.0.2.1", &home), Some(false));
    }
}
