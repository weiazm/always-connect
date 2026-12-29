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
struct Row<'a> { gateway: &'a str, interface: &'a str, flags: &'a str, usable: bool, is_static: bool, forwards: bool }

#[derive(Default)]
struct Entry<'a> { unscoped: Option<Row<'a>>, ambiguous: bool }

pub(crate) struct Table<'a> {
    entries: HashMap<Prefix, Entry<'a>>,
    scoped_defaults: Vec<Row<'a>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DefaultRoute<'a> {
    pub gateway: &'a str,
    pub interface: &'a str,
    pub flags: &'a str,
}

impl<'a> From<Row<'a>> for DefaultRoute<'a> {
    fn from(row: Row<'a>) -> Self {
        Self { gateway: row.gateway, interface: row.interface, flags: row.flags }
    }
}

/// One route as the kernel would use it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Hop<'a> { pub prefix: String, pub gateway: &'a str, pub interface: &'a str, pub static_gateway: bool }

impl Hop<'_> {
    /// A static route through a router on a physical interface, where that
    /// router is on none of the networks the Mac is attached to: it cannot
    /// deliver a packet for anyone (left from a previous network, §80/§81).
    pub(crate) fn dead(&self, attached: &[(u32, u32)]) -> bool {
        let Ok(next) = self.gateway.parse::<Ipv4Addr>() else { return false };
        let next = u32::from(next);
        !attached.is_empty() && self.static_gateway && crate::physical_path::is_physical(self.interface)
            && !attached.iter().any(|&(lo, hi)| lo <= next && next <= hi)
    }
    pub(crate) fn is_default(&self) -> bool { self.prefix == "default" }
}

fn render(ip: Ipv4Addr, bits: u8) -> String {
    match bits { 0 => "default".into(), 32 => ip.to_string(), _ => format!("{ip}/{bits}") }
}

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
        let mut scoped_defaults = Vec::new();
        for line in lines {
            let mut fields = line.split_whitespace();
            let dst = fields.next()?;
            // The default route is the /0 entry: never a host route to an
            // address (contains/path ask for exact prefixes), but it is the
            // route a destination falls back to (effective, §81).
            let key = if dst == "default" { (Ipv4Addr::UNSPECIFIED, 0) } else { prefix(dst)? };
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
            let forwards = mode.contains('G') && !mode.contains('R') && !mode.contains('B');
            let row = Row { gateway: via, interface: dev, flags: mode, usable: forwards && mode.contains('U'), forwards,
                is_static: mode.contains('S') && !mode.contains('D') };
            if mode.contains('I') {
                if key.1 == 0 { scoped_defaults.push(row); }
                continue;
            }
            entry.ambiguous |= entry.unscoped.replace(row).is_some();
        }
        Some(Self { entries, scoped_defaults })
    }

    pub(crate) fn default_route(&self, scope: Option<&str>) -> Option<Option<DefaultRoute<'a>>> {
        if let Some(interface) = scope {
            let mut rows = self.scoped_defaults.iter().filter(|row| row.interface == interface);
            let row = rows.next().copied();
            return rows.next().is_none().then(|| row.map(Into::into));
        }
        let entry = self.entries.get(&(Ipv4Addr::UNSPECIFIED, 0));
        if entry.is_some_and(|entry| entry.ambiguous) { return None; }
        Some(entry.and_then(|entry| entry.unscoped).map(Into::into))
    }

    pub(crate) fn host_signature(&self, host: Ipv4Addr) -> Option<Option<DefaultRoute<'a>>> {
        self.exact((host, 32))
    }

    pub(crate) fn exact_route(&self, destination: &str) -> Option<Option<DefaultRoute<'a>>> {
        self.exact(prefix(destination)?)
    }

    fn exact(&self, destination: Prefix) -> Option<Option<DefaultRoute<'a>>> {
        let entry = self.entries.get(&destination);
        if entry.is_some_and(|entry| entry.ambiguous) { return None; }
        Some(entry.and_then(|entry| entry.unscoped).map(Into::into))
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
        Hop { prefix: String::new(), gateway: row.gateway, interface: row.interface, static_gateway: row.forwards && row.is_static }
            .dead(attached)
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

    /// The route the kernel would use for `ip`: longest unscoped prefix.
    /// None when the deciding entry is ambiguous (unknown, not absent).
    pub(crate) fn effective(&self, ip: Ipv4Addr) -> Option<Option<Hop<'a>>> {
        let address = u32::from(ip);
        for bits in (0..=32u8).rev() {
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            let Some(entry) = self.entries.get(&((address & mask).into(), bits)) else { continue };
            if entry.ambiguous { return None; }
            let Some(row) = entry.unscoped else { continue };
            return Some(Some(Hop { prefix: render((address & mask).into(), bits), gateway: row.gateway, interface: row.interface,
                static_gateway: row.forwards && row.is_static }));
        }
        Some(None)
    }

    /// Every unambiguous static gateway route on a physical interface whose
    /// next hop is on none of the attached networks (§81).
    pub(crate) fn dead_routes(&self, attached: &[(u32, u32)]) -> Vec<Hop<'a>> {
        let mut out: Vec<_> = self.entries.iter().filter(|(_, entry)| !entry.ambiguous)
            .filter_map(|(&(ip, bits), entry)| entry.unscoped.map(|row| Hop { prefix: render(ip, bits), gateway: row.gateway,
                interface: row.interface, static_gateway: row.forwards && row.is_static }))
            .filter(|hop| hop.dead(attached)).collect();
        out.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        out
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
    fn the_effective_route_is_the_longest_unscoped_prefix_including_the_default() {
        let home = [(0xC633_6400, 0xC633_64FF)]; // 198.51.100.0/24
        let text = "Destination Gateway Flags Refs Use Netif Expire\n\
            default 198.51.100.1 UGScg 1 0 en0\ndefault 192.0.2.1 UGScIg 1 0 en0\n\
            10/8 192.0.2.1 UGSc 1 0 en0\n10.8/16 198.51.100.1 UGSc 1 0 en0\n203.0.113.5 192.0.2.1 UGHS 1 0 en0\n\
            203.0.113.6 link#25 UHS 1 0 utun4\n203.0.113.7 192.0.2.1 UGHS 1 0 en0\n203.0.113.7 192.0.2.2 UGHS 1 0 en0\n";
        let t = Table::parse(text).unwrap();
        let hop = |ip: &str| t.effective(ip.parse().unwrap());
        assert_eq!(hop("10.9.0.1").unwrap().unwrap().prefix, "10.0.0.0/8");
        assert!(hop("10.9.0.1").unwrap().unwrap().dead(&home), "a /8 left on a previous network's router");
        assert_eq!(hop("10.8.1.1").unwrap().unwrap().prefix, "10.8.0.0/16");
        assert!(!hop("10.8.1.1").unwrap().unwrap().dead(&home));
        assert!(hop("203.0.113.5").unwrap().unwrap().dead(&home));
        assert!(!hop("203.0.113.6").unwrap().unwrap().dead(&home), "tunnel routes are never dead");
        assert_eq!(hop("203.0.113.7"), None, "ambiguous is unknown");
        let fallback = hop("8.8.8.8").unwrap().unwrap();
        assert!(fallback.is_default() && fallback.gateway == "198.51.100.1" && !fallback.dead(&home));
        assert!(!fallback.dead(&[]), "nothing is judged dead with no network at all");
        let dead: Vec<_> = t.dead_routes(&home).into_iter().map(|h| h.prefix).collect();
        assert_eq!(dead, vec!["10.0.0.0/8", "203.0.113.5"]);
        assert_eq!(t.contains("0.0.0.0/0"), Some(true));
        assert_eq!(t.contains("203.0.113.9"), Some(false), "the default is not a host route");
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
