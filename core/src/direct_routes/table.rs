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
struct Row<'a> { gateway: &'a str, interface: &'a str, usable: bool, is_static: bool }

#[derive(Default)]
struct Entry<'a> { unscoped: Option<Row<'a>>, ambiguous: bool }

pub(crate) struct Table<'a> { entries: HashMap<Prefix, Entry<'a>> }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Path { Matches, Missing, Gateway, Interface, Unusable, Unknown }

impl<'a> Table<'a> {
    pub(crate) fn parse(text: &'a str) -> Option<Self> { Self::read(text, None) }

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
            let row = Row { gateway: via, interface: dev, usable: mode.contains('U') && mode.contains('G')
                && !mode.contains('R') && !mode.contains('B'), is_static: mode.contains('S') && !mode.contains('D') };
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
}
