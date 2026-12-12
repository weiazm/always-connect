//! Parsers for `pfctl -s Interfaces -v` and `pfctl -s Anchors`, used by the
//! network snapshot to record skipped interfaces and top-level anchors.

use std::collections::BTreeSet;

pub fn skipped_interfaces(list: &str) -> BTreeSet<String> {
    list.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let name = words.next()?;
            words.any(|word| word == "(skip)").then(|| name.to_owned())
        })
        .collect()
}

pub fn top_level_anchors(list: &str) -> BTreeSet<String> {
    list.lines()
        .map(str::trim)
        .filter(|name| !name.is_empty() && !name.contains('/') && !name.contains(' ') && !name.contains("ALTQ"))
        .map(str::to_owned)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_skipped_interfaces_and_top_level_anchors() {
        assert_eq!(skipped_interfaces("all\nen0\nlo0 (skip)\nlo01\n"), BTreeSet::from(["lo0".to_owned()]));
        assert_eq!(top_level_anchors("No ALTQ support in kernel\n  cisco.anyconnect.vpn\n  com.apple\n  com.apple/300.AlwaysConnect\n"),
            BTreeSet::from(["cisco.anyconnect.vpn".to_owned(), "com.apple".to_owned()]));
    }
}
