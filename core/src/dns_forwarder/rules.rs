//! Split-list matching and company DNS selection.

use regex_lite::Regex;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::sync::Arc;
// MARK: - The direct list

/// The direct list as the App sends it (§26.13), already expanded from
/// geosite/geoip: "example.com" or "domain:example.com" (the name and
/// its subdomains), "full:" (that name only), "keyword:" (contained
/// anywhere), "regexp:" (a regular expression), and "ipcidr:a.b.c.d/n"
/// (a name whose IPv4 answer falls in it). Anything else is ignored, so
/// an older App's plain list keeps working.
#[derive(Clone, Debug, Default)]
pub struct SplitRules {
    pub(super) suffixes: Vec<String>,
    pub(super) fulls: Vec<String>,
    keywords: Vec<String>,
    regexes: Vec<Regex>,
    ranges: Vec<(u32, u32)>,
    exceptions: Option<Box<SplitRules>>,
    direct_servers: Vec<String>,
    pub(super) protected: Option<Arc<crate::egress_gate::ProtectedSites>>,
    pub(super) tunnel_policy: Option<Arc<crate::rule_dns::Policy>>,
    pub(super) company_rules: Option<Arc<CompanyDnsRules>>,
}

#[derive(Debug)]
pub(super) struct CompanyDnsRules {
    pub(super) matcher: SplitRules,
    pub(super) status: CompanyDnsRulesStatus,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CompanyDnsRulesStatus {
    pub rule_count: usize,
    pub site_lists_pending: bool,
}

fn trim_domain(s: &str) -> String {
    let normalized = crate::idn::normalize_dots(s);
    let trimmed = normalized
        .to_lowercase()
        .trim_matches(|c| c == '.' || c == ' ' || c == '*')
        .to_string();
    if trimmed.is_ascii() {
        trimmed
    } else {
        crate::idn::host_to_ascii(&trimmed).unwrap_or(trimmed)
    }
}

pub(super) fn trim_dots(s: &str) -> String {
    if s.is_ascii() {
        return s.trim_matches('.').to_ascii_lowercase();
    }
    let normalized = crate::idn::normalize_dots(s);
    let trimmed = normalized.trim_matches('.').to_lowercase();
    crate::idn::host_to_ascii(&trimmed).unwrap_or(trimmed)
}

/// "a.b.c.d" as a number.
pub fn ipv4(s: &str) -> Option<u32> {
    Ipv4Addr::from_str(s).ok().map(u32::from)
}

/// "a.b.c.d/n" as (first, last).
pub fn cidr_range(cidr: &str) -> Option<(u32, u32)> {
    let (base, bits) = cidr.split_once('/')?;
    let base = ipv4(base)?;
    let bits: u32 = bits.parse().ok()?;
    if bits > 32 {
        return None;
    }
    let mask: u32 = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
    Some((base & mask, (base & mask) | !mask))
}

/// Subtract address exceptions from static routes. Keep untouched entries as
/// written, and cover each surviving interval with the fewest CIDRs.
pub(crate) fn subtract_networks<'a>(networks: impl Iterator<Item = &'a str>, exceptions: &SplitRules) -> Vec<String> {
    fn cover(mut start: u64, end: u64, out: &mut Vec<String>) {
        while start < end {
            let alignment = (start as u32).trailing_zeros();
            let remaining = (end - start).ilog2();
            let bits = alignment.min(remaining);
            out.push(format!("{}/{}", Ipv4Addr::from(start as u32), 32 - bits));
            start += 1 << bits;
        }
    }
    let mut out = Vec::new();
    for network in networks {
        let Some((lo, hi)) = cidr_range(network) else { continue };
        let ranges = &exceptions.ranges;
        let first = ranges.partition_point(|r| r.1 < lo);
        let mut blocked = ranges[first..].iter().take_while(|r| r.0 <= hi).peekable();
        if blocked.peek().is_none() {
            out.push(network.to_owned());
            continue;
        }
        let end = u64::from(hi) + 1;
        let mut start = u64::from(lo);
        for &(from, to) in blocked {
            cover(start, u64::from(from), &mut out);
            start = start.max(u64::from(to) + 1);
        }
        cover(start, end, &mut out);
    }
    out
}

/// The last two labels ("www.siteb.com" -> "siteb.com").
pub fn site_name(name: &str) -> String {
    let n = trim_dots(name);
    let labels: Vec<&str> = n.split('.').filter(|l| !l.is_empty()).collect();
    let from = labels.len().saturating_sub(2);
    labels[from..].join(".")
}

impl SplitRules {
    pub fn new<S: AsRef<str>>(list: &[S]) -> Self {
        #[derive(serde::Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct TunnelDnsWire {
            #[serde(flatten)]
            config: crate::rule_dns::TunnelConfig,
            expanded_sites: Option<String>,
            #[serde(default)]
            site_lists_pending: bool,
        }

        let mut exceptions = Vec::new();
        let mut servers = Vec::new();
        let mut tunnel_policy = None;
        let mut rules = Self::from_entries(list.iter().filter_map(|raw| {
            let line = raw.as_ref().trim();
            if let Some(exception) = line.strip_prefix("except:") {
                exceptions.push(exception);
                None
            } else if let Some(server) = line.strip_prefix("directserver:") {
                servers.push(trim_dots(server));
                None
            } else if let Some(policy) = line.strip_prefix("tunneldns:") {
                tunnel_policy = serde_json::from_str::<TunnelDnsWire>(policy).ok().and_then(|wire| {
                    if wire.config.rules.len() > crate::rule_dns::MAX_COMPANY_RULES { return None; }
                    let names = wire.config.rules.iter().map(|rule| crate::rule_dns::company_rule(rule))
                        .collect::<Option<Vec<_>>>()?;
                    let policy = wire.config.dns.compile()?;
                    Some((wire, names, policy))
                });
                None
            } else {
                Some(line)
            }
        }));
        if !exceptions.is_empty() {
            rules.exceptions = Some(Box::new(Self::from_entries(exceptions.into_iter())));
        }
        servers.sort_unstable();
        rules.direct_servers = servers;
        if let Some((wire, names, policy)) = tunnel_policy {
            if !names.is_empty() {
                let uses_lists = names.iter().any(|name| name.starts_with("geosite:"));
                let status = CompanyDnsRulesStatus {
                    rule_count: names.len(),
                    site_lists_pending: wire.site_lists_pending || (uses_lists && wire.expanded_sites.is_none()),
                };
                // Only names can select a resolver. Expanded address entries
                // are ignored even if imported site data contains any.
                let names = names.iter().map(String::as_str).filter(|name| !name.starts_with("geosite:"));
                let expanded = wire.expanded_sites.as_deref().unwrap_or("").lines()
                    .filter(|line| !line.starts_with("ipcidr:"));
                rules.company_rules = Some(Arc::new(CompanyDnsRules {
                    matcher: Self::from_entries(names.chain(expanded)),
                    status,
                }));
            }
            rules.tunnel_policy = Some(Arc::new(policy));
        }
        rules
    }

    pub(crate) fn plain_tunnel_dns(&self) -> Vec<String> {
        self.tunnel_policy.iter().flat_map(|policy| policy.plain_servers())
            .chain(self.protected.iter().flat_map(|sites| sites.plain_dns_servers()))
            .map(|ip| ip.to_string()).collect()
    }

    pub(crate) fn uses_company_dns(&self, name: &str, gateway_suffixes: &[String]) -> bool {
        self.company_rules.as_ref().is_some_and(|rules| rules.status.site_lists_pending
            || rules.matcher.named_rule(name).is_some() || rules.matcher.matches_pattern(name))
            || crate::rule_dns::uses_company_dns(name, gateway_suffixes)
    }

    pub(super) fn requires_address_route(&self, name: &str) -> bool {
        !self.protects_name(name) && !self.excludes_name(name) && self.has_ranges()
    }

    fn from_entries<'a>(list: impl Iterator<Item = &'a str>) -> Self {
        let mut r = SplitRules::default();
        for raw in list {
            let item = raw.trim_matches(|c: char| c == ' ' || c == '\t');
            if let Some(v) = item.strip_prefix("full:") {
                let host = trim_dots(v);
                if !host.is_empty() {
                    r.fulls.push(host);
                }
            } else if let Some(v) = item.strip_prefix("keyword:") {
                if !v.is_empty() {
                    r.keywords.push(v.to_lowercase());
                }
            } else if let Some(v) = item.strip_prefix("regexp:") {
                if let Ok(re) = Regex::new(v) {
                    r.regexes.push(re);
                }
            } else if let Some(v) = item.strip_prefix("ipcidr:") {
                if let Some(range) = cidr_range(v) {
                    r.ranges.push(range);
                }
            } else if let Some(v) = item.strip_prefix("domain:") {
                let d = trim_domain(v);
                if !d.is_empty() {
                    r.suffixes.push(d);
                }
            } else {
                let d = trim_domain(item);
                if !d.is_empty() && d.contains('.') && !d.contains(':') {
                    r.suffixes.push(d);
                }
            }
        }
        for names in [&mut r.suffixes, &mut r.fulls] {
            names.sort_unstable();
            names.dedup();
            names.shrink_to_fit();
        }
        r.ranges.sort_unstable();
        let mut end = 0;
        for range in &mut r.ranges {
            // Prefix maximum: an inner network cannot hide a broader one.
            end = end.max(range.1);
            range.1 = end;
        }
        r
    }

    /// The names written out whole: each "full:" name and the apex of each
    /// suffix rule, minus the exceptions (§93.3). Keywords, expressions and
    /// subdomains cannot be listed.
    pub(crate) fn exact_names(&self) -> impl Iterator<Item = &str> {
        self.fulls.iter().chain(&self.suffixes).map(String::as_str).filter(|name| !self.excludes_name(name))
    }

    pub fn has_ranges(&self) -> bool {
        !self.ranges.is_empty()
    }

    /// What `name` matched, for the panel (the rule's own name where
    /// there is one), or None.
    pub fn matches(&self, name: &str) -> Option<String> {
        let n = trim_dots(name);
        (!self.protects_name(&n)).then(|| self.direct_name(&n)).flatten()
    }

    pub(crate) fn direct_name(&self, name: &str) -> Option<String> {
        if name.is_empty() { return None; }
        if self.is_direct_server(name) { return Some(name.to_owned()); }
        if self.excludes_name(name) { return None; }
        self.named_rule(name).map(str::to_owned)
            .or_else(|| self.matches_pattern(name).then(|| site_name(name)))
    }

    pub(crate) fn matches_name(&self, name: &str) -> bool {
        !name.is_empty() && !self.excludes_name(name)
            && (self.named_rule(name).is_some() || self.matches_pattern(name))
    }

    pub(crate) fn excludes_name(&self, name: &str) -> bool {
        self.exceptions.as_ref().is_some_and(|rules| rules.matches_name(name))
    }

    pub(crate) fn has_exceptions(&self) -> bool {
        self.exceptions.is_some()
    }

    pub(crate) fn excludes_ip(&self, ip: Ipv4Addr) -> bool {
        self.exceptions.as_ref().is_some_and(|rules| rules.contains(ip))
    }

    pub(crate) fn has_ip_exceptions(&self) -> bool {
        self.exceptions.as_ref().is_some_and(|rules| rules.has_ranges())
    }

    pub(crate) fn effective_networks<'a>(&self, networks: impl Iterator<Item = &'a str>) -> Vec<String> {
        match &self.exceptions {
            Some(exceptions) if exceptions.has_ranges() => subtract_networks(networks, exceptions),
            _ => networks.map(str::to_owned).collect(),
        }
    }

    pub(super) fn is_direct_server(&self, name: &str) -> bool {
        self.direct_servers.binary_search_by(|entry| entry.as_str().cmp(name)).is_ok()
    }

    /// Revalidate both DNS answers and existing dynamic routes with the same
    /// name and address context. Static, address-wide routes are handled separately.
    pub(crate) fn directs_address(&self, name: &str, name_matches: bool, ip: Ipv4Addr) -> bool {
        if self.protected.as_ref().is_some_and(|sites| sites.group_for_target(name, ip.into()).is_some()) {
            return false;
        }
        self.is_direct_server(name) || (!self.excludes_name(name) && !self.excludes_ip(ip)
            && (name_matches || self.contains_ip(ip)))
    }

    fn named_rule<'a>(&self, name: &'a str) -> Option<&'a str> {
        if self.fulls.binary_search_by(|entry| entry.as_str().cmp(name)).is_ok() { return Some(name); }
        let mut rest = name;
        loop {
            if self.suffixes.binary_search_by(|entry| entry.as_str().cmp(rest)).is_ok() { return Some(rest); }
            rest = rest.split_once('.')?.1;
        }
    }

    fn matches_pattern(&self, name: &str) -> bool {
        self.keywords.iter().any(|k| name.contains(k.as_str()))
            || self.regexes.iter().any(|re| re.is_match(name))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        !self.protects_ip(ip) && !self.excludes_ip(ip) && self.contains_ip(ip)
    }

    fn contains_ip(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        // The last range starting at or below v.
        let idx = self.ranges.partition_point(|r| r.0 <= v);
        idx > 0 && v <= self.ranges[idx - 1].1
    }

    pub(crate) fn with_protection(mut self, protection: Option<Arc<crate::egress_gate::ProtectedSites>>) -> Self {
        self.protected = protection;
        self
    }

    pub(crate) fn protects_ip(&self, ip: Ipv4Addr) -> bool {
        self.protected.as_ref().is_some_and(|sites| sites.group_for_ip(ip.into()).is_some())
    }

    pub(crate) fn protects_name(&self, name: &str) -> bool {
        self.protected.as_ref().is_some_and(|sites| sites.group_for(name).is_some())
    }

    pub(super) fn protection_needs_addresses(&self, name: &str) -> bool {
        self.protected.as_ref().is_some_and(|sites| sites.name_needs_addresses(name))
    }

    pub(super) fn protects_addresses(&self, name: &str, addresses: &[Ipv4Addr]) -> bool {
        self.protected.as_ref().is_some_and(|sites| sites.group_for_addresses(name, addresses.iter().copied().map(IpAddr::V4)).is_some())
    }
}
