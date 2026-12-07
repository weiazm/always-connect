use super::schema::{link_hint, parse, parse_with_policy, short, ShareFile};
use super::{EgressGroup, Local, Server, Site};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Serialize, Debug, Clone, PartialEq)]
pub struct Item {
    pub text: String,
    /// False: this Mac already has it, it is skipped.
    pub new: bool,
}

#[derive(Serialize, Debug, Default, PartialEq)]
pub struct DirectPreview {
    pub rules: Vec<Item>,
    pub exceptions: Vec<Item>,
    pub groups: Vec<GroupPreview>,
    pub added_rules: usize,
    pub added_exceptions: usize,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct GroupPreview {
    pub name: String,
    pub rules: Vec<Item>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct ProxyPreview {
    pub index: usize,
    pub name: String,
    /// The name it gets here ("名称（导入）" when the name is taken).
    pub import_name: String,
    pub kind: String,
    /// The link as written in the file.
    pub link: String,
    /// The link has no placeholders: offered as the ready link.
    pub complete: bool,
    /// The link with its placeholders in words.
    pub hint: String,
    pub rules: Vec<String>,
    pub exceptions: Vec<String>,
    /// The rule's own DNS in words; none = the route's default.
    pub dns: Option<String>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct EgressPreview {
    pub name: String,
    pub import_name: String,
    pub rules: Vec<String>,
    pub exceptions: Vec<String>,
    pub countries: Vec<String>,
    pub unverified: String,
    pub dns: Option<String>,
}

/// The 「连接」 page's DNS from the file, against this Mac's.
#[derive(Serialize, Debug, PartialEq)]
pub struct TunnelPreview {
    /// The file's DNS in words.
    pub dns: String,
    /// This Mac's custom DNS in words; none = 隧道 DNS.
    pub local: Option<String>,
    /// Importing changes this Mac's DNS (it has a different custom one).
    pub replaces: bool,
    /// Nothing to do: same DNS, every rule already here or the list is full.
    pub same: bool,
    pub rules: Vec<Item>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct ServerPreview {
    pub name: String,
    pub cisco_entry: Option<String>,
    pub address: Option<String>,
    pub new: bool,
}

#[derive(Serialize, Debug, Default, PartialEq)]
pub struct CiscoPreview {
    pub servers: Vec<ServerPreview>,
    pub added: usize,
    /// Set only when this Mac has no group yet.
    pub group: Option<String>,
    /// Set only when this Mac has no selected server yet.
    pub selected: Option<String>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct GeneralChange {
    pub key: String,
    pub local: bool,
    pub file: bool,
}

#[derive(Serialize, Debug, Default, PartialEq)]
pub struct Preview {
    pub ok: bool,
    pub error: Option<String>,
    pub legacy_egress: bool,
    pub app_version: String,
    pub exported: String,
    pub contains_secrets: bool,
    pub direct: Option<DirectPreview>,
    pub proxies: Vec<ProxyPreview>,
    pub egress: Vec<EgressPreview>,
    pub cisco: Option<CiscoPreview>,
    pub general: Vec<GeneralChange>,
    pub tunnel_dns: Option<TunnelPreview>,
    pub skipped: Vec<String>,
}

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
pub struct PreviewRequest {
    pub text: String,
    pub local: Local,
    pub reject_unknown_fields: bool,
}

pub fn preview(req: &PreviewRequest) -> Preview {
    let file = match parse_with_policy(&req.text, req.reject_unknown_fields) {
        Ok(file) => file,
        Err(error) => return Preview { error: Some(error), ..Default::default() },
    };
    preview_of(&file, &req.local)
}

fn preview_of(f: &ShareFile, local: &Local) -> Preview {
    let mut p = Preview {
        ok: true,
        legacy_egress: f.legacy_egress,
        app_version: f.app_version.clone(),
        exported: f.exported.clone(),
        contains_secrets: f.contains_secrets,
        skipped: f.skipped.clone(),
        ..Default::default()
    };

    if let Some(d) = &f.direct {
        let have: HashSet<String> =
            local.direct_sites.iter().flat_map(|s| s.domains.iter()).map(|r| key(r)).collect();
        let have_ex: HashSet<String> = local.direct_exceptions.iter().map(|r| key(r)).collect();
        let mut dp = DirectPreview::default();
        for r in &d.rules {
            let new = !have.contains(&key(r));
            dp.added_rules += new as usize;
            dp.rules.push(Item { text: r.clone(), new });
        }
        for r in &d.exceptions {
            let new = !have_ex.contains(&key(r));
            dp.added_exceptions += new as usize;
            dp.exceptions.push(Item { text: r.clone(), new });
        }
        for (name, rules) in &d.groups {
            let items: Vec<Item> = rules.iter().map(|r| Item { text: r.clone(), new: !have.contains(&key(r)) }).collect();
            dp.added_rules += items.iter().filter(|i| i.new).count();
            dp.groups.push(GroupPreview { name: name.clone(), rules: items });
        }
        p.direct = Some(dp);
    }

    let mut proxy_names: Vec<String> = local.proxies.iter().map(|x| x.name.clone()).collect();
    for (index, x) in f.proxies.iter().enumerate() {
        let base = if x.name.is_empty() { format!("代理 {}", index + 1) } else { x.name.clone() };
        let import_name = free_name(&base, &proxy_names);
        proxy_names.push(import_name.clone());
        p.proxies.push(ProxyPreview {
            index,
            name: base,
            import_name,
            kind: x.kind.clone(),
            link: x.link.clone(),
            complete: !x.link.contains('{'),
            hint: link_hint(&x.link),
            rules: x.rules.clone(),
            exceptions: x.exceptions.clone(),
            dns: x.dns.as_ref().map(dns_label),
        });
    }

    let mut egress_names: Vec<String> = local.egress.iter().map(|g| g.name.clone()).collect();
    for e in &f.egress {
        let import_name = free_name(&e.name, &egress_names);
        egress_names.push(import_name.clone());
        p.egress.push(EgressPreview {
            name: e.name.clone(),
            import_name,
            rules: e.rules.clone(),
            exceptions: e.exceptions.clone(),
            countries: e.countries.clone(),
            unverified: e.unverified.clone(),
            dns: e.dns.as_ref().map(dns_label),
        });
    }

    if let Some(c) = &f.cisco {
        let mut known: HashSet<String> = HashSet::new();
        for s in &local.cisco.servers {
            if let Some(n) = s.cisco_name.as_deref().filter(|n| !n.is_empty()) {
                known.insert(n.to_lowercase());
            }
            if !s.address.is_empty() {
                known.insert(s.address.to_lowercase());
            }
        }
        let mut cp = CiscoPreview::default();
        for s in &c.servers {
            let new = !s.cisco_entry.iter().chain(s.address.iter()).any(|k| known.contains(&k.to_lowercase()));
            if new {
                for k in s.cisco_entry.iter().chain(s.address.iter()) {
                    known.insert(k.to_lowercase());
                }
            }
            cp.added += new as usize;
            cp.servers.push(ServerPreview {
                name: s.name.clone(),
                cisco_entry: s.cisco_entry.clone(),
                address: s.address.clone(),
                new,
            });
        }
        if local.cisco.group.is_empty() {
            cp.group = c.group.clone();
        }
        if local.cisco.selected.is_empty() {
            cp.selected = c.selected.clone().filter(|name| c.servers.iter().any(|s| &s.name == name));
        }
        p.cisco = Some(cp);
    }

    if let Some(t) = &f.tunnel_dns {
        let mine = local.tunnel_dns.as_ref();
        let have: HashSet<String> = mine.into_iter().flat_map(|m| &m.rules)
            .filter_map(|rule| crate::rule_dns::company_rule(rule)).collect();
        let mut room = crate::rule_dns::MAX_COMPANY_RULES.saturating_sub(mine.map_or(0, |m| m.rules.len()));
        let mut rules = Vec::new();
        for rule in &t.rules {
            let new = !have.contains(rule);
            if new && room == 0 {
                p.skipped.push(format!("走公司 DNS 的网站已满，跳过「{}」", short(rule)));
            } else {
                room -= usize::from(new);
                rules.push(Item { text: rule.clone(), new });
            }
        }
        let replaces = mine.is_some_and(|m| m.dns != t.dns);
        p.tunnel_dns = Some(TunnelPreview {
            dns: dns_label(&t.dns),
            local: mine.map(|m| dns_label(&m.dns)),
            replaces,
            same: mine.is_some_and(|m| m.dns == t.dns) && rules.iter().all(|rule| !rule.new),
            rules,
        });
    }

    if let Some(g) = &f.general {
        for (key, file) in &g.values {
            let mine = local.general.get(key);
            if mine != *file {
                p.general.push(GeneralChange { key: key.clone(), local: mine, file: *file });
            }
        }
    }
    p
}

/// How two rules are compared: case-insensitive except regexp.
fn key(rule: &str) -> String {
    let r = rule.trim();
    let r = r.strip_prefix("domain:").unwrap_or(r);
    if r.starts_with("regexp:") { r.to_string() } else { r.to_lowercase() }
}

/// `base`, or "base（导入）", "base（导入 2）"… when the name is taken.
pub(super) fn free_name(base: &str, taken: &[String]) -> String {
    let used = |n: &str| taken.iter().any(|t| t.eq_ignore_ascii_case(n));
    if !used(base) {
        return base.to_string();
    }
    let mut n = 1;
    loop {
        let candidate = if n == 1 { format!("{base}（导入）") } else { format!("{base}（导入 {n}）") };
        if !used(&candidate) {
            return candidate;
        }
        n += 1;
    }
}

// MARK: - Import: the new lists

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
pub struct ApplyRequest {
    pub text: String,
    pub local: Local,
    pub direct: bool,
    pub egress: bool,
    pub cisco: bool,
    pub general: bool,
    pub tunnel_dns: bool,
    /// File indexes of the proxies to add.
    pub proxies: Vec<usize>,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct NewProxy {
    pub index: usize,
    pub name: String,
    /// The type the file gave it ("socks5", "http" or "hysteria2").
    pub kind: String,
    pub sites: Vec<String>,
    pub exceptions: Vec<String>,
    pub dns: Option<crate::rule_dns::Config>,
}

#[derive(Serialize, Debug, Default, PartialEq)]
pub struct Applied {
    pub ok: bool,
    pub error: Option<String>,
    /// The whole new list, when it changes.
    pub direct_sites: Option<Vec<Site>>,
    pub direct_exceptions: Option<Vec<String>>,
    pub proxies: Vec<NewProxy>,
    /// Added rules only, each switched off, numbered after this Mac's.
    pub egress_groups: Vec<EgressGroup>,
    pub cisco_servers: Option<Vec<Server>>,
    pub selected: Option<String>,
    pub group: Option<String>,
    pub general: Vec<GeneralChange>,
    /// The 「连接」 page's new DNS: the file's, with this Mac's rules kept.
    pub tunnel_dns: Option<crate::rule_dns::TunnelConfig>,
    pub added_rules: usize,
    pub added_exceptions: usize,
    pub added_servers: usize,
}

pub fn apply(req: &ApplyRequest) -> Applied {
    let file = match parse(&req.text) {
        Ok(file) => file,
        Err(error) => return Applied { error: Some(error), ..Default::default() },
    };
    let local = &req.local;
    let p = preview_of(&file, local);
    let mut out = Applied { ok: true, ..Default::default() };

    if req.direct {
        if let (Some(d), Some(dp)) = (&file.direct, &p.direct) {
            let mut sites = local.direct_sites.clone();
            let mut seen: HashSet<String> = sites.iter().flat_map(|s| s.domains.iter()).map(|r| key(r)).collect();
            for r in &d.rules {
                if seen.insert(key(r)) {
                    sites.push(Site { name: r.clone(), domains: vec![r.clone()] });
                    out.added_rules += 1;
                }
            }
            for (name, rules) in &d.groups {
                let fresh: Vec<String> = rules.iter().filter(|r| seen.insert(key(r))).cloned().collect();
                if fresh.is_empty() {
                    continue;
                }
                out.added_rules += fresh.len();
                match sites.iter_mut().find(|s| &s.name == name && !(s.domains.len() == 1 && &s.domains[0] == name)) {
                    Some(existing) => existing.domains.extend(fresh),
                    None => sites.push(Site { name: name.clone(), domains: fresh }),
                }
            }
            if out.added_rules > 0 {
                out.direct_sites = Some(sites);
            }
            if dp.added_exceptions > 0 {
                let mut exceptions = local.direct_exceptions.clone();
                let mut seen: HashSet<String> = exceptions.iter().map(|r| key(r)).collect();
                for r in &d.exceptions {
                    if seen.insert(key(r)) {
                        exceptions.push(r.clone());
                        out.added_exceptions += 1;
                    }
                }
                out.direct_exceptions = Some(exceptions);
            }
        }
    }

    for x in p.proxies.iter().filter(|x| req.proxies.contains(&x.index)) {
        out.proxies.push(NewProxy {
            index: x.index,
            name: x.import_name.clone(),
            kind: x.kind.clone(),
            sites: x.rules.clone(),
            exceptions: x.exceptions.clone(),
            dns: file.proxies[x.index].dns.clone(),
        });
    }

    if req.egress {
        let mut next = local.egress.iter().map(|g| g.id).max().unwrap_or(0);
        for (e, imported) in p.egress.iter().zip(&file.egress) {
            next = next.saturating_add(1);
            out.egress_groups.push(EgressGroup {
                id: next,
                name: e.import_name.clone(),
                enabled: false,
                sites: e.rules.clone(),
                exceptions: e.exceptions.clone(),
                expect: e.countries.clone(),
                unverified: e.unverified.clone(),
                dns: imported.dns.clone(),
            });
        }
    }

    if req.cisco {
        if let (Some(c), Some(cp)) = (&file.cisco, &p.cisco) {
            let mut servers = local.cisco.servers.clone();
            for (s, sp) in c.servers.iter().zip(&cp.servers) {
                if sp.new {
                    servers.push(Server {
                        id: None,
                        name: s.name.clone(),
                        address: s.address.clone().unwrap_or_default(),
                        cisco_name: s.cisco_entry.clone(),
                    });
                    out.added_servers += 1;
                }
            }
            if out.added_servers > 0 {
                out.cisco_servers = Some(servers.clone());
            }
            out.group = cp.group.clone();
            out.selected = cp.selected.as_ref().and_then(|name| {
                let s = c.servers.iter().find(|s| &s.name == name)?;
                let wanted: Vec<String> = s.cisco_entry.iter().chain(s.address.iter()).map(|k| k.to_lowercase()).collect();
                servers
                    .iter()
                    .find(|l| {
                        l.cisco_name.as_deref().is_some_and(|n| wanted.contains(&n.to_lowercase()))
                            || (!l.address.is_empty() && wanted.contains(&l.address.to_lowercase()))
                    })
                    .map(Server::target)
            });
        }
    }

    if req.tunnel_dns {
        if let (Some(t), Some(tp)) = (&file.tunnel_dns, &p.tunnel_dns) {
            if !tp.same {
                let mut rules = req.local.tunnel_dns.as_ref().map(|m| m.rules.clone()).unwrap_or_default();
                rules.extend(tp.rules.iter().filter(|rule| rule.new).map(|rule| rule.text.clone()));
                out.tunnel_dns = Some(crate::rule_dns::TunnelConfig { dns: t.dns.clone(), rules });
            }
        }
    }

    if req.general {
        out.general = p.general;
    }
    out
}

/// A DNS setting in words for the import sheet: the addresses are the
/// file's own (the user is about to adopt them, so they are shown).
pub fn dns_label(dns: &crate::rule_dns::Config) -> String {
    use crate::rule_dns::Fallback;
    let mut text = format!("{}{}", if dns.doh { "DoH " } else { "" }, dns.primary);
    if let Some(backup) = &dns.backup {
        text.push_str(&format!("，备用 {backup}"));
    }
    match &dns.fallback {
        None => {}
        Some(Fallback::RouteDefault) => text.push_str("；查不到时回落线路默认"),
        Some(Fallback::Tunnel) => text.push_str("；查不到时回落隧道 DNS"),
        Some(Fallback::Custom { server }) => text.push_str(&format!("；查不到时回落 {server}")),
    }
    text
}
