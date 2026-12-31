use super::{FORMAT, GENERAL_KEYS, KIND};
use std::collections::HashSet;

pub(super) const MAX_BYTES: usize = 1 << 20;
const MAX_ITEMS: usize = 64;
const MAX_RULES: usize = 10_000;
/// The proxy editor's limit (ProxyRuleInput.siteLimit).
const MAX_PROXY_RULES: usize = 512;
const MAX_STRING: usize = 4096;
const MAX_NOTES: usize = 50;
/// Placeholders a proxy link may carry, with the word shown to the reader.
const PLACEHOLDERS: [(&str, &str); 12] = [
    ("host", "地址"),
    ("username", "用户名"),
    ("password", "密码"),
    ("uuid", "UUID"),
    ("obfs_password", "混淆密码"),
    ("sni", "域名"),
    ("pin", "证书指纹"),
    ("ech", "ECH"),
    ("pbk", "公钥"),
    ("sid", "短 ID"),
    ("ws_host", "伪装域名"),
    ("ws_path", "路径"),
];

fn parse_dns(value: &toml::Value) -> Option<crate::rule_dns::Config> {
    use crate::rule_dns::Fallback;
    let table = value.as_table()?;
    let flag = |key: &str| match table.get(key) {
        None => Some(false),
        Some(value) => value.as_bool(),
    };
    let dns = crate::rule_dns::Config {
        primary: string(table.get("primary"))?,
        backup: match table.get("backup") {
            None => None,
            Some(value) => Some(string(Some(value))?),
        },
        doh: flag("doh")?,
        fallback: match table.get("fallback") {
            None => flag("company_fallback")?.then_some(Fallback::Tunnel),
            Some(value) => {
                let target = value.as_table()?;
                Some(match target.get("target")?.as_str()? {
                    "routeDefault" => Fallback::RouteDefault,
                    "tunnel" => Fallback::Tunnel,
                    "custom" => Fallback::Custom { server: string(target.get("server"))? },
                    _ => return None,
                })
            }
        },
    };
    dns.valid().then_some(dns)
}

fn unverified_from_file(word: &str) -> Option<&'static str> {
    match word {
        "allow" => Some("allow"),
        "when_wrong" | "whenWrong" => Some("whenWrong"),
        "block" => Some("block"),
        _ => None,
    }
}

// MARK: - The file, read

#[derive(Debug, Default, Clone, PartialEq)]
pub struct FileGeneral {
    pub values: Vec<(String, bool)>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct FileServer {
    pub name: String,
    pub cisco_entry: Option<String>,
    pub address: Option<String>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct FileCisco {
    pub group: Option<String>,
    pub selected: Option<String>,
    pub servers: Vec<FileServer>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct FileDirect {
    pub rules: Vec<String>,
    pub exceptions: Vec<String>,
    pub groups: Vec<(String, Vec<String>)>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct FileProxy {
    pub name: String,
    pub link: String,
    pub kind: String,
    pub rules: Vec<String>,
    pub exceptions: Vec<String>,
    pub dns: Option<crate::rule_dns::Config>,
    /// The name of the proxy in this file taking this one's sites when it cannot be reached.
    pub fallback: Option<String>,
    pub via_cisco: bool,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct FileEgress {
    pub name: String,
    pub rules: Vec<String>,
    pub exceptions: Vec<String>,
    pub countries: Vec<String>,
    /// The App's raw value.
    pub unverified: String,
    pub dns: Option<crate::rule_dns::Config>,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ShareFile {
    pub legacy_egress: bool,
    pub app_version: String,
    pub exported: String,
    pub contains_secrets: bool,
    pub general: Option<FileGeneral>,
    pub cisco: Option<FileCisco>,
    pub direct: Option<FileDirect>,
    pub proxies: Vec<FileProxy>,
    pub egress: Vec<FileEgress>,
    pub tunnel_dns: Option<crate::rule_dns::TunnelConfig>,
    /// What was left out and why, for the reader.
    pub skipped: Vec<String>,
}

impl ShareFile {
    fn skip(&mut self, note: String) {
        if self.skipped.len() < MAX_NOTES {
            self.skipped.push(note);
        }
    }
}

pub fn parse(text: &str) -> Result<ShareFile, String> {
    parse_with_policy(text, false)
}

fn check_fields<'a>(
    keys: impl IntoIterator<Item = &'a String>,
    scope: &str,
    allowed: &[&str],
) -> Result<(), String> {
    if let Some(key) = keys.into_iter().find(|key| !allowed.contains(&key.as_str())) {
        return Err(format!("{scope} 含不认识的字段「{}」。", short(key)));
    }
    Ok(())
}

fn check_dns_fields(value: Option<&toml::Value>, scope: &str) -> Result<(), String> {
    let scope = format!("{scope}.dns");
    if let Some(dns) = share_table(value, &scope, true)? {
        check_fields(dns.keys(), &scope, &["primary", "backup", "doh", "fallback", "company_fallback"])?;
        let scope = format!("{scope}.fallback");
        if let Some(fallback) = share_table(dns.get("fallback"), &scope, true)? {
            check_fields(fallback.keys(), &scope, &["target", "server"])?;
        }
    }
    Ok(())
}

pub(super) fn parse_with_policy(text: &str, reject_unknown_fields: bool) -> Result<ShareFile, String> {
    if text.len() > MAX_BYTES {
        return Err("文件太大（超过 1 MB），不像是分享配置。".into());
    }
    if text.trim_start().starts_with('{') {
        return parse_egress_backup(text, reject_unknown_fields);
    }
    let table: toml::Table = text
        .parse()
        .map_err(|_| "这个文件读不出来：不是 AlwaysConnect 导出的分享配置，或者被改坏了。".to_string())?;
    let mut f = ShareFile::default();

    let file = table.get("file").and_then(|v| v.as_table()).ok_or("这不是 AlwaysConnect 的分享配置（缺少 [file]）。")?;
    if file.get("kind").and_then(|v| v.as_str()) != Some(KIND) {
        return Err("这不是 AlwaysConnect 的分享配置。".into());
    }
    match file.get("format").and_then(|v| v.as_integer()) {
        Some(n) if n > FORMAT => return Err(format!("这个文件来自更新版本的 AlwaysConnect（格式 {n}），请先更新 App。")),
        Some(n) if n >= 1 => {}
        _ => return Err("这个文件的格式版本不对。".into()),
    }
    if reject_unknown_fields {
        check_fields(table.keys(), "分享配置", &["file", "general", "cisco", "split", "proxy", "egress", "tunnel_dns"])?;
        check_fields(file.keys(), "file", &["kind", "format", "app_version", "exported", "contains_secrets"])?;
    }
    f.app_version = short(file.get("app_version").and_then(|v| v.as_str()).unwrap_or(""));
    f.exported = short(file.get("exported").and_then(|v| v.as_str()).unwrap_or(""));
    f.contains_secrets = file.get("contains_secrets").and_then(|v| v.as_bool()).unwrap_or(false);

    for key in table.keys() {
        if !["file", "general", "cisco", "split", "proxy", "egress", "tunnel_dns"].contains(&key.as_str()) {
            f.skip(format!("不认识的部分 [{}]，已跳过", short(key)));
        }
    }

    if let Some(general) = table.get("general") {
        let general = general.as_table().ok_or("[general] 写法不对。")?;
        if reject_unknown_fields { check_fields(general.keys(), "general", &GENERAL_KEYS)?; }
        let mut g = FileGeneral::default();
        for (key, value) in general {
            match (GENERAL_KEYS.contains(&key.as_str()), value.as_bool()) {
                (true, Some(b)) => g.values.push((key.clone(), b)),
                (true, None) => f.skip(format!("通用开关 {} 不是 true / false，已跳过", short(key))),
                (false, _) => f.skip(format!("不认识的通用开关 {}，已跳过", short(key))),
            }
        }
        f.general = Some(g);
    }

    if let Some(cisco) = table.get("cisco") {
        let cisco = cisco.as_table().ok_or("[cisco] 写法不对。")?;
        if reject_unknown_fields { check_fields(cisco.keys(), "cisco", &["group", "selected", "server"])?; }
        let single_line = |key: &str, label: &str, f: &mut ShareFile| -> Option<String> {
            let raw = cisco.get(key).and_then(|v| v.as_str())?;
            let cleaned = raw.trim_end_matches(['\r', '\n']).trim();
            if cleaned.is_empty() {
                return None;
            }
            if cleaned.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
                f.skip(format!("{label}包含换行符或空字符，已跳过"));
                return None;
            }
            Some(short(cleaned))
        };
        let mut c = FileCisco {
            group: single_line("group", "Cisco 登录组", &mut f),
            selected: single_line("selected", "Cisco 默认服务器", &mut f),
            servers: Vec::new(),
        };
        let servers = tables(cisco.get("server"), "cisco.server", reject_unknown_fields)?;
        if servers.len() > MAX_ITEMS {
            return Err(format!("Cisco 服务器太多（{} 台，最多 {MAX_ITEMS} 台）。", servers.len()));
        }
        for s in servers {
            if reject_unknown_fields { check_fields(s.keys(), "cisco.server", &["name", "cisco_entry", "address"])?; }
            let name = string(s.get("name"));
            let entry = string(s.get("cisco_entry"));
            let address = string(s.get("address"));
            match (name, entry.is_some() || address.is_some()) {
                (Some(name), true) => c.servers.push(FileServer { name, cisco_entry: entry, address }),
                _ => f.skip("一台 Cisco 服务器缺名字或地址，已跳过".into()),
            }
        }
        f.cisco = Some(c);
    }

    if let Some(split) = share_table(table.get("split"), "split", reject_unknown_fields)? {
        if reject_unknown_fields { check_fields(split.keys(), "split", &["direct"])?; }
        if let Some(direct) = share_table(split.get("direct"), "split.direct", reject_unknown_fields)? {
            if reject_unknown_fields { check_fields(direct.keys(), "split.direct", &["rules", "exceptions", "group"])?; }
            let mut d = FileDirect::default();
            d.rules = rule_list(&mut f, direct.get("rules"), "分流直连", MAX_RULES)?;
            d.exceptions = rule_list(&mut f, direct.get("exceptions"), "分流直连的例外", MAX_RULES)?;
            let groups = tables(direct.get("group"), "split.direct.group", reject_unknown_fields)?;
            if groups.len() > MAX_ITEMS {
                return Err("分流直连的分组太多。".into());
            }
            for g in groups {
                if reject_unknown_fields { check_fields(g.keys(), "split.direct.group", &["name", "rules"])?; }
                let Some(name) = string(g.get("name")) else {
                    f.skip("一个分流直连分组没有名字，已跳过".into());
                    continue;
                };
                let rules = rule_list(&mut f, g.get("rules"), &format!("分组「{name}」"), MAX_RULES)?;
                if !rules.is_empty() {
                    d.groups.push((name, rules));
                }
            }
            f.direct = Some(d);
        }
    }

    if let Some(tunnel) = table.get("tunnel_dns") {
        let tunnel = tunnel.as_table().ok_or("[tunnel_dns] 写法不对。")?;
        if reject_unknown_fields {
            check_fields(tunnel.keys(), "tunnel_dns", &["dns", "rules", "company_domains"])?;
            check_dns_fields(tunnel.get("dns"), "tunnel_dns")?;
        }
        match tunnel.get("dns").and_then(parse_dns) {
            None => f.skip("Cisco 的 DNS 无效，已跳过".into()),
            Some(dns) => {
                let (value, normalize): (_, fn(&str) -> Option<String>) = match tunnel.get("rules") {
                    Some(value) => (Some(value), crate::rule_dns::company_rule),
                    None => (tunnel.get("company_domains"), crate::rule_dns::legacy_company_rule),
                };
                let rules = read_rules(&mut f, value, "走公司 DNS 的网站", crate::rule_dns::MAX_COMPANY_RULES,
                    |rule| {
                        if !rule.trim().starts_with("regexp:") && crate::idn::has_combining_marks(rule) {
                            return Err(crate::idn::COMBINING_MARK_ERROR);
                        }
                        let rule = normalize(rule).ok_or("请填写域名规则")?;
                        if rule.starts_with("geosite:") { rule_ok(&rule) } else { Ok(rule) }
                    })?;
                f.tunnel_dns = Some(crate::rule_dns::TunnelConfig { dns, rules });
            }
        }
    }

    let proxies = tables(table.get("proxy"), "proxy", reject_unknown_fields)?;
    if proxies.len() > MAX_ITEMS {
        return Err(format!("代理太多（{} 个，最多 {MAX_ITEMS} 个）。", proxies.len()));
    }
    for p in proxies {
        if reject_unknown_fields {
            check_fields(p.keys(), "proxy", &["name", "link", "rules", "exceptions", "dns", "fallback", "cisco"])?;
            check_dns_fields(p.get("dns"), "proxy")?;
        }
        let name = string(p.get("name")).unwrap_or_default();
        let label = if name.is_empty() { "一个代理".to_string() } else { format!("代理「{name}」") };
        let Some(link) = string(p.get("link")) else {
            f.skip(format!("{label}没有链接，已跳过"));
            continue;
        };
        let kind = match link_kind(&link) {
            Ok(kind) => kind,
            Err(why) => {
                f.skip(format!("{label}：{why}，已跳过"));
                continue;
            }
        };
        let rules = rule_list(&mut f, p.get("rules"), &label, MAX_PROXY_RULES)?;
        let exceptions = rule_list(&mut f, p.get("exceptions"), &format!("{label}的例外"), MAX_PROXY_RULES)?;
        let dns = p.get("dns").and_then(parse_dns);
        if p.contains_key("dns") && dns.is_none() {
            f.skip(format!("{label}的自定义 DNS 无效，已跳过"));
            continue;
        }
        let fallback = string(p.get("fallback")).filter(|backup| !backup.is_empty() && *backup != name);
        let via_cisco = !matches!(kind, "hysteria2" | "tuic") && p.get("cisco").and_then(|v| v.as_bool()) == Some(true);
        f.proxies.push(FileProxy { name, link, kind: kind.into(), rules, exceptions, dns, fallback, via_cisco });
    }

    if let Some(egress) = share_table(table.get("egress"), "egress", reject_unknown_fields)? {
        if reject_unknown_fields { check_fields(egress.keys(), "egress", &["rule"])?; }
        let rules = tables(egress.get("rule"), "egress.rule", reject_unknown_fields)?;
        if rules.len() > MAX_ITEMS {
            return Err(format!("出口保护太多（{} 条，最多 {MAX_ITEMS} 条）。", rules.len()));
        }
        for r in rules {
            if reject_unknown_fields {
                check_fields(r.keys(), "egress.rule", &["name", "rules", "exceptions", "countries", "when_unverified", "dns"])?;
                check_dns_fields(r.get("dns"), "egress.rule")?;
            }
            let Some(name) = string(r.get("name")) else {
                f.skip("一条出口保护没有名字，已跳过".into());
                continue;
            };
            let label = format!("出口保护「{name}」");
            let sites = rule_list(&mut f, r.get("rules"), &label, MAX_RULES)?;
            let exceptions = rule_list(&mut f, r.get("exceptions"), &format!("{label}的例外"), MAX_RULES)?;
            let countries = countries(r.get("countries"));
            let unverified = r.get("when_unverified").and_then(|v| v.as_str()).unwrap_or("when_wrong");
            let dns = r.get("dns").and_then(parse_dns);
            if r.contains_key("dns") && dns.is_none() {
                f.skip(format!("{label}的自定义 DNS 无效，已跳过"));
                continue;
            }
            match (sites.is_empty(), countries.is_empty(), unverified_from_file(unverified)) {
                (true, _, _) => f.skip(format!("{label}没有有效的网站，已跳过")),
                (_, true, _) => f.skip(format!("{label}没有允许的国家，已跳过")),
                (_, _, None) => f.skip(format!("{label}的 when_unverified 写法不对，已跳过")),
                (false, false, Some(u)) => f.egress.push(FileEgress {
                    name,
                    rules: sites,
                    exceptions,
                    countries,
                    unverified: u.into(),
                    dns,
                }),
            }
        }
    }
    Ok(f)
}

/// The exit protection backup exported before sharing existed (JSON).
fn parse_egress_backup(text: &str, reject_unknown_fields: bool) -> Result<ShareFile, String> {
    let value: serde_json::Value =
        serde_json::from_str(text).map_err(|_| "这个文件读不出来：不是分享配置，也不是出口保护备份。".to_string())?;
    let groups = value.get("groups").and_then(|g| g.as_array()).ok_or("这个文件读不出来：不是分享配置，也不是出口保护备份。")?;
    if reject_unknown_fields {
        let root = value.as_object().ok_or("出口保护备份写法不对。")?;
        check_fields(root.keys(), "出口保护备份", &["enabled", "groups", "prefetch", "steer", "halfLife"])?;
    }
    if groups.len() > MAX_ITEMS {
        return Err(format!("出口保护太多（{} 条，最多 {MAX_ITEMS} 条）。", groups.len()));
    }
    let mut f = ShareFile { legacy_egress: true, ..Default::default() };
    let strings = |v: Option<&serde_json::Value>| -> Vec<String> {
        v.and_then(|a| a.as_array())
            .map(|a| a.iter().filter_map(|s| s.as_str()).map(str::to_string).collect())
            .unwrap_or_default()
    };
    for g in groups {
        if reject_unknown_fields {
            if let Some(group) = g.as_object() {
                check_fields(group.keys(), "groups", &["id", "name", "enabled", "sites", "exceptions", "expect",
                    "unverified", "matches", "exceptionMatches", "dns"])?;
            }
            if let Some(dns) = g.get("dns").and_then(serde_json::Value::as_object) {
                check_fields(dns.keys(), "groups.dns", &["primary", "backup", "doh", "fallback", "companyFallback"])?;
                if let Some(fallback) = dns.get("fallback").and_then(serde_json::Value::as_object) {
                    check_fields(fallback.keys(), "groups.dns.fallback", &["target", "server"])?;
                }
            }
        }
        let Some(name) = g.get("name").and_then(|n| n.as_str()).map(short).filter(|n| !n.is_empty()) else {
            f.skip("一条出口保护没有名字，已跳过".into());
            continue;
        };
        let label = format!("出口保护「{name}」");
        let mut sites = Vec::new();
        let mut seen_sites = HashSet::new();
        for raw in strings(g.get("sites")).into_iter().take(MAX_RULES) {
            match rule_ok(&raw) {
                Ok(rule) if seen_sites.insert(rule.clone()) => sites.push(rule),
                Ok(_) => {}
                Err(why) => f.skip(format!("{label}：{} {why}，已跳过", short(&raw))),
            }
        }
        let mut exceptions = Vec::new();
        let mut seen_exceptions = HashSet::new();
        for raw in strings(g.get("exceptions")).into_iter().take(MAX_RULES) {
            match rule_ok(&raw) {
                Ok(rule) if seen_exceptions.insert(rule.clone()) => exceptions.push(rule),
                Ok(_) => {}
                Err(why) => f.skip(format!("{label}的例外：{} {why}，已跳过", short(&raw))),
            }
        }
        let countries: Vec<String> = strings(g.get("expect")).iter().filter_map(|c| country(c)).collect();
        let unverified = g.get("unverified").and_then(|u| u.as_str()).and_then(unverified_from_file).unwrap_or("whenWrong");
        if sites.is_empty() || countries.is_empty() {
            f.skip(format!("{label}没有有效的网站或国家，已跳过"));
            continue;
        }
        let dns = g.get("dns").filter(|value| !value.is_null()).cloned()
            .and_then(|value| serde_json::from_value::<crate::rule_dns::Config>(value).ok())
            .filter(crate::rule_dns::Config::valid);
        if g.get("dns").is_some_and(|value| !value.is_null()) && dns.is_none() {
            f.skip(format!("{label}的自定义 DNS 无效，已跳过"));
            continue;
        }
        f.egress.push(FileEgress { name, rules: sites, exceptions, countries, unverified: unverified.into(), dns });
    }
    Ok(f)
}

fn share_table<'a>(
    value: Option<&'a toml::Value>,
    name: &str,
    strict: bool,
) -> Result<Option<&'a toml::Table>, String> {
    match value {
        Some(value) if strict => value.as_table().map(Some).ok_or_else(|| format!("{name} 写法不对。")),
        _ => Ok(value.and_then(toml::Value::as_table)),
    }
}

fn tables<'a>(
    value: Option<&'a toml::Value>,
    name: &str,
    strict: bool,
) -> Result<Vec<&'a toml::Table>, String> {
    let Some(value) = value else { return Ok(Vec::new()); };
    let Some(array) = value.as_array() else {
        return if strict { Err(format!("{name} 写法不对。")) } else { Ok(Vec::new()) };
    };
    let rows: Vec<_> = array.iter().filter_map(toml::Value::as_table).collect();
    if strict && rows.len() != array.len() {
        return Err(format!("{name} 写法不对。"));
    }
    Ok(rows)
}

fn string(value: Option<&toml::Value>) -> Option<String> {
    value.and_then(|v| v.as_str()).map(|s| s.trim()).filter(|s| !s.is_empty() && s.len() <= MAX_STRING).map(str::to_string)
}

/// For notes and labels: one line, at most 80 characters.
pub(super) fn short(s: &str) -> String {
    let line: String = s.chars().filter(|c| !c.is_control()).take(80).collect();
    line.trim().to_string()
}

fn country(raw: &str) -> Option<String> {
    let c = raw.trim();
    (c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic())).then(|| c.to_ascii_uppercase())
}

fn countries(value: Option<&toml::Value>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in value.and_then(|v| v.as_array()).into_iter().flatten().filter_map(|v| v.as_str()).filter_map(country) {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// A list of rules: each checked with the rule box's syntax, repeats
/// dropped, bad ones noted. Too many is the whole file's error.
fn rule_list(f: &mut ShareFile, value: Option<&toml::Value>, label: &str, limit: usize) -> Result<Vec<String>, String> {
    read_rules(f, value, label, limit, rule_ok)
}

fn read_rules(f: &mut ShareFile, value: Option<&toml::Value>, label: &str, limit: usize,
              parse_rule: impl Fn(&str) -> Result<String, &'static str>) -> Result<Vec<String>, String> {
    let Some(value) = value else { return Ok(Vec::new()) };
    let Some(items) = value.as_array() else {
        f.skip(format!("{label}的规则不是列表，已跳过"));
        return Ok(Vec::new());
    };
    if items.len() > limit {
        return Err(format!("{label}的规则太多（{} 条，最多 {limit} 条）。", items.len()));
    }
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for item in items {
        let Some(raw) = item.as_str() else {
            f.skip(format!("{label}里有一项不是文字，已跳过"));
            continue;
        };
        match parse_rule(raw) {
            Ok(rule) if seen.insert(rule.clone()) => out.push(rule),
            Ok(_) => {}
            Err(why) => f.skip(format!("{label}：{} {why}，已跳过", short(raw))),
        }
    }
    Ok(out)
}

/// One rule as the rule box would store it, or why not.
pub fn rule_ok(raw: &str) -> Result<String, &'static str> {
    let rule = raw.trim();
    if rule.contains('{') || rule.contains('}') {
        return Err("里面有没填的占位");
    }
    if let Some(kw) = rule.strip_prefix("keyword:") {
        if !kw.is_empty() && !kw.is_ascii() {
            return Err("关键词不支持非 ASCII 字符，请直接写完整域名");
        }
    }
    if !crate::egress_control::valid_rule(rule, false) {
        if !rule.starts_with("regexp:") && crate::idn::has_combining_marks(rule) {
            return Err(crate::idn::COMBINING_MARK_ERROR);
        }
        if !rule.is_ascii() {
            return Err("国际化域名无法转为 Punycode（单段过长或含非法字符）");
        }
        return Err("写法不对");
    }
    let rule = rule.strip_prefix("domain:").unwrap_or(rule);
    if let Some(list) = rule.strip_prefix("geosite:") {
        if crate::geodata::available() {
            let (name, attribute) = match list.split_once('@') {
                Some((n, a)) => (n, Some(a)),
                None => (list, None),
            };
            if !crate::geodata::has_list(&name.to_ascii_lowercase()) {
                return Err("本机网站清单里没有这个名字");
            }
            if let Some(attribute) = attribute.filter(|a| !a.starts_with('!')) {
                if crate::geodata::rule_count(&name.to_ascii_lowercase(), Some(&attribute.to_ascii_lowercase())) == 0 {
                    return Err("本机网站清单里没有这个属性");
                }
            }
        }
    }
    if rule.starts_with("regexp:") {
        return Ok(rule.to_string());
    }
    let normalized = crate::idn::normalize_dots(rule);
    Ok(normalized.to_lowercase())
}

/// The proxy type a link names, or why it cannot be one.
fn link_kind(link: &str) -> Result<&'static str, String> {
    let lower = link.to_ascii_lowercase();
    let kind = if lower.starts_with("socks5://") || lower.starts_with("socks5h://") || lower.starts_with("socks://") {
        "socks5"
    } else if lower.starts_with("http://") {
        "http"
    } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
        "hysteria2"
    } else if lower.starts_with("trojan://") {
        "trojan"
    } else if lower.starts_with("vless://") {
        "vless"
    } else if lower.starts_with("anytls://") {
        "anytls"
    } else if lower.starts_with("ss://") {
        "ss2022"
    } else if lower.starts_with("tuic://") {
        "tuic"
    } else if lower.starts_with("vmess://") {
        "vmess"
    } else {
        return Err("认不出代理类型，支持 socks5://、http://、hysteria2://、trojan://、vless://、anytls://、ss://、tuic://、vmess://".into());
    };
    for token in placeholders(link) {
        if !PLACEHOLDERS.iter().any(|(t, _)| *t == token) {
            return Err(format!("链接里有认不出的 {{{token}}}"));
        }
    }
    let sample = substitute_placeholders_for_check(link, kind);
    crate::split_proxy::link::parse(&sample)?;
    Ok(kind)
}

fn substitute_placeholders_for_check(link: &str, kind: &str) -> String {
    let ss_pw = if kind == "ss2022" && link.to_ascii_lowercase().contains("aes-128-gcm") {
        "AAAAAAAAAAAAAAAAAAAAAA=="
    } else if kind == "ss2022" {
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    } else {
        "secret"
    };
    let mut out = link.to_string();
    for (token, sample) in [
        ("{host}", "placeholder.example"),
        ("{username}", "user"),
        ("{password}", ss_pw),
        ("{uuid}", "11111111-2222-3333-4444-555555555555"),
        ("{obfs_password}", "obfs-secret"),
        ("{sni}", "sni.example"),
        ("{pin}", "0000000000000000000000000000000000000000000000000000000000000000"),
        ("{ech}", "ech.example"),
        ("{pbk}", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        ("{sid}", "01020304"),
        ("{ws_host}", "ws.example"),
        ("{ws_path}", "/ws"),
    ] {
        out = out.replace(token, sample);
    }
    out
}

fn placeholders(link: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = link;
    while let Some(open) = rest.find('{') {
        let Some(close) = rest[open..].find('}') else { break };
        out.push(rest[open + 1..open + close].to_string());
        rest = &rest[open + close + 1..];
    }
    out
}

/// The link with its placeholders in words, as the input box's hint.
pub(super) fn link_hint(link: &str) -> String {
    let mut hint = link.to_string();
    for (token, word) in PLACEHOLDERS {
        hint = hint.replace(&format!("{{{token}}}"), word);
    }
    hint
}
