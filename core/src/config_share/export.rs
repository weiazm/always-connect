use super::{EgressGroup, Local, LocalProxy, Site, FORMAT, GENERAL_KEYS, KIND};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Default, Debug)]
#[serde(default)]
pub struct ExportRequest {
    pub local: Local,
    pub direct: bool,
    /// Ids of the proxies to export, any order (the file keeps the App's order).
    pub proxies: Vec<String>,
    /// Ids of the exit protection rules to export.
    pub egress: Vec<u32>,
    pub cisco: bool,
    pub general: bool,
    /// The 「连接」 page's DNS and company DNS rules.
    pub tunnel_dns: bool,
    /// Proxy links with address, account and password.
    pub full_links: bool,
    pub app_version: String,
    /// "YYYY-MM-DD".
    pub date: String,
}

#[derive(Serialize, Debug, PartialEq)]
pub struct ExportResult {
    pub text: String,
    /// Proxies whose link still has placeholders for the reader to replace.
    pub to_fill: usize,
    pub contains_secrets: bool,
    /// Proxies renamed because their name gave away a hidden address or account.
    pub renamed: Vec<String>,
}

pub fn export(req: &ExportRequest) -> ExportResult {
    let local = &req.local;
    let proxies: Vec<&LocalProxy> = local.proxies.iter().filter(|p| req.proxies.contains(&p.id)).collect();
    let egress: Vec<&EgressGroup> = local.egress.iter().filter(|g| req.egress.contains(&g.id)).collect();
    let links: Vec<String> = proxies.iter().map(|p| proxy_link(p, req.full_links)).collect();
    let tunnel = local.tunnel_dns.as_ref().filter(|_| req.tunnel_dns);
    let includes_dns = tunnel.is_some() || proxies.iter().any(|p| p.dns.is_some()) || egress.iter().any(|g| g.dns.is_some());
    let to_fill = links.iter().filter(|l| l.contains('{')).count();
    let contains_secrets = req.full_links
        && proxies.iter().zip(&links).any(|(p, link)| {
            !link.contains('{')
                && (p.password.as_deref().is_some_and(|s| !s.is_empty())
                    || p.obfs_password.as_deref().is_some_and(|s| !s.is_empty())
                    || p.uuid.as_deref().is_some_and(|s| !s.is_empty())
                    || p.ws_path.as_deref().is_some_and(|s| s.contains('?')))
        });

    let mut t = String::new();
    t.push_str("# AlwaysConnect 分享配置。导入：设置 → 通用 → 导入…（先列出会加什么，确认后才写入）。\n");
    if contains_secrets {
        t.push_str("# 本文件含代理的完整链接（地址、账号和密码），只发给信任的人。\n");
    } else if to_fill > 0 {
        t.push_str("# 代理链接里的 {host}、{password} 这类是分享者没导出的部分，导入时粘贴你自己的完整链接即可。\n");
    }
    if includes_dns { t.push_str("# 文件包含自定义 DNS 地址。\n"); }
    t.push_str("# 导入只加不删；没填链接的代理先停用，出口保护先暂停。\n\n");

    t.push_str("[file]\n");
    t.push_str(&format!("kind = {}\n", q(KIND)));
    let format = if includes_dns { FORMAT } else { 1 };
    t.push_str(&format!("format = {format}\n"));
    t.push_str(&format!("app_version = {}\n", q(&req.app_version)));
    t.push_str(&format!("exported = {}\n", q(&req.date)));
    t.push_str(&format!("contains_secrets = {contains_secrets}\n"));

    if req.general {
        let g = local.general;
        t.push_str("\n# 通用开关：导入时默认保持你本机的值，打开才改\n[general]\n");
        for key in GENERAL_KEYS {
            t.push_str(&format!("{key} = {}\n", g.get(key)));
        }
    }

    if req.cisco {
        let c = &local.cisco;
        t.push_str("\n# Cisco 服务器：cisco_entry 是 Cisco Secure Client 里的条目名，本机找不到时用 address\n[cisco]\n");
        if !c.group.is_empty() {
            t.push_str(&format!("group = {}\n", q(&c.group)));
        }
        if let Some(selected) = c.servers.iter().find(|s| s.target() == c.selected) {
            t.push_str(&format!("selected = {}\n", q(&selected.name)));
        }
        for s in &c.servers {
            t.push_str("\n[[cisco.server]]\n");
            t.push_str(&format!("name = {}\n", q(&s.name)));
            if let Some(entry) = s.cisco_name.as_deref().filter(|e| !e.is_empty()) {
                t.push_str(&format!("cisco_entry = {}\n", q(entry)));
            }
            if !s.address.is_empty() {
                t.push_str(&format!("address = {}\n", q(&s.address)));
            }
        }
    }

    if let Some(tunnel) = tunnel {
        t.push_str("\n# Cisco 的 DNS（设置 → 连接）：rules 匹配的网站使用隧道 DNS\n[tunnel_dns]\n");
        write_dns(&mut t, Some(&tunnel.dns));
        t.push_str(&format!("rules = {}\n", array(&tunnel.rules)));
    }

    if req.direct {
        let (plain, groups): (Vec<&Site>, Vec<&Site>) =
            local.direct_sites.iter().partition(|s| s.domains.len() == 1 && s.domains[0] == s.name);
        let rules: Vec<String> = plain.iter().map(|s| s.name.clone()).collect();
        t.push_str("\n# 分流直连：rules 命中的网站不走 Cisco；exceptions 是例外，命中的照常走 Cisco。\n");
        t.push_str("# 三类名单的规则写法都和 App 里的规则框相同。\n[split.direct]\n");
        t.push_str(&format!("rules = {}\n", array(&rules)));
        t.push_str(&format!("exceptions = {}\n", array(&local.direct_exceptions)));
        for g in groups {
            t.push_str("\n[[split.direct.group]]\n");
            t.push_str(&format!("name = {}\n", q(&g.name)));
            t.push_str(&format!("rules = {}\n", array(&g.domains)));
        }
    }

    let mut renamed = Vec::new();
    if !proxies.is_empty() {
        t.push_str("\n# 分流代理：按先后顺序匹配；exceptions 命中的跳过这个代理，继续往后匹配；\n# fallback 是这个代理连不上时改用的代理（按名字），cisco = true 表示该 TCP 代理直连不通时经 Cisco 连服务器\n");
        let names: Vec<String> = proxies.iter().enumerate().map(|(i, p)| {
            let name = p.name.trim().to_string();
            if name.is_empty() || (!req.full_links && name_reveals(&name, p)) { format!("代理 {}", i + 1) } else { name }
        }).collect();
        for (i, (p, link)) in proxies.iter().zip(&links).enumerate() {
            let name = names[i].clone();
            if name != p.name.trim() && !p.name.trim().is_empty() {
                renamed.push(p.name.trim().to_string());
            }
            if i > 0 {
                t.push('\n');
            }
            t.push_str("[[proxy]]\n");
            t.push_str(&format!("name = {}\n", q(&name)));
            t.push_str(&format!("link = {}\n", q(link)));
            t.push_str(&format!("rules = {}\n", array(&p.sites)));
            t.push_str(&format!("exceptions = {}\n", array(&p.exceptions)));
            let backup = p.fallback_id.as_deref()
                .and_then(|id| proxies.iter().position(|other| other.id == id && other.id != p.id));
            if let Some(j) = backup {
                t.push_str(&format!("fallback = {}\n", q(&names[j])));
            }
            if !matches!(p.kind.as_str(), "hysteria2" | "tuic") && p.via_cisco == Some(true) {
                t.push_str("cisco = true\n");
            }
            write_dns(&mut t, p.dns.as_ref());
        }
    }

    if !egress.is_empty() {
        t.push_str("\n# 出口保护：rules 里的网站只允许从 countries 出去；exceptions 命中的不受这条保护\n");
        for (i, g) in egress.iter().enumerate() {
            if i > 0 {
                t.push('\n');
            }
            t.push_str("[[egress.rule]]\n");
            t.push_str(&format!("name = {}\n", q(&g.name)));
            t.push_str(&format!("rules = {}\n", array(&g.sites)));
            t.push_str(&format!("exceptions = {}\n", array(&g.exceptions)));
            t.push_str(&format!("countries = {}\n", array(&g.expect)));
            t.push_str(&format!(
                "when_unverified = {}   # allow 放行 / when_wrong 有异常就拦 / block 一律拦\n",
                q(unverified_to_file(&g.unverified))
            ));
            write_dns(&mut t, g.dns.as_ref());
        }
    }

    ExportResult { text: t, to_fill, contains_secrets, renamed }
}

fn write_dns(text: &mut String, config: Option<&crate::rule_dns::Config>) {
    use crate::rule_dns::Fallback;
    let Some(dns) = config else { return };
    let backup = dns.backup.as_ref().map_or(String::new(), |backup| format!(", backup = {}", q(backup)));
    let fallback = match &dns.fallback {
        None => String::new(),
        Some(Fallback::RouteDefault) => r#", fallback = { target = "routeDefault" }"#.to_owned(),
        Some(Fallback::Tunnel) => r#", fallback = { target = "tunnel" }"#.to_owned(),
        Some(Fallback::Custom { server }) => format!(r#", fallback = {{ target = "custom", server = {} }}"#, q(server)),
    };
    text.push_str(&format!("dns = {{ primary = {}{backup}, doh = {}{fallback} }}\n", q(&dns.primary), dns.doh));
}

/// A proxy as one standard link; without `full`, the address, account and
/// everything that names the server are `{…}` placeholders.
pub fn proxy_link(p: &LocalProxy, full: bool) -> String {
    let some = |v: &Option<String>| v.as_deref().filter(|s| !s.is_empty()).map(str::to_string);
    if p.kind == "hysteria2" {
        let ports = some(&p.ports).unwrap_or_else(|| if p.port > 0 { p.port.to_string() } else { "443".into() });
        let auth = if full {
            some(&p.password).map(|a| format!("{}@", enc(&a))).unwrap_or_default()
        } else {
            "{password}@".to_string()
        };
        let host = if full { p.host.clone() } else { "{host}".into() };
        let mut params = Vec::new();
        if let Some(sni) = some(&p.sni) {
            params.push(format!("sni={}", if full { enc(&sni) } else { "{sni}".into() }));
        }
        if let Some(pin) = some(&p.pin_sha256) {
            params.push(format!("pinSHA256={}", if full { enc(&pin) } else { "{pin}".into() }));
        }
        if let Some(obfs) = some(&p.obfs) {
            params.push(format!("obfs={}", enc(&obfs)));
            if full {
                if let Some(pw) = some(&p.obfs_password) {
                    params.push(format!("obfs-password={}", enc(&pw)));
                }
            } else {
                params.push("obfs-password={obfs_password}".into());
            }
        }
        if let Some(ech) = some(&p.ech) {
            params.push(format!("ech={}", if full { enc(&ech) } else { "{ech}".into() }));
        }
        if let Some(u) = p.up_mbps {
            params.push(format!("upmbps={u}"));
        }
        if let Some(d) = p.down_mbps {
            params.push(format!("downmbps={d}"));
        }
        if let Some(h) = p.hop_seconds {
            params.push(format!("hop={h}"));
        }
        let query = if params.is_empty() { String::new() } else { format!("/?{}", params.join("&")) };
        return format!("hysteria2://{auth}{host}:{ports}{query}");
    }
    if p.kind == "trojan" {
        let auth = if full {
            some(&p.password).map(|a| format!("{}@", enc(&a))).unwrap_or_default()
        } else {
            "{password}@".to_string()
        };
        let host = if full { p.host.clone() } else { "{host}".into() };
        let port = if p.port > 0 { p.port } else { 443 };
        let mut params = Vec::new();
        if let Some(sni) = some(&p.sni) {
            params.push(format!("sni={}", if full { enc(&sni) } else { "{sni}".into() }));
        }
        if let Some(pin) = some(&p.pin_sha256) {
            params.push(format!("pinSHA256={}", if full { enc(&pin) } else { "{pin}".into() }));
        }
        let query = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
        return format!("trojan://{auth}{host}:{port}{query}");
    }
    if p.kind == "vless" {
        let auth = if full {
            some(&p.uuid).map(|u| format!("{}@", enc(&u))).unwrap_or_default()
        } else {
            "{uuid}@".to_string()
        };
        let host = if full { p.host.clone() } else { "{host}".into() };
        let port = if p.port > 0 { p.port } else { 443 };
        let mut params = vec!["security=reality".to_string()];
        if let Some(pbk) = some(&p.public_key) {
            params.push(format!("pbk={}", if full { enc(&pbk) } else { "{pbk}".into() }));
        }
        if let Some(sni) = some(&p.sni) {
            params.push(format!("sni={}", if full { enc(&sni) } else { "{sni}".into() }));
        }
        if let Some(fp) = some(&p.fingerprint) {
            params.push(format!("fp={}", enc(&fp)));
        }
        if let Some(sid) = some(&p.short_id) {
            params.push(format!("sid={}", if full { enc(&sid) } else { "{sid}".into() }));
        }
        if let Some(flow) = some(&p.flow) {
            params.push(format!("flow={}", enc(&flow)));
        }
        return format!("vless://{auth}{host}:{port}?{}", params.join("&"));
    }
    if p.kind == "anytls" {
        let auth = if full {
            some(&p.password).map(|a| format!("{}@", enc(&a))).unwrap_or_default()
        } else {
            "{password}@".to_string()
        };
        let host = if full { p.host.clone() } else { "{host}".into() };
        let port = if p.port > 0 { p.port } else { 443 };
        let mut params = Vec::new();
        if let Some(sni) = some(&p.sni) {
            params.push(format!("sni={}", if full { enc(&sni) } else { "{sni}".into() }));
        }
        if let Some(pin) = some(&p.pin_sha256) {
            params.push(format!("pinSHA256={}", if full { enc(&pin) } else { "{pin}".into() }));
        }
        let query = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
        return format!("anytls://{auth}{host}:{port}{query}");
    }
    if p.kind == "ss2022" {
        let method = some(&p.method).unwrap_or_else(|| "2022-blake3-aes-128-gcm".into());
        let auth = if full {
            match some(&p.password) {
                Some(pw) => format!("{}:{}@", enc(&method), enc(&pw)),
                None => format!("{}@", enc(&method)),
            }
        } else {
            format!("{}:{{password}}@", enc(&method))
        };
        let host = if full { p.host.clone() } else { "{host}".into() };
        let port = if p.port > 0 { p.port } else { 8388 };
        return format!("ss://{auth}{host}:{port}");
    }
    if p.kind == "tuic" {
        let auth = if full {
            match (some(&p.uuid), some(&p.password)) {
                (Some(u), Some(pw)) => format!("{}:{}@", enc(&u), enc(&pw)),
                (Some(u), None) => format!("{}@", enc(&u)),
                _ => String::new(),
            }
        } else {
            "{uuid}:{password}@".to_string()
        };
        let host = if full { p.host.clone() } else { "{host}".into() };
        let port = if p.port > 0 { p.port } else { 443 };
        let mut params = Vec::new();
        if let Some(sni) = some(&p.sni) {
            params.push(format!("sni={}", if full { enc(&sni) } else { "{sni}".into() }));
        }
        if let Some(cc) = some(&p.congestion_control) {
            params.push(format!("congestion_control={}", enc(&cc)));
        }
        if let Some(alpn) = some(&p.alpn) {
            params.push(format!("alpn={}", enc(&alpn)));
        }
        if let Some(mode) = some(&p.udp_relay_mode) {
            params.push(format!("udp_relay_mode={}", enc(&mode)));
        }
        if let Some(pin) = some(&p.pin_sha256) {
            params.push(format!("pinSHA256={}", if full { enc(&pin) } else { "{pin}".into() }));
        }
        let query = if params.is_empty() { String::new() } else { format!("?{}", params.join("&")) };
        return format!("tuic://{auth}{host}:{port}{query}");
    }
    if p.kind == "vmess" {
        let port = u16::try_from(p.port).ok().filter(|&n| n > 0).unwrap_or(2053);
        let tls = p.vmess_tls.unwrap_or(false);
        let scy = some(&p.vmess_security).unwrap_or_else(|| "auto".into());
        let ws_host = some(&p.ws_host);
        let raw_ws_path = some(&p.ws_path);
        let missing_secret_path = p.ws_path_secret && raw_ws_path.is_none();
        let ws_path = raw_ws_path.unwrap_or_else(|| "/".into());
        let sni = some(&p.sni);
        let pin = some(&p.pin_sha256);
        if full && !missing_secret_path {
            if let Some(uuid) = some(&p.uuid) {
                return crate::split_proxy::uri::vmess::encode_full_uri(
                    &p.name,
                    &p.host,
                    port,
                    &uuid,
                    &scy,
                    ws_host.as_deref(),
                    &ws_path,
                    tls,
                    sni.as_deref(),
                    pin.as_deref(),
                );
            }
        }
        let mut params = vec!["net=ws".to_string(), format!("scy={}", enc(&scy))];
        if ws_host.is_some() {
            params.push("host={ws_host}".into());
        }
        if p.ws_path_secret || ws_path.contains('?') {
            params.push("path={ws_path}".into());
        } else if ws_path != "/" {
            params.push(format!("path={}", enc(&ws_path)));
        }
        if tls {
            params.push("tls=1".into());
            if sni.is_some() { params.push("sni={sni}".into()); }
            if pin.is_some() { params.push("pinSHA256={pin}".into()); }
        }
        return format!("vmess://{{uuid}}@{{host}}:{port}?{}", params.join("&"));
    }
    let scheme = if p.kind == "http" { "http" } else { "socks5" };
    let login = match some(&p.username) {
        None => String::new(),
        Some(_) if !full => "{username}:{password}@".into(),
        Some(user) => match some(&p.password) {
            Some(pw) => format!("{}:{}@", enc(&user), enc(&pw)),
            None => format!("{}@", enc(&user)),
        },
    };
    let host = if !full {
        "{host}".to_string()
    } else if p.host.contains(':') {
        format!("[{}]", p.host)
    } else {
        p.host.clone()
    };
    format!("{scheme}://{login}{host}:{}", p.port)
}

/// The name would give away what the placeholders hide.
fn name_reveals(name: &str, p: &LocalProxy) -> bool {
    let lower = name.to_lowercase();
    let hits = |v: &str| v.chars().count() >= 3 && lower.contains(&v.to_lowercase());
    hits(&p.host)
        || p.username.as_deref().is_some_and(hits)
        || p.sni.as_deref().is_some_and(hits)
        || p.ws_host.as_deref().is_some_and(hits)
}

/// RFC 3986 unreserved characters stay; everything else is %XX.
fn enc(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A TOML basic string.
pub(super) fn q(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Short lists on one line, longer ones one item per line.
fn array(items: &[String]) -> String {
    if items.is_empty() {
        return "[]".into();
    }
    let quoted: Vec<String> = items.iter().map(|s| q(s)).collect();
    let inline = format!("[{}]", quoted.join(", "));
    if items.len() <= 3 && inline.chars().count() <= 72 {
        return inline;
    }
    let mut out = String::from("[\n");
    for item in quoted {
        out.push_str("  ");
        out.push_str(&item);
        out.push_str(",\n");
    }
    out.push(']');
    out
}

fn unverified_to_file(raw: &str) -> &'static str {
    match raw {
        "allow" => "allow",
        "block" => "block",
        _ => "when_wrong",
    }
}
