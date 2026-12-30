use super::export::q;
use super::merge::free_name;
use super::schema::{parse_with_policy, MAX_BYTES};
use super::*;

#[test]
fn strict_share_preview_rejects_unknown_fields_before_returning_any_config() {
    let header = "[file]\nkind = \"alwaysconnect-share\"\nformat = 2\n";
    for section in [
        "[general]\nauto_lan = false\nunknown = true\n",
        "[split.direct]\nrules = [\"full:example.com\"]\nunknown = true\n",
        "[tunnel_dns]\ndns = { primary = \"192.0.2.53\", fallback = { target = \"tunnel\", unknown = true } }\n",
        "[[proxy]]\nname = \"示例\"\nlink = \"socks5://192.0.2.53:1080\"\nunknown = true\n",
    ] {
        let text = format!("{header}{section}");
        assert!(parse(&text).is_ok());
        let result = preview(&PreviewRequest {
            text, reject_unknown_fields: true, ..Default::default()
        });
        assert!(!result.ok);
        assert!(result.error.unwrap().contains("「unknown」"));
        assert!(result.general.is_empty() && result.direct.is_none() && result.proxies.is_empty());
    }
    let sample = include_str!("../../../docs/examples/share-sample.toml");
    assert!(parse_with_policy(sample, true).is_ok());
    let malformed = format!("{header}[general]\nauto_lan = false\n[proxy]\nunknown = true\n");
    assert!(parse(&malformed).is_ok());
    assert!(parse_with_policy(&malformed, true).unwrap_err().contains("proxy"));
    let legacy = r#"{"enabled":true,"groups":[{"id":1,"name":"Example","sites":["example.com"],
                     "expect":["US"],"dns":{"primary":"192.0.2.53","doh":false}}]}"#;
    assert!(parse_with_policy(legacy, true).is_ok());
    assert!(parse_with_policy(&legacy.replace("\"doh\"", "\"unknown\""), true)
        .unwrap_err().contains("groups.dns"));
}

fn socks() -> LocalProxy {
    LocalProxy {
        id: "p1".into(),
        name: "示例 SOCKS5".into(),
        kind: "socks5".into(),
        host: "198.51.100.9".into(),
        port: 1080,
        username: Some("alice".into()),
        password: Some("p@ss word".into()),
        sites: vec!["geosite:example-media".into(), "full:api.example.net".into()],
        ..Default::default()
    }
}

fn hysteria() -> LocalProxy {
    LocalProxy {
        id: "p2".into(),
        name: "示例 Hysteria2".into(),
        kind: "hysteria2".into(),
        host: "proxy.example.net".into(),
        port: 443,
        password: Some("s3cret/+".into()),
        ports: Some("443,20000-30000".into()),
        sni: Some("proxy.example.net".into()),
        obfs: Some("salamander".into()),
        obfs_password: Some("ob fs".into()),
        up_mbps: Some(50),
        down_mbps: Some(200),
        hop_seconds: Some(30),
        sites: vec!["198.51.100.0/24".into()],
        exceptions: vec!["full:static.example.org".into()],
        ..Default::default()
    }
}

fn local() -> Local {
    Local {
        direct_sites: vec![
            Site { name: "example.com".into(), domains: vec!["example.com".into()] },
            Site { name: "203.0.113.0/24".into(), domains: vec!["203.0.113.0/24".into()] },
            Site { name: "示例分组".into(), domains: vec!["a.example.net".into(), "b.example.net".into()] },
        ],
        direct_exceptions: vec!["full:login.example.com".into()],
        proxies: vec![socks(), hysteria()],
        egress: vec![EgressGroup {
            id: 7,
            name: "示例：只从美国出口".into(),
            enabled: true,
            sites: vec!["shop.example.com".into()],
            exceptions: vec!["full:cdn.shop.example.com".into()],
            expect: vec!["US".into()],
            unverified: "whenWrong".into(),
            dns: None,
        }],
        cisco: Cisco {
            servers: vec![
                Server { id: Some("1".into()), name: "VPN-A".into(), address: "vpn-a.example.com".into(), cisco_name: Some("VPN-A".into()) },
                Server { id: Some("2".into()), name: "VPN-B".into(), address: "vpn-b.example.com".into(), cisco_name: None },
            ],
            selected: "VPN-A".into(),
            group: "Staff".into(),
        },
        general: General {
            drop_protection: true,
            auto_lan: true,
            auto_connect_on_launch: true,
            approval_card: true,
            site_lists_auto_update: true,
        },
        tunnel_dns: None,
    }
}

fn everything(full: bool) -> ExportRequest {
    ExportRequest {
        local: local(),
        direct: true,
        proxies: vec!["p1".into(), "p2".into()],
        egress: vec![7],
        cisco: true,
        general: true,
        tunnel_dns: false,
        full_links: full,
        app_version: "0.6.0".into(),
        date: "2026-11-28".into(),
    }
}

#[test]
fn hidden_links_carry_placeholders_and_no_secret() {
    let r = export(&everything(false));
    assert!(r.text.contains("link = \"socks5://{username}:{password}@{host}:1080\""), "{}", r.text);
    assert!(r.text.contains(
        "link = \"hysteria2://{password}@{host}:443,20000-30000/?sni={sni}&obfs=salamander&obfs-password={obfs_password}&upmbps=50&downmbps=200&hop=30\""
    ));
    for secret in ["198.51.100.9", "alice", "p@ss", "s3cret", "ob fs", "ob%20fs", "proxy.example.net\"\n"] {
        assert!(!r.text.contains(secret), "{secret} leaked:\n{}", r.text);
    }
    assert_eq!(r.to_fill, 2);
    assert!(!r.contains_secrets);
    assert!(r.text.contains("contains_secrets = false"));
}

#[test]
fn share_keeps_dns_options_with_each_selected_rule() {
    let mut request = everything(false);
    let dns = crate::rule_dns::Config { primary: "https://dns.example.com/dns-query".into(),
        backup: None, doh: true, fallback: Some(crate::rule_dns::Fallback::Custom {
            server: "https://backup.example.com/dns-query".into(),
        }) };
    request.local.proxies[0].dns = Some(dns.clone());
    request.local.egress[0].dns = Some(dns.clone());
    let exported = export(&request);
    assert!(exported.text.contains("format = 2"));
    assert!(!exported.contains_secrets);
    let parsed = parse(&exported.text).unwrap();
    assert_eq!(parsed.proxies[0].dns.as_ref(), Some(&dns));
    assert_eq!(parsed.egress[0].dns.as_ref(), Some(&dns));
    assert!(parsed.proxies[1].dns.is_none());
}

fn tunnel(primary: &str, rules: &[&str]) -> crate::rule_dns::TunnelConfig {
    crate::rule_dns::TunnelConfig {
        dns: crate::rule_dns::Config { primary: primary.into(), backup: Some("192.0.2.54".into()), doh: false,
            fallback: Some(crate::rule_dns::Fallback::Tunnel) },
        rules: rules.iter().map(|rule| rule.to_string()).collect(),
    }
}

#[test]
fn tunnel_dns_and_rules_travel_only_when_ticked() {
    let mut request = everything(false);
    request.local.tunnel_dns = Some(tunnel("192.0.2.53", &["internal.example.com",
        "full:one.example", "keyword:intranet", r"regexp:^svc[0-9]{2}\.example$"]));
    assert!(!export(&request).text.contains("[tunnel_dns]"), "not ticked, not written");
    request.tunnel_dns = true;
    let text = export(&request).text;
    assert!(text.contains("[tunnel_dns]") && text.contains("format = 2"));
    assert!(text.contains("rules = [") && !text.contains("company_domains"));
    let parsed = parse(&text).unwrap();
    assert_eq!(parsed.tunnel_dns, request.local.tunnel_dns);
    assert!(parsed.skipped.is_empty(), "{:?}", parsed.skipped);
}

#[test]
fn tunnel_dns_import_fills_or_replaces_and_keeps_local_rules() {
    let mut from = everything(false);
    from.tunnel_dns = true;
    from.local.tunnel_dns = Some(tunnel("192.0.2.53", &["internal.example.com", "corp.example"]));
    let text = export(&from).text;

    // This Mac uses 隧道 DNS: the file's is taken as is.
    let mut here = local();
    here.tunnel_dns = None;
    let p = preview(&PreviewRequest { text: text.clone(), local: here.clone(), ..Default::default() });
    let t = p.tunnel_dns.unwrap();
    assert!(!t.replaces && !t.same && t.local.is_none());
    assert!(t.dns.contains("192.0.2.53") && t.dns.contains("备用 192.0.2.54") && t.dns.contains("隧道 DNS"));
    let a = apply(&ApplyRequest { text: text.clone(), local: here.clone(), tunnel_dns: true, ..Default::default() });
    assert_eq!(a.tunnel_dns, from.local.tunnel_dns);
    let off = apply(&ApplyRequest { text: text.clone(), local: here.clone(), ..Default::default() });
    assert!(off.tunnel_dns.is_none(), "not ticked, nothing changes");

    // A different custom DNS here: replaced on request, rules merged.
    here.tunnel_dns = Some(tunnel("198.51.100.53", &["domain:CORP.example.", "lab.example"]));
    let p = preview(&PreviewRequest { text: text.clone(), local: here.clone(), ..Default::default() });
    let t = p.tunnel_dns.unwrap();
    assert!(t.replaces && t.local.as_deref().unwrap().contains("198.51.100.53"));
    assert_eq!(t.rules.iter().map(|d| d.new).collect::<Vec<_>>(), vec![true, false]);
    let a = apply(&ApplyRequest { text: text.clone(), local: here.clone(), tunnel_dns: true, ..Default::default() });
    let got = a.tunnel_dns.unwrap();
    assert_eq!(got.dns.primary, "192.0.2.53");
    assert_eq!(got.rules, vec!["domain:CORP.example.", "lab.example", "internal.example.com"]);

    // Already the same: nothing to write.
    here.tunnel_dns = from.local.tunnel_dns.clone();
    let p = preview(&PreviewRequest { text: text.clone(), local: here.clone(), ..Default::default() });
    assert!(p.tunnel_dns.unwrap().same);
    assert!(apply(&ApplyRequest { text, local: here, tunnel_dns: true, ..Default::default() }).tunnel_dns.is_none());
}

#[test]
fn tunnel_dns_bad_parts_are_skipped_and_limits_hold() {
    let base = "[file]\nkind = \"alwaysconnect-share\"\nformat = 2\n[tunnel_dns]\n";
    let f = parse(&format!("{base}dns = {{ primary = \"not a server\", doh = false }}\n")).unwrap();
    assert!(f.tunnel_dns.is_none() && f.skipped.iter().any(|s| s.contains("Cisco 的 DNS")));
    let f = parse(&format!("{base}dns = {{ primary = \"192.0.2.53\", doh = false }}\ncompany_domains = [\"ok.example\", \".Internal.\", \"bad domain\", \"192.0.2.1\", 3]\n")).unwrap();
    assert_eq!(f.tunnel_dns.unwrap().rules, vec!["ok.example", "domain:internal"]);
    assert_eq!(f.skipped.len(), 3);
    let f = parse(&format!("{base}dns = {{ primary = \"192.0.2.53\" }}\nrules = [\"full:ok.example\", \"192.0.2.0/24\", \"geoip:cn\"]\ncompany_domains = [\"legacy.example\"]\n")).unwrap();
    assert_eq!(f.tunnel_dns.unwrap().rules, vec!["full:ok.example"]);
    assert_eq!(f.skipped.len(), 2);
    let many: Vec<String> = (0..=crate::rule_dns::MAX_COMPANY_RULES).map(|i| format!("\"s{i}.example\"")).collect();
    assert!(parse(&format!("{base}dns = {{ primary = \"192.0.2.53\", doh = false }}\nrules = [{}]\n", many.join(", "))).is_err());
}

#[test]
fn preview_shows_each_rule_dns_in_words() {
    let mut request = everything(false);
    let dns = crate::rule_dns::Config { primary: "https://dns.example.com/dns-query".into(), backup: None, doh: true,
        fallback: Some(crate::rule_dns::Fallback::RouteDefault) };
    request.local.proxies[0].dns = Some(dns.clone());
    request.local.egress[0].dns = Some(dns);
    let p = preview(&PreviewRequest { text: export(&request).text, reject_unknown_fields: true, ..Default::default() });
    assert_eq!(p.proxies[0].dns.as_deref(), Some("DoH https://dns.example.com/dns-query；查不到时回落线路默认"));
    assert!(p.proxies[1].dns.is_none());
    assert!(p.egress[0].dns.as_deref().unwrap().starts_with("DoH "));
}

#[test]
fn full_links_parse_back_to_the_same_proxy() {
    let r = export(&everything(true));
    assert!(r.contains_secrets);
    assert!(r.text.starts_with("# AlwaysConnect 分享配置。"));
    assert!(r.text.contains("本文件含代理的完整链接"));
    let f = parse(&r.text).unwrap();
    let hy = &f.proxies[1].link;
    let u = crate::split_proxy::uri::hysteria2::parse_uri(hy).unwrap();
    assert_eq!(u.host, "proxy.example.net");
    assert_eq!(u.ports, "443,20000-30000");
    assert_eq!(u.auth.as_deref(), Some("s3cret/+"));
    assert_eq!(u.obfs_password.as_deref(), Some("ob fs"));
    assert_eq!(u.sni.as_deref(), Some("proxy.example.net"));
    assert_eq!((u.up_mbps, u.down_mbps, u.hop_secs), (Some(50), Some(200), Some(30)));
    assert_eq!(f.proxies[0].link, "socks5://alice:p%40ss%20word@198.51.100.9:1080");
}

#[test]
fn export_round_trips_through_parse() {
    let r = export(&everything(false));
    let f = parse(&r.text).unwrap();
    assert!(f.skipped.is_empty(), "{:?}", f.skipped);
    let d = f.direct.unwrap();
    assert_eq!(d.rules, vec!["example.com", "203.0.113.0/24"]);
    assert_eq!(d.exceptions, vec!["full:login.example.com"]);
    assert_eq!(d.groups, vec![("示例分组".to_string(), vec!["a.example.net".to_string(), "b.example.net".to_string()])]);
    assert_eq!(f.proxies.len(), 2);
    assert_eq!(f.proxies[1].exceptions, vec!["full:static.example.org"]);
    assert_eq!(f.proxies[0].exceptions, Vec::<String>::new());
    assert_eq!(f.egress[0].countries, vec!["US"]);
    assert_eq!(f.egress[0].unverified, "whenWrong");
    let c = f.cisco.unwrap();
    assert_eq!(c.group.as_deref(), Some("Staff"));
    assert_eq!(c.selected.as_deref(), Some("VPN-A"));
    assert_eq!(c.servers[0].cisco_entry.as_deref(), Some("VPN-A"));
    assert_eq!(f.general.unwrap().values.len(), 5);
    // Every list keeps its exceptions line, even when empty.
    assert!(r.text.matches("exceptions = ").count() >= 4);
}

#[test]
fn only_selected_parts_are_written() {
    let mut req = everything(false);
    req.direct = false;
    req.cisco = false;
    req.general = false;
    req.proxies.clear();
    let r = export(&req);
    assert!(!r.text.contains("[split.direct]") && !r.text.contains("[cisco]") && !r.text.contains("[general]"));
    assert!(!r.text.contains("[[proxy]]"));
    assert!(r.text.contains("[[egress.rule]]"));
    assert!(!r.text.contains("{host}"));
}

#[test]
fn a_name_that_gives_the_server_away_is_replaced() {
    let mut req = everything(false);
    req.local.proxies[0].name = "家里 198.51.100.9".into();
    let r = export(&req);
    assert_eq!(r.renamed, vec!["家里 198.51.100.9"]);
    assert!(r.text.contains("name = \"代理 1\""));
    assert!(!r.text.contains("198.51.100.9"));
    req.full_links = true;
    assert!(export(&req).renamed.is_empty());
}

#[test]
fn strings_are_escaped() {
    assert_eq!(q("a\"b\\c\nd\u{1}"), "\"a\\\"b\\\\c\\nd\\u0001\"");
    let mut req = everything(false);
    req.local.proxies[0].name = "引号\"和\\反斜杠".into();
    let f = parse(&export(&req).text).unwrap();
    assert_eq!(f.proxies[0].name, "引号\"和\\反斜杠");
}

#[test]
fn the_sample_file_reads() {
    let text = include_str!("../../../docs/examples/share-sample.toml");
    let f = parse(text).unwrap();
    assert!(f.skipped.is_empty(), "{:?}", f.skipped);
    assert_eq!(f.direct.as_ref().unwrap().rules.len(), 5);
    assert_eq!(f.proxies.len(), 2);
    assert_eq!(f.egress.len(), 1);
}

#[test]
fn whole_file_errors() {
    assert!(parse("not = [toml").unwrap_err().contains("读不出来"));
    assert!(parse("[file]\nkind = \"other\"\nformat = 1\n").unwrap_err().contains("不是"));
    assert!(parse("[file]\nkind = \"alwaysconnect-share\"\nformat = 3\n").unwrap_err().contains("更新"));
    assert!(parse(&"#".repeat(MAX_BYTES + 1)).unwrap_err().contains("太大"));
    let mut many = String::from("[file]\nkind = \"alwaysconnect-share\"\nformat = 1\n");
    for i in 0..70 {
        many.push_str(&format!("[[proxy]]\nname = \"p{i}\"\nlink = \"socks5://{{host}}:1080\"\n"));
    }
    assert!(parse(&many).unwrap_err().contains("太多"));
    let deep = format!("[file]\nkind = \"alwaysconnect-share\"\nformat = 1\nx = {}{}\n", "[".repeat(5000), "]".repeat(5000));
    assert!(parse(&deep).is_err());
}

#[test]
fn bad_items_are_skipped_not_fatal() {
    let text = r#"
[file]
kind = "alwaysconnect-share"
format = 1
[future]
x = 1
[general]
auto_lan = "yes"
wifi = true
[split.direct]
rules = ["example.com", "{host}", "DOMAIN-SUFFIX,example.org", 5, "EXAMPLE.com"]
[[proxy]]
name = "a"
link = "wireguard://{host}"
[[proxy]]
name = "b"
link = "socks5://{abc}:1080"
[[proxy]]
name = "c"
link = "socks5://{host}:1080"
rules = ["full:x.example.com"]
[[egress.rule]]
name = "no country"
rules = ["example.com"]
countries = []
"#;
    let f = parse(text).unwrap();
    assert_eq!(f.direct.unwrap().rules, vec!["example.com"]);
    assert_eq!(f.proxies.len(), 1);
    assert_eq!(f.proxies[0].name, "c");
    assert!(f.egress.is_empty());
    let notes = f.skipped.join("\n");
    for part in ["[future]", "auto_lan", "wifi", "{host}", "DOMAIN-SUFFIX", "不是文字", "认不出代理类型", "{abc}", "国家"] {
        assert!(notes.contains(part), "missing {part} in\n{notes}");
    }
}

#[test]
fn preview_marks_what_is_already_here() {
    let text = include_str!("../../../docs/examples/share-sample.toml");
    let p = preview(&PreviewRequest { text: text.into(), local: local(), ..Default::default() });
    assert!(p.ok);
    let d = p.direct.unwrap();
    // example.com and 203.0.113.0/24 are already on this Mac.
    assert_eq!(d.added_rules, 3 + 0);
    assert_eq!(d.added_exceptions, 0);
    assert!(d.rules.iter().any(|i| i.text == "203.0.113.0/24" && !i.new));
    assert_eq!(p.proxies[0].import_name, "示例 SOCKS5（导入）");
    assert!(!p.proxies[0].complete);
    assert_eq!(p.proxies[0].hint, "socks5://用户名:密码@地址:1080");
    assert_eq!(p.egress[0].import_name, "示例：只从美国出口（导入）");
    let c = p.cisco.unwrap();
    assert_eq!(c.added, 0);
    assert!(c.group.is_none() && c.selected.is_none());
    assert!(p.general.is_empty());
}

#[test]
fn apply_only_adds() {
    let text = include_str!("../../../docs/examples/share-sample.toml");
    let mut here = local();
    here.cisco = Cisco::default();
    here.general.auto_lan = false;
    let a = apply(&ApplyRequest {
        text: text.into(),
        local: here.clone(),
        direct: true,
        egress: true,
        cisco: true,
        general: true,
        tunnel_dns: true,
        proxies: vec![1],
    });
    assert!(a.ok);
    let sites = a.direct_sites.unwrap();
    assert_eq!(&sites[..3], &here.direct_sites[..]);
    assert_eq!(a.added_rules, 3);
    assert!(sites.iter().any(|s| s.name == "keyword:examplecdn"));
    assert!(a.direct_exceptions.is_none());
    assert_eq!(a.proxies.len(), 1);
    assert_eq!(a.proxies[0].name, "示例 Hysteria2（导入）");
    assert_eq!(a.egress_groups.len(), 1);
    assert_eq!(a.egress_groups[0].id, 8);
    assert!(!a.egress_groups[0].enabled);
    let servers = a.cisco_servers.unwrap();
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0].cisco_name.as_deref(), Some("VPN-A"));
    assert_eq!(a.selected.as_deref(), Some("VPN-A"));
    assert_eq!(a.group.as_deref(), Some("Staff"));
    assert_eq!(a.general, vec![GeneralChange { key: "auto_lan".into(), local: false, file: true }]);
    let tunnel = a.tunnel_dns.unwrap();
    assert!(tunnel.dns.doh && tunnel.dns.fallback == Some(crate::rule_dns::Fallback::Tunnel));
    assert_eq!(tunnel.rules, vec!["internal.example.com", "full:docs.example.com"]);

    let none = apply(&ApplyRequest { text: text.into(), local: here, ..Default::default() });
    assert!(none.direct_sites.is_none() && none.egress_groups.is_empty() && none.cisco_servers.is_none());
    assert!(none.general.is_empty() && none.proxies.is_empty() && none.tunnel_dns.is_none());
}

#[test]
fn importing_twice_adds_nothing_new_to_the_lists() {
    let text = export(&everything(false)).text;
    let a = apply(&ApplyRequest { text, local: local(), direct: true, cisco: true, ..Default::default() });
    assert!(a.direct_sites.is_none() && a.direct_exceptions.is_none() && a.cisco_servers.is_none());
    assert_eq!(a.added_rules + a.added_exceptions + a.added_servers, 0);
}

#[test]
fn old_egress_backup_is_read() {
    let json = r#"{"enabled":true,"groups":[{"id":3,"name":"旧保护","enabled":true,"sites":["example.com","bad rule"],
        "expect":["us"],"unverified":"block"}]}"#;
    let f = parse(json).unwrap();
    assert!(f.legacy_egress);
    assert_eq!(f.egress.len(), 1);
    assert_eq!(f.egress[0].rules, vec!["example.com"]);
    assert_eq!(f.egress[0].countries, vec!["US"]);
    assert_eq!(f.egress[0].unverified, "block");
    assert_eq!(f.skipped.len(), 1);
    assert!(parse("{\"x\":1}").is_err());
}

#[test]
fn free_names_count_up() {
    let taken = vec!["a".to_string(), "a（导入）".to_string()];
    assert_eq!(free_name("b", &taken), "b");
    assert_eq!(free_name("A", &taken), "A（导入 2）");
}

#[test]
fn trojan_links_backups_and_the_cisco_switch_travel_together() {
    let mut from = local();
    let mut trojan = LocalProxy {
        id: "p3".into(), name: "示例 Trojan".into(), kind: "trojan".into(), host: "proxy.example.net".into(),
        port: 8443, password: Some("tr0jan pw".into()), sni: Some("cdn.example.net".into()),
        via_cisco: Some(true), ..Default::default()
    };
    trojan.sites.clear();
    from.proxies[1].fallback_id = Some("p3".into());
    from.proxies.push(trojan);
    let mut req = everything(false);
    req.local = from;
    req.proxies.push("p3".into());
    let hidden = export(&req);
    assert!(hidden.text.contains("link = \"trojan://{password}@{host}:8443?sni={sni}\""), "{}", hidden.text);
    assert!(hidden.text.contains("fallback = \"示例 Trojan\"") && hidden.text.contains("cisco = true"), "{}", hidden.text);
    assert!(!hidden.text.contains("tr0jan"));
    req.full_links = true;
    let full = export(&req);
    assert!(full.text.contains("link = \"trojan://tr0jan%20pw@proxy.example.net:8443?sni=cdn.example.net\""), "{}", full.text);
    // Imported into an empty Mac: the backup points at the imported Trojan.
    let here = Local { proxies: Vec::new(), ..local() };
    let a = apply(&ApplyRequest { text: full.text.clone(), local: here, proxies: vec![0, 1, 2], ..Default::default() });
    let names: Vec<_> = a.proxies.iter().map(|p| (p.kind.as_str(), p.fallback, p.via_cisco)).collect();
    assert_eq!(names, vec![("socks5", None, false), ("hysteria2", Some(2), false), ("trojan", None, true)]);
    // Without the backup in the import, no dangling reference.
    let here = Local { proxies: Vec::new(), ..local() };
    let a = apply(&ApplyRequest { text: full.text, local: here, proxies: vec![1], ..Default::default() });
    assert_eq!(a.proxies[0].fallback, None);
}

#[test]
fn five_new_protocols_redact_by_default_and_round_trip_full() {
    let mut local = Local::default();
    local.proxies = vec![
        LocalProxy {
            id: "v1".into(), name: "VLESS 节点".into(), kind: "vless".into(),
            host: "vless.example.net".into(), port: 8443,
            uuid: Some("11111111-2222-3333-4444-555555555555".into()),
            public_key: Some("c3ByaW5nLXB1YmxpYy1rZXktMzItYnl0ZXMtZXhhbXA".into()),
            short_id: Some("a1b2c3d4".into()), fingerprint: Some("chrome".into()),
            sni: Some("cdn.example.com".into()), flow: Some("xtls-rprx-vision".into()),
            via_cisco: Some(true),
            sites: vec!["vless.example".into()], ..Default::default()
        },
        LocalProxy {
            id: "a1".into(), name: "AnyTLS 节点".into(), kind: "anytls".into(),
            host: "any.example.net".into(), port: 9443,
            password: Some("any-s3cret".into()), sni: Some("any.example.net".into()),
            sites: vec!["any.example".into()], ..Default::default()
        },
        LocalProxy {
            id: "s1".into(), name: "SS2022 节点".into(), kind: "ss2022".into(),
            host: "ss.example.net".into(), port: 8388,
            method: Some("2022-blake3-aes-128-gcm".into()),
            password: Some("AAAAAAAAAAAAAAAAAAAAAA==".into()),
            sites: vec!["ss.example".into()], ..Default::default()
        },
        LocalProxy {
            id: "t1".into(), name: "TUIC 节点".into(), kind: "tuic".into(),
            host: "tuic.example.net".into(), port: 8443,
            uuid: Some("22222222-3333-4444-5555-666666666666".into()),
            password: Some("tuic-pass".into()), sni: Some("tuic.example.net".into()),
            congestion_control: Some("bbr".into()), alpn: Some("h3".into()),
            udp_relay_mode: Some("native".into()),
            sites: vec!["tuic.example".into()], ..Default::default()
        },
        LocalProxy {
            id: "m1".into(), name: "VMess 节点".into(), kind: "vmess".into(),
            host: "vmess.example.net".into(), port: 2053,
            uuid: Some("33333333-4444-5555-6666-777777777777".into()),
            vmess_security: Some("auto".into()),
            ws_host: Some("ws.example.net".into()),
            ws_path: Some("/ws?token=supersecret".into()),
            vmess_tls: Some(true), sni: Some("ws.example.net".into()),
            sites: vec!["vmess.example".into()], ..Default::default()
        },
    ];
    let ids: Vec<String> = local.proxies.iter().map(|p| p.id.clone()).collect();
    let redacted = export(&ExportRequest {
        local: local.clone(), proxies: ids.clone(), full_links: false,
        app_version: "0.7.22".into(), date: "2026-12-19".into(), ..Default::default()
    });
    assert!(!redacted.contains_secrets);
    assert_eq!(redacted.to_fill, 5);
    for secret in ["11111111-2222", "any-s3cret", "AAAAAAAAAAAAAAAAAAAAAA==", "tuic-pass", "supersecret", "vless.example.net", "ws.example.net"] {
        assert!(!redacted.text.contains(secret), "redacted export leaked {secret}:\n{}", redacted.text);
    }
    let parsed_redacted = parse(&redacted.text).unwrap();
    assert!(parsed_redacted.skipped.is_empty(), "{:?}", parsed_redacted.skipped);
    assert_eq!(
        parsed_redacted.proxies.iter().map(|p| p.kind.as_str()).collect::<Vec<_>>(),
        vec!["vless", "anytls", "ss2022", "tuic", "vmess"]
    );

    let full = export(&ExportRequest {
        local, proxies: ids, full_links: true,
        app_version: "0.7.22".into(), date: "2026-12-19".into(), ..Default::default()
    });
    assert!(full.contains_secrets);
    assert_eq!(full.to_fill, 0);
    let parsed_full = parse(&full.text).unwrap();
    assert_eq!(parsed_full.proxies.len(), 5);
    for p in &parsed_full.proxies {
        let parsed = crate::split_proxy::link::parse(&p.link).unwrap_or_else(|e| panic!("{}: {e}", p.link));
        assert_eq!(parsed.kind.as_str(), p.kind);
    }
}

#[test]
fn share_parse_rejects_malformed_duplicate_and_unsupported_links() {
    use crate::split_proxy::uri::base64_encode_std;
    let dup_vmess = format!(
        "vmess://{}",
        base64_encode_std(
            br#"{"v":"2","add":"vmess.example","port":"2053","id":"11111111-2222-3333-4444-555555555555","net":"ws","tls":"tls","tls":""}"#
        )
    );
    let toml = format!(
        r#"[file]
kind = "alwaysconnect-share"
format = 2

[[proxy]]
name = "dup-vmess"
link = "{dup_vmess}"
rules = ["a.example"]

[[proxy]]
name = "bad-vmess-tls"
link = "vmess://{{uuid}}@{{host}}:2053?tls=malformed&sni=ws.example.net"
rules = ["b.example"]

[[proxy]]
name = "trojan-alpn"
link = "trojan://{{password}}@{{host}}:443?alpn=h2"
rules = ["c.example"]

[[proxy]]
name = "trojan-fp"
link = "trojan://{{password}}@{{host}}:443?fp=madeUp"
rules = ["d.example"]

[[proxy]]
name = "trojan-alias"
link = "trojan://{{password}}@{{host}}:443?sni=a.example&peer=b.example"
rules = ["e.example"]

[[proxy]]
name = "valid-vmess"
link = "vmess://{{uuid}}@{{host}}:2053?net=ws&scy=auto&tls=1&sni={{sni}}"
rules = ["f.example"]
"#
    );
    let parsed = parse(&toml).unwrap();
    assert_eq!(parsed.proxies.len(), 1, "only valid-vmess should survive: {:?}", parsed.proxies);
    assert_eq!(parsed.proxies[0].name, "valid-vmess");
    assert_eq!(parsed.skipped.len(), 5, "all 5 invalid/unsupported links must be skipped: {:?}", parsed.skipped);
}

#[test]
fn vmess_missing_secret_ws_path_fails_closed_on_full_export() {
    let mut local = Local::default();
    local.proxies = vec![LocalProxy {
        id: "vm-sec".into(),
        name: "VMess 密路径".into(),
        kind: "vmess".into(),
        host: "vmess.example.net".into(),
        port: 2053,
        uuid: Some("11111111-2222-3333-4444-555555555555".into()),
        vmess_security: Some("auto".into()),
        ws_host: Some("ws.example.net".into()),
        ws_path: None,
        ws_path_secret: true,
        vmess_tls: Some(true),
        sni: Some("ws.example.net".into()),
        sites: vec!["vmess.example".into()],
        ..Default::default()
    }];
    let full = export(&ExportRequest {
        local,
        proxies: vec!["vm-sec".into()],
        full_links: true,
        app_version: "0.7.22".into(),
        date: "2026-12-19".into(),
        ..Default::default()
    });
    assert_eq!(full.to_fill, 1);
    assert!(!full.contains_secrets);
    assert!(full.text.contains("path={ws_path}"), "{}", full.text);
    assert!(!full.text.contains("11111111-2222"), "must not leak uuid when falling back to redacted template");
}

#[test]
fn cisco_flag_round_trips_for_all_tcp_proxies_and_is_ignored_on_quic() {
    let mut local = Local::default();
    let mut s = socks();
    s.via_cisco = Some(true);
    let mut hy = hysteria();
    hy.via_cisco = Some(true);
    let vless = LocalProxy {
        id: "p3".into(),
        name: "示例 VLESS".into(),
        kind: "vless".into(),
        host: "vless.example.net".into(),
        port: 8443,
        uuid: Some("11111111-2222-3333-4444-555555555555".into()),
        sni: Some("www.example.com".into()),
        public_key: Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
        fingerprint: Some("chrome".into()),
        via_cisco: Some(true),
        sites: vec!["vless.example".into()],
        ..Default::default()
    };
    let ss = LocalProxy {
        id: "p4".into(),
        name: "示例 SS2022".into(),
        kind: "ss2022".into(),
        host: "ss.example.net".into(),
        port: 8388,
        method: Some("2022-blake3-aes-128-gcm".into()),
        password: Some("AAAAAAAAAAAAAAAAAAAAAA==".into()),
        via_cisco: Some(true),
        sites: vec!["ss.example".into()],
        ..Default::default()
    };
    local.proxies = vec![s, hy, vless, ss];
    let exported = export(&ExportRequest {
        local,
        proxies: vec!["p1".into(), "p2".into(), "p3".into(), "p4".into()],
        full_links: false,
        app_version: "0.7.29".into(),
        date: "2026-12-26".into(),
        ..Default::default()
    });
    let parsed = parse(&exported.text).unwrap();
    assert_eq!(parsed.proxies.len(), 4);
    assert!(parsed.proxies[0].via_cisco, "socks5 keeps via_cisco");
    assert!(!parsed.proxies[1].via_cisco, "hysteria2 ignores via_cisco");
    assert!(parsed.proxies[2].via_cisco, "vless keeps via_cisco");
    assert!(parsed.proxies[3].via_cisco, "ss2022 keeps via_cisco");
}

#[test]
fn cisco_group_strips_trailing_newlines_and_rejects_internal_breaks() {
    let trailing = r#"
[file]
format = 1
kind = "alwaysconnect-share"

[cisco]
group = "Staff\r\n"
selected = "VPN-A\n"
"#;
    let parsed = parse(trailing).unwrap();
    let cisco = parsed.cisco.expect("cisco table");
    assert_eq!(cisco.group.as_deref(), Some("Staff"));
    assert_eq!(cisco.selected.as_deref(), Some("VPN-A"));

    let internal = "[file]\nformat = 1\nkind = \"alwaysconnect-share\"\n\n[cisco]\ngroup = \"Staff\\nEvil\"\nselected = \"VPN-A\\rVPN-B\"\n";
    let parsed_bad = parse(internal).unwrap();
    let cisco_bad = parsed_bad.cisco.expect("cisco table");
    assert!(cisco_bad.group.is_none(), "internal newline group must be skipped");
    assert!(cisco_bad.selected.is_none(), "internal CR selected must be skipped");
    assert!(parsed_bad.skipped.iter().any(|s| s.contains("Cisco 登录组") && s.contains("换行")));
}
