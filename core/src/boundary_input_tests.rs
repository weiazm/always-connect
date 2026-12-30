//! Boundary input test matrix (C-07, DESIGN §146.4):
//!   EDGE-01: Special characters in username/password/group (quotes, spaces, &, <, >,
//!            backslashes, CJK, emoji, leading/trailing spaces, DOMAIN\user, user@domain,
//!            empty group) end-to-end through `oc_engine` + `redact()` zero-leakage checks.
//!   EDGE-02: Internationalized Domain Names (Punycode vs non-ASCII Unicode) across
//!            SplitRules, egress_control::valid_rule, config_share::parse, cisco_import.
//!   EDGE-03: Large rule sets (10,000+ rules) and huge single lines (64KB+) across
//!            SplitRules, egress_control, pf::generate, config_share, redact, cisco_import.

use crate::{cisco_import, config_share, dns_forwarder, egress_control, network_guard, oc_engine, pf};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn fresh_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ac-c07-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn install_cred_echo_cli(dest: &Path) {
    static INIT: Mutex<()> = Mutex::new(());
    let tpl = {
        let _g = INIT.lock().unwrap();
        let base = std::env::temp_dir().join(format!("ac-c07-tpl-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&base);
        let path = base.join("fake-oc-cred-echo.sh");
        if !path.exists() {
            let tmp = base.join(format!(".fake-oc-cred-echo.{}.tmp", std::process::id()));
            // Captures exact --user=, --authgroup= argv entries and raw stdin password
            // (using IFS= read -r to preserve leading/trailing whitespace & backslashes).
            std::fs::write(
                &tmp,
                "#!/bin/sh\n\
                 D=$(dirname \"$0\")\n\
                 u=\"\" g=\"<ABSENT>\"\n\
                 for a in \"$@\"; do\n\
                   case \"$a\" in\n\
                     --user=*) u=${a#--user=} ;;\n\
                     --authgroup=*) g=${a#--authgroup=} ;;\n\
                   esac\n\
                 done\n\
                 IFS= read -r pw || true\n\
                 printf 'USER:%s\\nGROUP:%s\\nPASS:%s\\n' \"$u\" \"$g\" \"$pw\" > \"$D/captured.txt\"\n\
                 echo 'Cookie: webvpn=edgecookie; webvpncontext=ok'\n\
                 echo 'AC_HOOK connect tun=utun9 gateway=198.51.100.7'\n\
                 trap 'exit 0' TERM HUP\n\
                 while :; do sleep 0.05; done\n",
            )
            .unwrap();
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
            let _ = std::fs::rename(&tmp, &path);
            let _ = std::fs::remove_file(&tmp);
        }
        path
    };
    let _ = std::fs::remove_file(dest);
    if std::fs::hard_link(&tpl, dest).is_err() {
        let tmp = dest.with_extension("copy.tmp");
        std::fs::copy(&tpl, &tmp).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, dest).unwrap();
    }
}

/// EDGE-01: Special characters in username, password, and group pass intact through
/// `oc_engine` argv/stdin with zero shell injection and complete `redact()` masking.
#[test]
fn boundary_input_credentials_special_chars_and_empty_group() {
    let cases: &[(&str, &str, &str, &str)] = &[
        ("quotes", "user\"'name", "p\"a'ss", "Staff \"A\""),
        ("spaces", "first last", "pass with spaces", "Main Group"),
        ("xml-amp-lt", "u&name<1>", "p&w<1>2", "Ops&Dev"),
        ("backslash-domain", r"CORP\alice", r"back\slash\\pw", r"DOM\Group"),
        ("at-domain", "alice@corp.example", "at@pass#1$", ""),
        ("cjk-emoji", "用户🔑", "密码🚀测试", "分组中文"),
        ("leading-trailing-space", "  alice  ", "  padded pass  ", ""),
        ("shell-meta", "u$(id)`ls`;|", "pw$(touch /tmp/nope);|&", "G$(id)"),
        ("empty-group", "plainuser", "plainpass", ""),
    ];

    for &(label, user, pass, group) in cases {
        let dir = fresh_dir(label);
        let support = dir.join("support");
        std::fs::create_dir_all(&support).unwrap();
        let cli = dir.join("openconnect");
        install_cred_echo_cli(&cli);

        let connected = Arc::new(AtomicBool::new(false));
        let conn_c = Arc::clone(&connected);
        let guard = Arc::new(network_guard::Guard::new(network_guard::Settings {
            support_dir: support.clone(),
            boot: Some("boot-c07".into()),
            grace: Duration::from_secs(120),
            pfctl: None,
        }));
        let engine = oc_engine::Engine::new(
            oc_engine::Config {
                no_routes: true,
                test_active: true,
                test_openconnect: Some(cli.to_string_lossy().into_owned()),
                script_path: "/usr/bin/true".into(),
                support_dir: support.to_string_lossy().into_owned(),
                cookie_store_path: dir.join("session.json").to_string_lossy().into_owned(),
                physical_if: "en0".into(),
                drop_protection: false,
                server: "https://vpn.example".into(),
                group: group.into(),
                username: user.into(),
                password: pass.into(),
                boot_session: "boot-c07".into(),
                ..oc_engine::Config::default()
            },
            oc_engine::Hooks {
                state: Box::new(move |code, _| {
                    if code == 4 {
                        conn_c.store(true, Ordering::SeqCst);
                    }
                }),
                terminal: Box::new(|_| {}),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| None),
                local_dns: Box::new(|_| vec![]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| true),
                stopped: Box::new(|| {}),
            },
            guard,
        );
        engine.start();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !connected.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(connected.load(Ordering::SeqCst), "{label}: must reach connected");
        let captured = std::fs::read_to_string(dir.join("captured.txt")).unwrap();
        let expected_group = if group.is_empty() { "<ABSENT>" } else { group };
        let expected = format!("USER:{user}\nGROUP:{expected_group}\nPASS:{pass}\n");
        assert_eq!(captured, expected, "{label}: argv/stdin credential fidelity mismatch");

        // Verify redact() masks single-line <password> and login XML auth-reply for every special password.
        let xml_line = format!(
            "> <config-auth client=\"vpn\" type=\"auth-reply\"><auth><username>{user}</username><password>{pass}</password></auth></config-auth>"
        );
        let masked = oc_engine::redact(&xml_line);
        assert!(
            !masked.contains(pass),
            "{label}: redact() leaked password in XML line: {masked}"
        );
        assert!(masked.contains("<password>***</password>"), "{label}: expected masked password tag");

        // Cookie redaction with special adjacent tokens.
        let cookie_line = format!("Cookie: webvpn=tok_{label}; webvpncontext=ctx_{label} extra");
        let masked_cookie = oc_engine::redact(&cookie_line);
        assert!(!masked_cookie.contains(&format!("tok_{label}")));
        assert!(!masked_cookie.contains(&format!("ctx_{label}")));

        engine.stop(false, false);
        drop(engine);
        std::thread::sleep(Duration::from_millis(30));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// EDGE-02: Internationalized Domain Names (Punycode ASCII vs raw non-ASCII Unicode).
#[test]
fn boundary_input_idn_and_punycode() {
    // 1. Punycode domains are accepted and matched consistently across SplitRules, egress, config_share.
    let puny = "xn--bcher-kva.example";
    let puny_upper = "XN--BCHER-KVA.EXAMPLE";
    let rules = dns_forwarder::SplitRules::new(&[puny]);
    assert!(rules.matches(puny).is_some(), "Punycode exact domain matches");
    assert!(rules.matches(&format!("sub.{puny}")).is_some(), "Punycode subdomain matches");
    assert!(rules.matches(puny_upper).is_some(), "Punycode match is case-insensitive");
    assert!(egress_control::valid_rule(puny, false), "egress accepts Punycode rule");
    assert!(config_share::rule_ok(puny).is_ok(), "config_share accepts Punycode rule");

    // 2. Valid Unicode IDN labels are accepted and normalized to wire Punycode (§146.8);
    //    emoji / malformed IDN labels are rejected safely without panic.
    for unicode_host in ["bücher.example", "测试.example"] {
        assert!(
            egress_control::valid_rule(unicode_host, false),
            "egress accepts valid IDN domain {unicode_host}"
        );
        assert!(
            config_share::rule_ok(unicode_host).is_ok(),
            "config_share accepts valid IDN domain {unicode_host}"
        );
    }
    for invalid_host in ["sub.🚀.example", "-例子.测试", "例子..测试"] {
        assert!(
            !egress_control::valid_rule(invalid_host, false),
            "egress rejects invalid IDN domain {invalid_host}"
        );
        assert!(
            config_share::rule_ok(invalid_host).is_err(),
            "config_share rejects invalid IDN domain {invalid_host}"
        );
    }

    // 3. Config share TOML containing Punycode + valid Unicode + invalid emoji domains never panics;
    //    Punycode and valid Unicode are kept (Unicode preserved for UI) and emoji is cleanly skipped.
    let share_toml = format!(
        "[file]\nkind = \"alwaysconnect-share\"\nformat = 2\n\n\
         [split.direct]\nrules = [\"{puny}\", \"测试.example\", \"sub.🚀.example\"]\n"
    );
    let parsed = config_share::parse(&share_toml).expect("share with Punycode + Unicode parses");
    let direct_rules = &parsed.direct.as_ref().unwrap().rules;
    assert!(direct_rules.contains(&puny.to_string()), "Punycode kept in share rules");
    assert!(direct_rules.contains(&"测试.example".to_string()), "valid IDN preserved for UI in share rules");
    assert!(!direct_rules.contains(&"sub.🚀.example".to_string()), "invalid emoji domain not silently kept");

    // 4. Cisco profile XML with Punycode & non-ASCII names parses without panic.
    let xml = format!(
        "<AnyConnectProfile><ServerList>\
         <HostEntry><HostName>IDN-A</HostName><HostAddress>{puny}</HostAddress></HostEntry>\
         <HostEntry><HostName>中文节点</HostName><HostAddress>vpn-cn.example</HostAddress></HostEntry>\
         </ServerList></AnyConnectProfile>"
    );
    let entries = cisco_import::parse_profile(&xml);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].address, puny);
    assert_eq!(entries[1].name, "中文节点");
}

/// EDGE-03: 10,000+ rules scale and 64KB+ single-line inputs across parsers & engines.
#[test]
fn boundary_input_ten_thousand_rules_and_huge_single_lines() {
    // 1. 12,000 domain rules in SplitRules: build & 1,000 lookups finish fast with accurate hits/misses.
    let count = 12_000usize;
    let lines: Vec<String> = (0..count).map(|i| format!("site-{i:05}.example")).collect();
    let t0 = Instant::now();
    let rules = dns_forwarder::SplitRules::new(&lines);
    for i in (0..count).step_by(12) {
        assert!(rules.matches(&format!("www.site-{i:05}.example")).is_some());
    }
    assert!(rules.matches("unmatched-99999.example").is_none());
    assert!(
        t0.elapsed() < Duration::from_secs(5),
        "12,000 SplitRules build + 1,000 lookups must stay fast (took {:?})",
        t0.elapsed()
    );

    // 2. EgressConfig with > MAX_MATCHES (20,000) expanded rules is safely rejected by valid().
    let huge_matches: Vec<String> = (0..20_050).map(|i| format!("e-{i}.example")).collect();
    let over_limit = egress_control::EgressConfig {
        enabled: true,
        groups: vec![egress_control::Group {
            id: 1,
            name: "Huge".into(),
            enabled: true,
            sites: vec!["e-0.example".into()],
            exceptions: None,
            expect: vec!["US".into()],
            unverified: egress_control::Unverified::Block,
            matches: Some(Arc::new(huge_matches)),
            exception_matches: None,
            dns: None,
        }],
        ..egress_control::EgressConfig::default()
    };
    assert!(!over_limit.valid(), "egress config exceeding MAX_MATCHES must be rejected");

    // 3. pf::generate with 1,500 distinct CIDRs + duplicates succeeds and deduplicates cleanly.
    let mut cidrs: Vec<String> = (0..1_500).map(|i| format!("10.{}.{}.0/24", i / 256, i % 256)).collect();
    cidrs.push("10.0.0.0/24".into()); // duplicate
    let pf_out = pf::generate(&pf::PfInput {
        physical_if: "en0".into(),
        tunnel_if: "utun9".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        allow_networks: cidrs,
        allow_direct_egress: false,
        dns_servers: vec![],
        tunnel_dns_servers: vec![],
        direct_table: false,
        strict_dns: false,
        block_direct: false,
    })
    .expect("pf::generate with 1,500 CIDRs must succeed");
    assert!(pf_out.contains("block drop out quick all"));
    assert_eq!(pf_out.matches("to 10.0.0.0/24").count(), 1, "duplicate CIDR deduplicated");

    // 4. 64KB+ single-line inputs across parsers must never panic or stack-overflow.
    let huge_64k = "a".repeat(70_000);
    let huge_domain = format!("{huge_64k}.example");
    let single_rule = dns_forwarder::SplitRules::new(&[huge_domain.as_str()]);
    assert!(single_rule.matches("normal.example").is_none());
    assert!(!egress_control::valid_rule(&huge_domain, false));
    assert!(config_share::rule_ok(&huge_domain).is_err());

    // Oversized config_share (> 1 MiB) is rejected cleanly.
    let over_mib = format!("[file]\nkind = \"alwaysconnect-share\"\nformat = 2\n# {}\n", "x".repeat(1_100_000));
    assert!(config_share::parse(&over_mib).is_err(), ">1 MiB share file must be rejected");

    // 64KB single line through redact() and cisco_import::parse_profile() must not panic.
    let huge_pw_line = format!("<password>{huge_64k}</password>");
    assert_eq!(oc_engine::redact(&huge_pw_line), "<password>***</password>");
    let huge_xml = format!("<AnyConnectProfile><ServerList><HostEntry><HostName>{huge_64k}</HostName><HostAddress>vpn.example</HostAddress></HostEntry></ServerList></AnyConnectProfile>");
    let parsed_xml = cisco_import::parse_profile(&huge_xml);
    assert_eq!(parsed_xml.len(), 1);
}
