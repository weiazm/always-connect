//! Seeded, reproducible malformed/random input tests (C-11, DESIGN §147.4).
//!
//! Every target checks four properties:
//!   1. No panic or crash on arbitrary bytes / malformed strings / boundary sizes.
//!   2. Bounded execution time (no catastrophic backtracking or infinite loops).
//!   3. Bounded memory / output growth.
//!   4. Fail-closed decisions on malformed or untrusted inputs.
//!
//! Replay any failure deterministically with:
//!   `AC_FUZZ_SEED=<seed> AC_FUZZ_ITERS=<n> cargo test --lib fuzz_tests`

use std::ffi::{CStr, CString};
use std::io::Cursor;
use std::time::{Duration, Instant};

const DEFAULT_SEED: u64 = 0xAC20_2612_3000_0001;
const DEFAULT_ITERS: usize = 256;

fn base_seed() -> u64 {
    std::env::var("AC_FUZZ_SEED")
        .ok()
        .and_then(|s| {
            let trimmed = s.trim();
            if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                trimmed.parse::<u64>().ok()
            }
        })
        .unwrap_or(DEFAULT_SEED)
}

fn iterations() -> usize {
    std::env::var("AC_FUZZ_ITERS")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(DEFAULT_ITERS)
}

/// Deterministic SplitMix64 PRNG so every run is 100% reproducible without external crates.
struct Rng(u64);

impl Rng {
    fn new(seed: u64, salt: u64) -> Self {
        Self(seed ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn usize(&mut self, bound: usize) -> usize {
        if bound == 0 { 0 } else { (self.next_u64() as usize) % bound }
    }

    fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.usize(max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xFF) as u8);
        }
        out
    }

    fn text(&mut self, max_len: usize) -> String {
        const ALPHABET: &[&str] = &[
            "a", "Z", "0", "9", ".", "-", "_", "/", ":", "?", "&", "=", "#", "@", "%",
            " ", "\t", "\r", "\n", "\"", "'", "<", ">", "{", "}", "[", "]", "\\", ";",
            "webvpn=", "webvpncontext=", "<password>", "</password>", "Location: ",
            "X-DTLS-Port: ", "X-CSTP-DNS: ", "http://", "https://", "javascript:",
            "\u{202E}", "\u{200B}", "\u{0007}", "中文", "🔒", "example.com", "192.0.2.1",
            "### 主要变化\n- **", "**: ", "<!--", "-->", "<form", "</form>", "<input",
        ];
        let parts = self.usize(max_len.min(64) + 1);
        let mut out = String::new();
        for _ in 0..parts {
            out.push_str(ALPHABET[self.usize(ALPHABET.len())]);
        }
        out
    }
}

/// FUZ-01: Gateway replies — login forms, CSTP headers/frames, redirects, cookie & redaction.
#[test]
fn fuzz_gateway_replies_and_cstp_framing() {
    let seed = base_seed();
    let iters = iterations();
    let mut rng = Rng::new(seed, 1);
    let started = Instant::now();

    for i in 0..iters {
        let xml = rng.text(48);
        let line = rng.text(48);
        crate::oc_engine::fuzz_gateway_reply(&xml, &line);

        let redacted = crate::oc_engine::redact(&line);
        assert!(
            redacted.len() <= line.len().saturating_add(128),
            "seed={seed:#x} iter={i}: redact expanded unexpectedly"
        );
        let _ = crate::oc_engine::capture_cookie(&line);

        // CSTP frame reassembly: random bytes + crafted oversized/invalid headers.
        let mut frames = crate::relay::CstpFrames::default();
        let mut chunks = crate::relay::Chunks::default();
        let payload = rng.bytes(2048);
        let _ = frames.feed(&payload, &mut chunks);
        assert!(chunks.bytes() <= 200_000, "seed={seed:#x} iter={i}: CSTP chunks unbounded");

        // Relay header editing & XML helpers + AuthTrace observer.
        let hdr = rng.bytes(1024);
        let edited = crate::relay::edit_header(&hdr, |k, v| {
            if k.eq_ignore_ascii_case("X-DTLS-Port") { Some(format!("12345-{v}")) } else { None }
        });
        assert!(edited.len() <= hdr.len().saturating_add(4096));
        let _ = crate::relay::attribute("name", "input", &xml);
        let _ = crate::relay::element("message", &xml);

        let mut trace = crate::relay::AuthTrace::new(1, None);
        trace.observe(&hdr, i % 2 == 0);
    }

    // Explicit oversized CSTP buffer must fail closed with FramingError::Oversized.
    let mut frames = crate::relay::CstpFrames::default();
    let mut chunks = crate::relay::Chunks::default();
    let huge = vec![0x53u8; 140_000];
    assert_eq!(frames.feed(&huge, &mut chunks), Err(crate::relay::FramingError::Oversized));

    assert!(started.elapsed() < Duration::from_secs(30), "seed={seed:#x}: gateway fuzz too slow");
}

/// FUZ-02: DNS packets — compression pointer loops, truncation, SVCB/HTTPS, DHCP DNS, TCP framing.
#[test]
fn fuzz_dns_packets_and_wire_parsers() {
    let seed = base_seed();
    let iters = iterations();
    let mut rng = Rng::new(seed, 2);
    let started = Instant::now();

    let query = crate::dns_forwarder::address_query("app.example.com").unwrap();

    // Explicit self-loop and mutual-loop compression pointers must terminate cleanly.
    let self_loop = [0u8, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1];
    assert!(crate::dns_forwarder::read_name(&self_loop, 12).is_none());
    assert!(crate::dns_forwarder::question(&self_loop).is_none());

    let mutual_loop = [
        0u8, 2, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0,
        0xC0, 0x0E, 0xC0, 0x0C, 0, 1, 0, 1,
    ];
    assert!(crate::dns_forwarder::read_name(&mutual_loop, 12).is_none());

    for i in 0..iters {
        let mut pkt = rng.bytes(1024);
        // Occasionally inject DNS pointer markers (0xC0..0xFF) to stress loop guards.
        if pkt.len() >= 16 && i % 3 == 0 {
            let pos = 12 + rng.usize(pkt.len() - 13);
            pkt[pos] = 0xC0 | ((rng.next_u64() & 0x3F) as u8);
            pkt[pos + 1] = (rng.next_u64() & 0xFF) as u8;
        }
        let _ = crate::dns_forwarder::read_name(&pkt, rng.usize(pkt.len().saturating_add(4)));
        let _ = crate::dns_forwarder::question(&pkt);
        let _ = crate::dns_forwarder::is_truncated(&pkt);
        if let Some(ans) = crate::dns_forwarder::empty_answer(&pkt) {
            assert!(ans.len() <= pkt.len().saturating_add(64));
        }
        let ips = crate::dns_forwarder::ipv4_answers(&pkt);
        assert!(ips.len() <= pkt.len());
        let _ = crate::dns_forwarder::without_addresses(&pkt, i % 2 == 0);
        let _ = crate::dns_forwarder::answer_addresses(&pkt, &query);
        let _ = crate::dns_forwarder::needs_fallback(&query, Some(&pkt));
        let _ = crate::dns_forwarder::dhcp_dns(&pkt);

        let mut cursor = Cursor::new(&pkt);
        let _ = crate::dns_forwarder::read_framed(&mut cursor);

        // On-demand DNS parser & probe reply parser.
        let _ = crate::on_demand::dns_addresses(&pkt, &query);
        let _ = crate::on_demand::probe_reply("dns", &pkt, &query);
        let _ = crate::on_demand::probe_reply("http", &pkt, &query);
        let _ = crate::on_demand::dns_query(&rng.text(24));
    }

    assert!(started.elapsed() < Duration::from_secs(30), "seed={seed:#x}: dns fuzz too slow");
}

/// FUZ-03: Proxy URIs across all 9 protocols, redaction, port specs, and pins.
#[test]
fn fuzz_proxy_uris_and_table_lines() {
    let seed = base_seed();
    let iters = iterations();
    let mut rng = Rng::new(seed, 3);
    let started = Instant::now();

    let schemes = [
        "socks5://", "http://", "trojan://", "hysteria2://", "hy2://",
        "vless://", "anytls://", "ss://", "tuic://", "vmess://", "",
    ];

    for i in 0..iters {
        let prefix = schemes[rng.usize(schemes.len())];
        let raw = format!("{prefix}{}", rng.text(48));

        let _ = crate::split_proxy::Server::parse(&raw);
        let _ = crate::split_proxy::uri::anytls::parse_uri(&raw);
        let _ = crate::split_proxy::uri::hysteria2::parse_uri(&raw);
        let _ = crate::split_proxy::uri::ss2022::parse_uri(&raw);
        let _ = crate::split_proxy::uri::trojan::parse_uri(&raw);
        let _ = crate::split_proxy::uri::tuic::parse_uri(&raw);
        let _ = crate::split_proxy::uri::vless::parse_uri(&raw);
        let _ = crate::split_proxy::uri::vmess::parse_uri(&raw);
        let _ = crate::split_proxy::uri::parse_ports(&raw);
        let _ = crate::split_proxy::uri::normalize_pin_sha256(&raw);

        let redacted = crate::split_proxy::uri::redact_uris(&raw);
        assert!(
            redacted.len() <= raw.len().saturating_add(128),
            "seed={seed:#x} iter={i}: uri redaction expanded unexpectedly"
        );
    }

    // Oversized URI (> MAX_URI_BYTES) must fail closed on every parser.
    let huge_uri = format!("trojan://secret@example.com:443/?sni={}", "a".repeat(10_000));
    assert!(crate::split_proxy::uri::trojan::parse_uri(&huge_uri).is_err());
    assert!(crate::split_proxy::uri::anytls::parse_uri(&huge_uri.replace("trojan://", "anytls://")).is_err());
    assert!(crate::split_proxy::uri::hysteria2::parse_uri(&huge_uri.replace("trojan://", "hysteria2://")).is_err());
    assert!(crate::split_proxy::uri::vless::parse_uri(&huge_uri.replace("trojan://", "vless://")).is_err());
    assert!(crate::split_proxy::uri::tuic::parse_uri(&huge_uri.replace("trojan://", "tuic://")).is_err());
    assert!(crate::split_proxy::uri::ss2022::parse_uri(&huge_uri.replace("trojan://", "ss://")).is_err());
    assert!(crate::split_proxy::uri::vmess::parse_uri(&huge_uri.replace("trojan://", "vmess://")).is_err());

    assert!(started.elapsed() < Duration::from_secs(30), "seed={seed:#x}: proxy uri fuzz too slow");
}

/// FUZ-04: Share config TOML parser & rule validation (fail closed on malformed/unknown configs).
#[test]
fn fuzz_share_config_parser() {
    let seed = base_seed();
    let iters = iterations();
    let mut rng = Rng::new(seed, 4);
    let started = Instant::now();

    for i in 0..iters {
        let candidate = if i % 4 == 0 {
            format!(
                "kind = \"alwaysconnect-share\"\nformat = 2\n[direct]\nrules = [\"{}\"]\n{}",
                rng.text(12).replace(['"', '\\', '\n', '\r'], ""),
                rng.text(32),
            )
        } else {
            rng.text(64)
        };
        if let Ok(parsed) = crate::config_share::parse(&candidate) {
            assert!(parsed.proxies.len() <= 256, "seed={seed:#x} iter={i}: proxies unbounded");
            assert!(parsed.egress.len() <= 256, "seed={seed:#x} iter={i}: egress unbounded");
        }
        let _ = crate::config_share::rule_ok(&rng.text(24));
    }

    // Wrong kind / invalid format must fail closed.
    assert!(crate::config_share::parse("kind = \"wrong\"\nformat = 2\n").is_err());
    assert!(crate::config_share::parse("kind = \"alwaysconnect-share\"\nformat = 999\n").is_err());

    assert!(started.elapsed() < Duration::from_secs(30), "seed={seed:#x}: share config fuzz too slow");
}

/// FUZ-05: Site-list protobuf (`dlc.dat`), rule expansion, and egress rule/config parsing.
#[test]
fn fuzz_site_lists_and_egress_rules() {
    let seed = base_seed();
    let iters = iterations();
    let mut rng = Rng::new(seed, 5);
    let started = Instant::now();

    for i in 0..iters {
        let bytes = rng.bytes(1024);
        if let Ok(text) = crate::geosite::from_dlc(&bytes) {
            assert!(text.len() <= 2 * 1024 * 1024, "seed={seed:#x} iter={i}: geosite output too large");
        }

        let line = rng.text(24);
        let _ = crate::egress_control::valid_rule(&line, i % 2 == 0);
        let lines = vec![line.as_str(), "geosite:nonexistent", "domain:example.com", "192.0.2.0/24"];
        let expanded = crate::geodata::expand(lines, i % 2 == 0);
        assert!(expanded.len() <= 1024);

        // Malformed egress JSON must fail closed (None or invalid).
        let json = rng.text(48);
        let _ = crate::geodata::expand_egress(&json);
        if let Ok(cfg) = serde_json::from_str::<crate::egress_control::EgressConfig>(&json) {
            let _ = cfg.valid();
        }
    }

    // Corrupted varint / truncated protobuf must fail closed.
    assert!(crate::geosite::from_dlc(&[0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F]).is_err());
    assert!(crate::geodata::expand_egress("{not valid json").is_none());

    assert!(started.elapsed() < Duration::from_secs(30), "seed={seed:#x}: site list fuzz too slow");
}

/// FUZ-06: Release notes & GitHub releases JSON (bounds, sanitization, URL prefix fail-closed).
#[test]
fn fuzz_release_notes_and_update_decisions() {
    let seed = base_seed();
    let iters = iterations();
    let mut rng = Rng::new(seed, 6);
    let started = Instant::now();

    for i in 0..iters {
        let body = rng.text(64);
        let highlights = crate::update_check::parse_highlights(&body);
        assert!(highlights.len() <= 20, "seed={seed:#x} iter={i}: highlights exceeded 20");
        for item in &highlights {
            assert!(item.chars().count() <= 41, "seed={seed:#x} iter={i}: item exceeded max width");
            assert!(!item.chars().any(|c| c.is_control()), "seed={seed:#x} iter={i}: control char leaked");
        }
        let _ = crate::update_check::check_release_notes(&body);

        let raw_json = if i % 3 == 0 {
            serde_json::json!([{
                "tag_name": format!("v9.{}.0", i % 50),
                "html_url": if i % 6 == 0 { "https://evil.example/releases/tag/v9.0.0" } else { "https://github.com/weiazm/always-connect/releases/tag/v9.0.0" },
                "draft": false,
                "prerelease": false,
                "body": body,
            }]).to_string()
        } else {
            rng.text(64)
        };
        let decision = crate::update_check::decide("0.7.36", &raw_json, None);
        if let crate::update_check::Decision::Newer { url, summary, .. } = &decision {
            assert!(
                url.starts_with("https://github.com/"),
                "seed={seed:#x} iter={i}: untrusted update URL accepted: {url}"
            );
            assert!(summary.panel_items.len() <= 3);
            assert!(summary.groups.len() <= 3);
        }
    }

    assert!(started.elapsed() < Duration::from_secs(30), "seed={seed:#x}: update fuzz too slow");
}

/// FUZ-07: XPC / C ABI boundary parameters — null pointers, non-UTF8, malformed JSON, invalid enums.
#[test]
fn fuzz_xpc_and_ffi_parameters() {
    let seed = base_seed();
    let iters = iterations();
    let mut rng = Rng::new(seed, 7);
    let started = Instant::now();

    // Null pointer safety across FFI boundaries (must fail closed, never crash).
    assert!(crate::ffi::ac_engine_new(-1).is_null());
    assert!(crate::ffi::ac_engine_new(99).is_null());
    assert_eq!(crate::ffi::ac_engine_add_rule(std::ptr::null_mut(), 0, std::ptr::null(), 0, 1), -1);
    assert_eq!(
        crate::ffi::ac_engine_resolve_detail(
            std::ptr::null_mut(), std::ptr::null(), std::ptr::null(),
            std::ptr::null(), std::ptr::null_mut(), 0,
        ),
        -1
    );
    assert_eq!(crate::ffi::ac_route_dns_valid(std::ptr::null(), 0), 0);
    assert!(crate::ffi::ac_gateway_literal(std::ptr::null()).is_null());

    let engine = crate::ffi::ac_engine_new(0);
    assert!(!engine.is_null());

    for i in 0..iters {
        // Mix valid UTF-8 and invalid UTF-8 byte sequences (without interior NUL).
        let mut raw_bytes = if i % 3 == 0 {
            rng.bytes(256)
        } else {
            rng.text(32).into_bytes()
        };
        raw_bytes.retain(|&b| b != 0);
        let cstr = CString::new(raw_bytes).unwrap();

        let _ = crate::ffi::ac_engine_add_rule(engine, (i % 5) as i32, cstr.as_ptr(), (i % 4) as i32, (i % 2) as u32);
        let mut buf = [0u8; 64];
        let _ = crate::ffi::ac_engine_resolve_detail(
            engine, cstr.as_ptr(), cstr.as_ptr(), cstr.as_ptr(),
            buf.as_mut_ptr() as *mut std::os::raw::c_char, buf.len(),
        );
        let _ = crate::ffi::ac_route_dns_valid(cstr.as_ptr(), (i % 2) as u32);

        for ptr in [
            crate::ffi::ac_update_decide(cstr.as_ptr(), cstr.as_ptr(), std::ptr::null()),
            crate::ffi::ac_on_demand_decide(cstr.as_ptr()),
            crate::ffi::ac_on_demand_validate(cstr.as_ptr()),
            crate::ffi::ac_diagnostics_report(cstr.as_ptr()),
            crate::ffi::ac_gateway_literal(cstr.as_ptr()),
        ] {
            if !ptr.is_null() {
                let text = unsafe { CStr::from_ptr(ptr) }.to_bytes();
                assert!(text.len() <= 2 * 1024 * 1024, "seed={seed:#x} iter={i}: FFI output unbounded");
                crate::ffi::ac_string_free(ptr);
            }
        }
    }

    crate::ffi::ac_engine_free(engine);
    assert!(started.elapsed() < Duration::from_secs(30), "seed={seed:#x}: ffi fuzz too slow");
}

/// FUZ-08: Control socket protocol & CLI argv parser — malformed frames, unknown actions, oversized input.
#[test]
fn fuzz_control_socket_and_cli_protocol() {
    let seed = base_seed();
    let iters = iterations();
    let mut rng = Rng::new(seed, 8);
    let started = Instant::now();

    // Null inputs must return structured error / fail closed without crashing.
    for ptr in [
        crate::control::ac_control_parse_argv(std::ptr::null()),
        crate::control::ac_control_validate(std::ptr::null()),
        crate::control::ac_control_render(std::ptr::null(), std::ptr::null(), 0),
        crate::control::ac_control_status_label(std::ptr::null(), std::ptr::null()),
        crate::control::ac_control_config_value(std::ptr::null(), std::ptr::null()),
    ] {
        if !ptr.is_null() {
            crate::ffi::ac_string_free(ptr);
        }
    }
    assert_eq!(crate::control::ac_control_wait_matches(std::ptr::null(), std::ptr::null()), 0);

    for i in 0..iters {
        let mut payload = if i % 4 == 0 {
            serde_json::json!({
                "action": rng.text(8),
                "args": { rng.text(6): rng.text(12) }
            }).to_string().into_bytes()
        } else if i % 4 == 1 {
            serde_json::json!([rng.text(6), rng.text(6), rng.text(6)]).to_string().into_bytes()
        } else {
            rng.bytes(512)
        };
        payload.retain(|&b| b != 0);
        let cstr = CString::new(payload).unwrap();

        for ptr in [
            crate::control::ac_control_parse_argv(cstr.as_ptr()),
            crate::control::ac_control_validate(cstr.as_ptr()),
            crate::control::ac_control_render(cstr.as_ptr(), cstr.as_ptr(), (i % 2) as u32),
            crate::control::ac_control_status_label(cstr.as_ptr(), cstr.as_ptr()),
            crate::control::ac_control_config_value(cstr.as_ptr(), cstr.as_ptr()),
        ] {
            if !ptr.is_null() {
                let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
                assert!(bytes.len() <= 512 * 1024, "seed={seed:#x} iter={i}: control output unbounded");
                crate::ffi::ac_string_free(ptr);
            }
        }
        let _ = crate::control::ac_control_wait_matches(cstr.as_ptr(), cstr.as_ptr());
    }

    // Oversized control frame (> MAX_MESSAGE) must be rejected fail-closed.
    let huge = CString::new(format!("{{\"action\":\"status\",\"pad\":\"{}\"}}", "x".repeat(70_000))).unwrap();
    let reply_ptr = crate::control::ac_control_validate(huge.as_ptr());
    assert!(!reply_ptr.is_null());
    let reply = unsafe { CStr::from_ptr(reply_ptr) }.to_string_lossy().into_owned();
    crate::ffi::ac_string_free(reply_ptr);
    assert!(reply.contains("\"error\""), "oversized control message must be rejected: {reply}");

    assert!(started.elapsed() < Duration::from_secs(30), "seed={seed:#x}: control fuzz too slow");
}
