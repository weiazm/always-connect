use super::*;

#[test]
fn proxy_probe_answers_json_and_rejects_bad_input() {
    assert!(ac_proxy_probe(std::ptr::null(), std::ptr::null()).is_null());
    let bad = CString::new("socks5 bad host 0").unwrap();
    let rules = CString::new("geoip:cn\nexample.com").unwrap();
    let out = ac_proxy_probe(bad.as_ptr(), rules.as_ptr());
    let text = unsafe { CStr::from_ptr(out).to_str().unwrap().to_owned() };
    ac_string_free(out);
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["level"], "fail");
    assert_eq!(json["site"], "example.com");
    assert_eq!(json["text"], "代理地址无效");
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

#[test]
fn ffi_round_trip() {
    let e = ac_engine_new(0);
    assert!(!e.is_null());
    let app = c("com.example.workapp");
    let dom = c("a.video.example");
    let tgt = c("*.video.example");
    assert_eq!(ac_engine_add_rule(e, 1, tgt.as_ptr(), 1, 1), 0);
    let ip = c("1.2.3.4");
    let mut reason = [0; 64];
    // Domain rule says direct...
    assert_eq!(
        ac_engine_resolve_detail(
            e,
            c("other.app").as_ptr(),
            dom.as_ptr(),
            ip.as_ptr(),
            reason.as_mut_ptr(),
            reason.len(),
        ),
        1
    );
    // ...but the LAN hard rule still wins.
    let lan = c("192.168.1.1");
    assert_eq!(
        ac_engine_resolve_detail(
            e,
            app.as_ptr(),
            dom.as_ptr(),
            lan.as_ptr(),
            reason.as_mut_ptr(),
            reason.len(),
        ),
        1
    );
    // Bad input is rejected, not a crash.
    assert_eq!(
        ac_engine_resolve_detail(
            std::ptr::null_mut(),
            app.as_ptr(),
            dom.as_ptr(),
            ip.as_ptr(),
            reason.as_mut_ptr(),
            reason.len(),
        ),
        -1
    );
    assert_eq!(ac_engine_new(9), std::ptr::null_mut());
    ac_engine_free(e);
}

#[test]
fn ffi_resolve_detail_reason_codes() {
    let e = ac_engine_new(0);
    assert!(!e.is_null());
    let app = c("com.example.app");
    let dom = c("a.video.example");
    let ip = c("1.2.3.4");
    let mut buf = vec![0i8; 64];
    let reason = |buf: &[i8]| unsafe {
        CStr::from_ptr(buf.as_ptr()).to_str().unwrap().to_owned()
    };
    // No rule yet: secure default.
    assert_eq!(
        ac_engine_resolve_detail(
            e,
            app.as_ptr(),
            dom.as_ptr(),
            ip.as_ptr(),
            buf.as_mut_ptr(),
            buf.len()
        ),
        0
    );
    assert_eq!(reason(&buf), "default-secure");
    // Domain rule matches.
    assert_eq!(
        ac_engine_add_rule(e, 1, c("*.video.example").as_ptr(), 1, 1),
        0
    );
    assert_eq!(
        ac_engine_resolve_detail(
            e,
            app.as_ptr(),
            dom.as_ptr(),
            ip.as_ptr(),
            buf.as_mut_ptr(),
            buf.len()
        ),
        1
    );
    assert_eq!(reason(&buf), "domain-rule");
    // LAN hard rule beats the domain rule.
    let lan = c("192.168.1.1");
    assert_eq!(
        ac_engine_resolve_detail(
            e,
            app.as_ptr(),
            dom.as_ptr(),
            lan.as_ptr(),
            buf.as_mut_ptr(),
            buf.len()
        ),
        1
    );
    assert_eq!(reason(&buf), "lan-hard-rule");
    // Same app target on both sides: conflict fails closed to VPN.
    assert_eq!(
        ac_engine_add_rule(e, 0, app.as_ptr(), 0, 1),
        0
    );
    assert_eq!(
        ac_engine_add_rule(e, 0, app.as_ptr(), 1, 1),
        0
    );
    assert_eq!(
        ac_engine_resolve_detail(
            e,
            app.as_ptr(),
            dom.as_ptr(),
            ip.as_ptr(),
            buf.as_mut_ptr(),
            buf.len()
        ),
        0
    );
    assert_eq!(reason(&buf), "app-conflict->vpn");
    // Short buffer truncates the reason but keeps the direction
    // and the NUL terminator.
    let mut small = vec![0i8; 4];
    assert_eq!(
        ac_engine_resolve_detail(
            e,
            app.as_ptr(),
            dom.as_ptr(),
            ip.as_ptr(),
            small.as_mut_ptr(),
            small.len()
        ),
        0
    );
    assert_eq!(reason(&small), "app");
    // Bad input: nothing written, no crash.
    assert_eq!(
        ac_engine_resolve_detail(
            std::ptr::null_mut(),
            app.as_ptr(),
            dom.as_ptr(),
            ip.as_ptr(),
            buf.as_mut_ptr(),
            buf.len()
        ),
        -1
    );
    assert_eq!(
        ac_engine_resolve_detail(
            e,
            app.as_ptr(),
            dom.as_ptr(),
            ip.as_ptr(),
            std::ptr::null_mut(),
            64
        ),
        -1
    );
    assert_eq!(
        ac_engine_resolve_detail(
            e,
            app.as_ptr(),
            dom.as_ptr(),
            ip.as_ptr(),
            buf.as_mut_ptr(),
            0
        ),
        -1
    );
    ac_engine_free(e);
}

#[test]
fn pf_abi_generate_and_free() {
    let dns = c("");
    let phys = c("en0");
    let tun = c("utun5");
    let gw = c("203.0.113.10");
    let allow = c("192.168.0.0/16");
    let out = ac_pf_generate(
        phys.as_ptr(),
        tun.as_ptr(),
        gw.as_ptr(),
        allow.as_ptr(),
        dns.as_ptr(),
        0,
    );
    assert!(!out.is_null());
    let text = unsafe { CStr::from_ptr(out).to_str().unwrap().to_owned() };
    assert!(text.contains("block drop out quick all\n"));
    assert!(text.contains("pass out quick to 203.0.113.10 no state\n"));
    ac_string_free(out);
    // Connected set (nonzero flag) ends with a pass, not a block.
    let out = ac_pf_generate(
        phys.as_ptr(),
        tun.as_ptr(),
        gw.as_ptr(),
        allow.as_ptr(),
        dns.as_ptr(),
        1,
    );
    assert!(!out.is_null());
    let text = unsafe { CStr::from_ptr(out).to_str().unwrap().to_owned() };
    assert!(text.ends_with("pass out quick on en0 all no state\n"));
    ac_string_free(out);
    // Bad input yields null, never a crash.
    assert!(ac_pf_generate(
        std::ptr::null(),
        tun.as_ptr(),
        gw.as_ptr(),
        allow.as_ptr(),
        dns.as_ptr(),
        0
    )
    .is_null());
    let empty_gw = c("");
    assert!(ac_pf_generate(
        phys.as_ptr(),
        tun.as_ptr(),
        empty_gw.as_ptr(),
        allow.as_ptr(),
        dns.as_ptr(),
        0
    )
    .is_null());
    let bad_net = c("10.0.0.0/33");
    assert!(ac_pf_generate(
        phys.as_ptr(),
        tun.as_ptr(),
        gw.as_ptr(),
        bad_net.as_ptr(),
        dns.as_ptr(),
        0
    )
    .is_null());
    // Split mode (§25.8): DNS servers and the direct table.
    let servers = c("192.168.1.1");
    let out = ac_pf_generate(
        phys.as_ptr(),
        tun.as_ptr(),
        gw.as_ptr(),
        allow.as_ptr(),
        servers.as_ptr(),
        4,
    );
    assert!(!out.is_null());
    let text = unsafe { CStr::from_ptr(out).to_str().unwrap().to_owned() };
    assert!(text.contains("table <ac_direct> persist\n"));
    assert!(text.contains("to 192.168.1.1 port 53 user root no state\n"));
    ac_string_free(out);
    ac_string_free(std::ptr::null_mut());
}
