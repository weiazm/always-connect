use super::config::{build_engine_config, BuiltEntrance, ManagedKind, ManagedSpec};
use super::process::{classify_stderr_line, Repeats};
use crate::split_proxy::link;
use crate::split_proxy::uri::{
    anytls, hysteria2, redact_uris, ss2022, trojan, tuic, vless, vmess,
};

#[test]
fn all_seven_protocol_uris_and_rule_lines_round_trip() {
    let pin = "a1b2c3d4".repeat(8);

    // 1. Hysteria2
    let hy_uri = format!(
        "hy2://my%20pass@proxy.example.net:443,20000-20010/?sni=cdn.example.net&pinSHA256={pin}&obfs=salamander&obfs-password=ob%20pw&upmbps=30&downmbps=100&hop=45#HK"
    );
    let hy = link::parse(&hy_uri).expect("hy2 uri");
    assert_eq!(hy.kind.as_str(), "hysteria2");
    assert_eq!(hy.host, "proxy.example.net");
    assert_eq!(hy.ports.as_deref(), Some("443,20000-20010"));
    assert_eq!(hy.password.as_deref(), Some("my pass"));
    assert_eq!(hy.obfs.as_deref(), Some("salamander"));
    assert_eq!(hy.obfs_password.as_deref(), Some("ob pw"));
    let hy_spec = ManagedSpec::Hysteria2(hysteria2::HysteriaSpec {
        host: hy.host,
        ports: hy.ports.unwrap(),
        auth: hy.password.unwrap(),
        sni: hy.sni,
        pin_sha256: hy.pin_sha256,
        obfs: hy.obfs,
        obfs_password: hy.obfs_password,
        ech: None,
        up_mbps: hy.up_mbps,
        down_mbps: hy.down_mbps,
        hop_secs: hy.hop_seconds,
    });
    assert_eq!(ManagedSpec::parse_rule_line(&hy_spec.to_rule_line()), Some(hy_spec));

    // 2. Trojan
    let tj_uri = format!("trojan://tr%20pw@proxy.example.net:443?sni=cdn.example.net&pinSHA256={pin}#TJ");
    let tj = link::parse(&tj_uri).expect("trojan uri");
    assert_eq!(tj.kind.as_str(), "trojan");
    assert_eq!(tj.password.as_deref(), Some("tr pw"));
    let tj_spec = ManagedSpec::Trojan(trojan::TrojanSpec {
        host: tj.host,
        port: tj.port,
        password: tj.password.unwrap(),
        sni: tj.sni,
        pin_sha256: tj.pin_sha256,
        via_cisco: true,
    });
    assert_eq!(ManagedSpec::parse_rule_line(&tj_spec.to_rule_line()), Some(tj_spec));

    // 3. VLESS-Reality
    let vl_uri = "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:8443?encryption=none&security=reality&sni=www.example.com&fp=chrome&pbk=c3ByaW5nLXB1YmxpYy1rZXktMzItYnl0ZXMtZXhhbXA&sid=a1b2c3d4&flow=xtls-rprx-vision#VL";
    let vl = link::parse(vl_uri).expect("vless uri");
    assert_eq!(vl.kind.as_str(), "vless");
    assert_eq!(vl.uuid.as_deref(), Some("11111111-2222-3333-4444-555555555555"));
    assert_eq!(vl.fingerprint.as_deref(), Some("chrome"));
    let vl_spec = ManagedSpec::Vless(vless::VlessRealitySpec {
        host: vl.host,
        port: vl.port,
        uuid: vl.uuid.unwrap(),
        sni: vl.sni.unwrap(),
        public_key: vl.public_key.unwrap(),
        short_id: vl.short_id,
        fingerprint: vl.fingerprint.unwrap(),
        flow: vl.flow,
        via_cisco: true,
    });
    assert_eq!(ManagedSpec::parse_rule_line(&vl_spec.to_rule_line()), Some(vl_spec));

    // 4. AnyTLS
    let at_uri = format!("anytls://any%20pw@proxy.example.net:9443?sni=any.example.net&pinSHA256={pin}#AT");
    let at = link::parse(&at_uri).expect("anytls uri");
    assert_eq!(at.kind.as_str(), "anytls");
    let at_spec = ManagedSpec::AnyTls(anytls::AnyTlsSpec {
        host: at.host,
        port: at.port,
        password: at.password.unwrap(),
        sni: at.sni,
        pin_sha256: at.pin_sha256,
        via_cisco: true,
    });
    assert_eq!(ManagedSpec::parse_rule_line(&at_spec.to_rule_line()), Some(at_spec));

    // 5. SS2022 (both SIP022 plain and SIP002 base64)
    let ss_uri = "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@203.0.113.10:8388#SS";
    let ss = link::parse(ss_uri).expect("ss2022 uri");
    assert_eq!(ss.kind.as_str(), "ss2022");
    assert_eq!(ss.method.as_deref(), Some("2022-blake3-aes-128-gcm"));
    assert_eq!(ss.password.as_deref(), Some("AAAAAAAAAAAAAAAAAAAAAA=="));
    let ss_spec = ManagedSpec::Ss2022(ss2022::Ss2022Spec {
        host: ss.host,
        port: ss.port,
        method: ss.method.unwrap(),
        password: ss.password.unwrap(),
        via_cisco: true,
    });
    assert_eq!(ManagedSpec::parse_rule_line(&ss_spec.to_rule_line()), Some(ss_spec));

    // 6. TUIC v5
    let tu_uri = format!("tuic://22222222-3333-4444-5555-666666666666:tuic%20pw@proxy.example.net:8443?sni=tuic.example.net&congestion_control=bbr&alpn=h3&udp_relay_mode=native&pinSHA256={pin}#TU");
    let tu = link::parse(&tu_uri).expect("tuic uri");
    assert_eq!(tu.kind.as_str(), "tuic");
    assert_eq!(tu.uuid.as_deref(), Some("22222222-3333-4444-5555-666666666666"));
    let tu_spec = ManagedSpec::Tuic(tuic::TuicSpec {
        host: tu.host,
        port: tu.port,
        uuid: tu.uuid.unwrap(),
        password: tu.password.unwrap(),
        sni: tu.sni,
        congestion_control: tu.congestion_control,
        alpn: tu.alpn.unwrap_or_else(|| vec!["h3".into()]),
        udp_relay_mode: tu.udp_relay_mode,
        pin_sha256: tu.pin_sha256,
    });
    assert_eq!(ManagedSpec::parse_rule_line(&tu_spec.to_rule_line()), Some(tu_spec));

    // 7. VMess-WS & WSS
    let vm_uri = vmess::encode_full_uri(
        "VM",
        "proxy.example.net",
        2053,
        "33333333-4444-5555-6666-777777777777",
        "auto",
        Some("ws.example.net"),
        "/ws?token=abc",
        true,
        Some("ws.example.net"),
        Some(&pin),
    );
    let vm = link::parse(&vm_uri).expect("vmess uri");
    assert_eq!(vm.kind.as_str(), "vmess");
    assert_eq!(vm.tls, Some(true));
    assert_eq!(vm.ws_path.as_deref(), Some("/ws?token=abc"));
    let vm_spec = ManagedSpec::Vmess(vmess::VmessWsSpec {
        host: vm.host,
        port: vm.port,
        uuid: vm.uuid.unwrap(),
        security: vm.security.unwrap(),
        ws_host: vm.ws_host,
        ws_path: vm.ws_path.unwrap(),
        tls: vm.tls.unwrap(),
        sni: vm.sni,
        pin_sha256: vm.pin_sha256,
        via_cisco: true,
    });
    assert_eq!(ManagedSpec::parse_rule_line(&vm_spec.to_rule_line()), Some(vm_spec));
}

#[test]
fn unsupported_or_insecure_uris_are_rejected() {
    let cases = [
        // Legacy SS cipher
        "ss://aes-256-gcm:secret@203.0.113.10:8388",
        // Wrong SS2022 key length (16 bytes for aes-256-gcm)
        "ss://2022-blake3-aes-256-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@203.0.113.10:8388",
        // SS plugin unsupported
        "ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@203.0.113.10:8388?plugin=obfs",
        // VLESS non-reality
        "vless://11111111-2222-3333-4444-555555555555@proxy.example.net:443?security=tls&sni=proxy.example.net",
        // VLESS missing pbk
        "vless://11111111-2222-3333-4444-555555555555@proxy.example.net:443?security=reality&sni=www.example.com",
        // VLESS invalid short_id
        "vless://11111111-2222-3333-4444-555555555555@proxy.example.net:443?security=reality&sni=www.example.com&pbk=c3ByaW5nLXB1YmxpYy1rZXktMzItYnl0ZXMtZXhhbXA&sid=xyz!",
        // AnyTLS insecure=1
        "anytls://pw@proxy.example.net:9443?insecure=1",
        // TUIC allow_insecure=1
        "tuic://22222222-3333-4444-5555-666666666666:pw@proxy.example.net:8443?allow_insecure=1",
        // Duplicate query parameter
        "trojan://pw@proxy.example.net:443?sni=a.example&sni=b.example",
        // Trojan IP without pin or sni
        "trojan://pw@203.0.113.10:443",
        // Unsupported scheme
        "wireguard://key@203.0.113.10:51820",
    ];
    for uri in cases {
        assert!(link::parse(uri).is_err(), "must reject: {uri}");
    }
    // VMess non-WS or aid != 0 rejected
    let bad_vmess_aid = format!(
        "vmess://{}",
        crate::split_proxy::uri::base64_encode_std(
            br#"{"v":"2","add":"proxy.example.net","port":2053,"id":"33333333-4444-5555-6666-777777777777","aid":1,"net":"ws"}"#
        )
    );
    assert!(link::parse(&bad_vmess_aid).is_err());
    let bad_vmess_tcp = format!(
        "vmess://{}",
        crate::split_proxy::uri::base64_encode_std(
            br#"{"v":"2","add":"proxy.example.net","port":2053,"id":"33333333-4444-5555-6666-777777777777","aid":0,"net":"tcp"}"#
        )
    );
    assert!(link::parse(&bad_vmess_tcp).is_err());
}

#[test]
fn redact_uris_masks_all_nine_schemes() {
    let line = "err trojan://s3cret@h:443 vless://11111111-2222-3333-4444-555555555555@h:8443 anytls://a@h:9443 ss://2022-blake3-aes-128-gcm:key@h:8388 tuic://u:p@h:8443 vmess://eyJpZCI6InNlY3JldCJ9 hy2://pw@h:443";
    let clean = redact_uris(line);
    for secret in ["s3cret", "11111111", "eyJpZCI6", "key@h", "u:p@"] {
        assert!(!clean.contains(secret), "leaked {secret} in {clean}");
    }
    assert!(clean.contains("trojan://[REDACTED]"));
    assert!(clean.contains("vless://[REDACTED]"));
    assert!(clean.contains("vmess://[REDACTED]"));
}

#[test]
fn build_engine_config_is_allowlisted_loopback_auth_and_fail_closed() {
    let pin = "ab".repeat(32);
    let ip = std::net::Ipv4Addr::new(203, 0, 113, 10);
    let hy_spec = ManagedSpec::Hysteria2(hysteria2::HysteriaSpec {
        host: "proxy.example.net".into(),
        ports: "443,20000-20010".into(),
        auth: "hy2-secret".into(),
        sni: Some("cdn.example.net".into()),
        pin_sha256: Some(pin.clone()),
        obfs: Some("salamander".into()),
        obfs_password: Some("obfs-pw".into()),
        ech: Some("AABBCC==".into()),
        up_mbps: Some(25),
        down_mbps: Some(100),
        hop_secs: Some(30),
    });
    let tj_spec = ManagedSpec::Trojan(trojan::TrojanSpec {
        host: "proxy.example.net".into(),
        port: 443,
        password: "tj-secret".into(),
        sni: Some("proxy.example.net".into()),
        pin_sha256: Some(pin),
        via_cisco: true,
    });
    let entrances = vec![
        BuiltEntrance {
            inbound_tag: "in-0".into(),
            outbound_tag: "out-0".into(),
            listen_port: 19001,
            username: "0123456789abcdef".into(),
            password: "0123456789abcdef0123456789abcdef".into(),
            resolved_ip: ip,
            bind_interface: None,
            spec: hy_spec,
        },
        BuiltEntrance {
            inbound_tag: "in-1".into(),
            outbound_tag: "out-1".into(),
            listen_port: 19002,
            username: "fedcba9876543210".into(),
            password: "fedcba9876543210fedcba9876543210".into(),
            resolved_ip: ip,
            bind_interface: None,
            spec: tj_spec.clone(),
        },
        BuiltEntrance {
            inbound_tag: "in-1-tunnel".into(),
            outbound_tag: "out-1-tunnel".into(),
            listen_port: 19003,
            username: "1122334455667788".into(),
            password: "11223344556677881122334455667788".into(),
            resolved_ip: ip,
            bind_interface: Some("utun9".into()),
            spec: tj_spec,
        },
    ];
    let json = build_engine_config(&entrances);
    let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
    // Never emits direct outbound; final is reject.
    let outbounds = parsed["outbounds"].as_array().unwrap();
    assert!(!outbounds.iter().any(|o| o["type"] == "direct"));
    assert_eq!(parsed["route"]["final"], "reject");
    assert_eq!(parsed["inbounds"].as_array().unwrap().len(), 3);
    for inbound in parsed["inbounds"].as_array().unwrap() {
        assert_eq!(inbound["type"], "socks");
        assert_eq!(inbound["listen"], "127.0.0.1");
        let users = inbound["users"].as_array().unwrap();
        assert_eq!(users.len(), 1);
        assert!(users[0]["username"].as_str().unwrap().len() >= 16);
        assert!(users[0]["password"].as_str().unwrap().len() >= 24);
    }
    // Check Hysteria2 server_ports uses ':' syntax and ECH is PEM-wrapped.
    let hy_out = outbounds.iter().find(|o| o["tag"] == "out-0").unwrap();
    assert_eq!(hy_out["server_ports"], serde_json::json!(["443:443", "20000:20010"]));
    let expected_pin_b64 = crate::split_proxy::uri::base64_encode_std(&[0xab; 32]);
    assert_eq!(hy_out["tls"]["certificate_sha256"], serde_json::json!([expected_pin_b64]));
    assert!(hy_out["tls"]["ech"]["config"][0].as_str().unwrap().contains("BEGIN ECH CONFIGS"));
    // Check Trojan spare_idle_timeout and tunnel bind_interface.
    let tj_out = outbounds.iter().find(|o| o["tag"] == "out-1").unwrap();
    assert_eq!(tj_out["spare_idle_timeout"], "30s");
    let tj_tun = outbounds.iter().find(|o| o["tag"] == "out-1-tunnel").unwrap();
    assert_eq!(tj_tun["bind_interface"], "utun9");
    assert_eq!(tj_tun["spare_idle_timeout"], "30s");
}

#[test]
fn stderr_classification_and_repeat_folding() {
    assert_eq!(
        classify_stderr_line("certificate sha256 mismatch"),
        Some("证书对不上（服务端证书校验失败）")
    );
    assert_eq!(
        classify_stderr_line("authentication failed"),
        Some("认证失败（密码或凭据不对）")
    );
    assert_eq!(classify_stderr_line("address already in use"), Some("port-conflict"));
    assert_eq!(
        classify_stderr_line("permission denied"),
        Some("代理组件权限不足，无法启动")
    );

    let repeats = Repeats::default();
    let t0 = std::time::Instant::now();
    assert_eq!(repeats.admit(0, "服务器没回应", t0), Some(0));
    assert_eq!(repeats.admit(0, "服务器没回应", t0 + std::time::Duration::from_secs(5)), None);
    assert_eq!(repeats.admit(0, "服务器没回应", t0 + std::time::Duration::from_secs(601)), Some(1));
}

#[test]
fn managed_kind_labels_and_udp_flags() {
    assert!(ManagedKind::Hysteria2.carries_udp());
    assert!(ManagedKind::Trojan.carries_udp());
    assert!(ManagedKind::Vless.carries_udp());
    assert!(ManagedKind::AnyTls.carries_udp());
    assert!(ManagedKind::Ss2022.carries_udp());
    assert!(ManagedKind::Tuic.carries_udp());
    assert!(!ManagedKind::Vmess.carries_udp());
}

#[test]
fn root_refuses_to_start_without_valid_nobody() {
    use super::process::resolve_nobody_with;
    assert!(resolve_nobody_with(true, || None).is_err());
    assert!(resolve_nobody_with(true, || Some((0, 0))).is_err());
    assert!(resolve_nobody_with(true, || Some((0, 65534))).is_err());
    assert!(resolve_nobody_with(true, || Some((65534, 0))).is_err());
    assert_eq!(
        resolve_nobody_with(true, || Some((65534, 65534))),
        Ok(Some((65534, 65534)))
    );
    assert_eq!(resolve_nobody_with(false, || None), Ok(None));
}

#[test]
fn is_alive_never_swallows_exit_status_from_try_exited() {
    use super::process::GenerationLease;
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.args(["-c", "exit 42"]);
    let child = crate::child_io::spawn(&mut cmd).expect("spawn sh");
    let lease = GenerationLease::new(1, child);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while lease.is_alive() {
        assert!(std::time::Instant::now() < deadline, "child did not exit");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // Even after is_alive() observed the exit and returned false, try_exited()
    // MUST still return the cached ExitStatus so the crash monitor never misses it.
    let status = lease.try_exited().expect("try_exited must still observe cached status");
    assert_eq!(status.code(), Some(42));
}

#[test]
fn verify_entrances_rejects_hijacked_port_without_sending_credentials() {
    use super::process::{verify_entrances_ready, GenerationLease};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    let decoy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let decoy_port = decoy.local_addr().unwrap().port();
    decoy.set_nonblocking(true).unwrap();
    let received_any = Arc::new(AtomicBool::new(false));
    let received_c = received_any.clone();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = stop.clone();
    let decoy_thread = std::thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            if decoy.accept().is_ok() {
                received_c.store(true, Ordering::SeqCst);
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });

    // Spawn an unrelated child that is NOT listening on decoy_port.
    let mut cmd = std::process::Command::new("/bin/sleep");
    cmd.arg("5");
    let child = crate::child_io::spawn(&mut cmd).expect("spawn sleep");
    let lease = GenerationLease::new(2, child);
    let last_err = Mutex::new(None);
    let res = verify_entrances_ready(
        &lease,
        &[(decoy_port, "secret-user".into(), "secret-pass".into())],
        &last_err,
        std::time::Duration::from_secs(2),
    );
    lease.terminate_now();
    stop.store(true, Ordering::Relaxed);
    let _ = decoy_thread.join();

    assert_eq!(res, Err("port-conflict"), "hijacked port must return port-conflict");
    assert!(
        !received_any.load(Ordering::SeqCst),
        "must NEVER connect or send credentials to a port owned by another process"
    );
}

#[test]
fn strict_uri_and_rule_rejections_cover_duplicates_aliases_and_unsupported_params() {
    use crate::split_proxy::link;
    use crate::split_proxy::uri::base64_encode_std;
    use crate::split_proxy::uri::vmess;

    let encode_vmess = |json: &str| format!("vmess://{}", base64_encode_std(json.as_bytes()));

    // 1. VMess v2 JSON duplicate keys (exact & case-insensitive alias) must be rejected.
    let dup_tls = encode_vmess(
        r#"{"v":"2","ps":"dup","add":"vmess.example","port":"2053","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","type":"none","path":"/ws","tls":"tls","tls":""}"#,
    );
    assert!(vmess::parse_uri(&dup_tls).is_err(), "duplicate JSON key tls must fail");
    assert!(link::parse(&dup_tls).is_err(), "link::parse must reject duplicate JSON key tls");

    let dup_pin_case = encode_vmess(&format!(
        r#"{{"v":"2","add":"vmess.example","port":2053,"id":"11111111-2222-3333-4444-555555555555","net":"ws","tls":"tls","pinSHA256":"{}","pinsha256":"{}"}}"#,
        "aa".repeat(32),
        "bb".repeat(32)
    ));
    assert!(vmess::parse_uri(&dup_pin_case).is_err(), "pinSHA256 + pinsha256 alias duplicate must fail");

    let dup_insecure_alias = encode_vmess(
        r#"{"v":"2","add":"vmess.example","port":2053,"id":"11111111-2222-3333-4444-555555555555","net":"ws","allowInsecure":false,"skip-cert-verify":false}"#,
    );
    assert!(vmess::parse_uri(&dup_insecure_alias).is_err(), "allowInsecure + skip-cert-verify alias duplicate must fail");

    // 2. VMess v2 JSON unsupported non-empty alpn / fp must fail (empty still allowed).
    let vmess_alpn = encode_vmess(
        r#"{"v":"2","add":"vmess.example","port":2053,"id":"11111111-2222-3333-4444-555555555555","net":"ws","tls":"tls","alpn":"h2"}"#,
    );
    assert!(vmess::parse_uri(&vmess_alpn).is_err(), "VMess non-empty alpn must fail");
    let vmess_fp = encode_vmess(
        r#"{"v":"2","add":"vmess.example","port":2053,"id":"11111111-2222-3333-4444-555555555555","net":"ws","tls":"tls","fp":"madeUp"}"#,
    );
    assert!(vmess::parse_uri(&vmess_fp).is_err(), "VMess non-empty fp must fail");
    let vmess_empty_alpn_fp = encode_vmess(
        r#"{"v":"2","add":"vmess.example","port":2053,"id":"11111111-2222-3333-4444-555555555555","net":"ws","tls":"tls","alpn":"","fp":""}"#,
    );
    assert!(vmess::parse_uri(&vmess_empty_alpn_fp).is_ok(), "VMess empty alpn/fp should still parse");

    // 3. VMess edit/display URI: malformed tls, non-TLS + sni/pin, unsupported alpn/fp must fail.
    assert!(link::parse("vmess://vmess.example:2053?tls=malformed&sni=ws.example.net").is_err());
    assert!(link::parse("vmess://vmess.example:2053?tls=0&sni=ws.example.net").is_err());
    assert!(link::parse("vmess://vmess.example:2053?sni=ws.example.net").is_err());
    assert!(link::parse("vmess://vmess.example:2053?tls=1&alpn=h2").is_err());
    assert!(link::parse("vmess://vmess.example:2053?tls=1&fp=madeUp").is_err());
    assert!(link::parse("vmess://vmess.example:2053?type=none&headerType=none").is_err());
    // Valid WSS display URI + valid UUID@ display URI still work.
    let ok_wss = link::parse("vmess://11111111-2222-3333-4444-555555555555@vmess.example:2053?net=ws&scy=auto&tls=1&sni=ws.example.net").unwrap();
    assert_eq!(ok_wss.tls, Some(true));
    assert_eq!(ok_wss.uuid.as_deref(), Some("11111111-2222-3333-4444-555555555555"));

    // 4. VMess plaintext summary must NOT imply encryption when scy=none/zero.
    for scy in ["none", "zero"] {
        let plain = encode_vmess(&format!(
            r#"{{"v":"2","add":"vmess.example","port":2053,"id":"11111111-2222-3333-4444-555555555555","net":"ws","scy":"{scy}","tls":""}}"#
        ));
        let parsed = vmess::parse_uri(&plain).unwrap();
        assert!(parsed.summary.contains("无加密"), "summary for scy={scy} should state 无加密: {}", parsed.summary);
    }

    // 5. Trojan / TUIC / AnyTLS / HY2 / VLESS unsupported non-empty params & alias duplicates.
    assert!(link::parse("trojan://pw@t.example:443?alpn=h2").is_err());
    assert!(link::parse("trojan://pw@t.example:443?fp=madeUp").is_err());
    assert!(link::parse("trojan://pw@t.example:443?headerType=http").is_err());
    assert!(link::parse("trojan://pw@t.example:443?sni=a.example&peer=b.example").is_err());
    assert!(link::parse("trojan://pw@t.example:443?allowInsecure=0&insecure=0").is_err());
    assert!(link::parse("trojan://pw@t.example:443?alpn=&fp=&headerType=none").is_ok());
    assert!(link::parse("anytls://pw@a.example:9443?insecure=0&allowInsecure=0").is_err());
    assert!(link::parse("hy2://pw@h.example:443?insecure=0&allowInsecure=0").is_err());
    assert!(link::parse("tuic://11111111-2222-3333-4444-555555555555:pw@t.example:8443?allow_insecure=0&insecure=0").is_err());
    assert!(link::parse("tuic://11111111-2222-3333-4444-555555555555:pw@t.example:8443?reduce_rtt=1").is_err());
    assert!(link::parse("tuic://11111111-2222-3333-4444-555555555555:pw@t.example:8443?reduce_rtt=0").is_ok());

    // 6. Rule-line parser must reject duplicate keys/aliases and invalid VMess tls values.
    assert!(ManagedSpec::parse_rule_line("vmess vmess.example 2053 uuid=11111111-2222-3333-4444-555555555555 scy=auto wspath=%2F tls=1 tls=0").is_none());
    assert!(ManagedSpec::parse_rule_line("vmess vmess.example 2053 uuid=11111111-2222-3333-4444-555555555555 scy=auto wspath=%2F tls=malformed").is_none());
    assert!(ManagedSpec::parse_rule_line("trojan t.example 443 auth=pw sni=a.example sni=b.example").is_none());
    assert!(ManagedSpec::parse_rule_line("hysteria2 h.example 443 auth=pw obfs=salamander obfs_password=a obfs-password=b").is_none());
    assert!(ManagedSpec::parse_rule_line(&format!("hysteria2 h.example 443 auth=pw pin={} pinSHA256={}", "aa".repeat(32), "bb".repeat(32))).is_none());
    assert!(ManagedSpec::parse_rule_line("anytls a.example 9443 auth=pw auth=pw2").is_none());
    assert!(ManagedSpec::parse_rule_line("ss2022 s.example 8388 method=2022-blake3-aes-128-gcm auth=AAAAAAAAAAAAAAAAAAAAAA%3D%3D auth=BBBBBBBBBBBBBBBBBBBBBB%3D%3D").is_none());
    assert!(ManagedSpec::parse_rule_line("tuic t.example 8443 uuid=11111111-2222-3333-4444-555555555555 auth=pw cc=bbr cc=cubic").is_none());
    assert!(ManagedSpec::parse_rule_line("vless v.example 8443 uuid=11111111-2222-3333-4444-555555555555 sni=s.example pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA fp=chrome fp=firefox").is_none());
}

#[test]
fn active_managed_specs_skips_unreferenced_nodes_and_keeps_fallbacks() {
    let table = crate::split_proxy::Table::parse(&[
        "proxy:0 trojan primary.example 443 auth=pw0 sni=primary.example",
        "proxy:1 trojan backup.example 443 auth=pw1 sni=backup.example",
        "proxy:2 trojan orphan.example 443 auth=pw2 sni=orphan.example",
        "fallback:0:1",
        "via:0:full:site.example",
    ]);
    assert_eq!(table.managed_specs().len(), 3);
    let active = table.active_managed_specs();
    assert!(active.contains_key(&0), "ruled primary must stay active");
    assert!(active.contains_key(&1), "referenced fallback must stay active");
    assert!(!active.contains_key(&2), "unreferenced orphan managed node must be skipped");
}

#[test]
fn idle_retire_and_try_acquire_are_mutually_exclusive() {
    use std::sync::{Arc, Barrier};
    use std::time::Duration;

    // Window A: idle_watcher seals retirement before running terminate_now().
    // A concurrent Ready fast-path call to lease.try_acquire_stream() during
    // that exact window MUST observe None instead of binding to the dying lease.
    let mgr = super::ManagedManager::isolated_for_test();
    mgr.set_idle_release_for_test(Duration::from_millis(20));

    let entered_window = Arc::new(Barrier::new(2));
    let release_window = Arc::new(Barrier::new(2));
    let e_hook = entered_window.clone();
    let r_hook = release_window.clone();
    mgr.set_idle_hooks_for_test(
        None,
        Some(Arc::new(move || {
            e_hook.wait();
            r_hook.wait();
        })),
    );

    let lease = super::process::GenerationLease::dummy_for_test();
    let spec = ManagedSpec::Trojan(trojan::TrojanSpec {
        host: "t.example".into(),
        port: 443,
        password: "pw".into(),
        sni: Some("t.example".into()),
        pin_sha256: None,
        via_cisco: false,
    });
    mgr.install_test_lease(0, spec, lease.clone());

    // Wait until idle_watcher has sealed retirement and paused right before terminate_now().
    entered_window.wait();
    assert!(
        lease.try_acquire_stream().is_none(),
        "must never acquire a stream guard on a lease sealed for idle retirement"
    );
    assert_eq!(lease.active_streams(), 0);
    release_window.wait();

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while mgr.running_process_count() != 0 {
        assert!(std::time::Instant::now() < deadline, "idle watcher did not finish retirement");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn idle_watcher_never_misses_last_guard_drop_before_wait() {
    use std::sync::mpsc;
    use std::sync::Arc;
    use std::time::Duration;

    // Window B: idle_watcher observes active_streams == 1 and enters the hook
    // immediately before calling `idle_cv.wait(st)`. Another thread drops the
    // last guard concurrently. Because `on_idle` serializes on ManagerInner,
    // the notification cannot be lost and retirement must complete promptly.
    let mgr = super::ManagedManager::isolated_for_test();
    mgr.set_idle_release_for_test(Duration::from_millis(30));

    let lease = super::process::GenerationLease::dummy_for_test();
    let guard = lease.try_acquire_stream().expect("initial stream guard");

    let (tx, rx) = mpsc::channel();
    let tx = std::sync::Mutex::new(Some(tx));
    mgr.set_idle_hooks_for_test(
        Some(Arc::new(move || {
            if let Some(sender) = tx.lock().unwrap().take() {
                let _ = sender.send(());
            }
            // Give the dropper thread time to decrement active_streams to 0 and
            // block on ManagerInner before we enter `idle_cv.wait(st)`.
            std::thread::sleep(Duration::from_millis(40));
        })),
        None,
    );

    let dropper = std::thread::spawn(move || {
        rx.recv_timeout(Duration::from_secs(2))
            .expect("watcher did not reach pre-wait hook");
        drop(guard);
    });

    let spec = ManagedSpec::Trojan(trojan::TrojanSpec {
        host: "t.example".into(),
        port: 443,
        password: "pw".into(),
        sni: Some("t.example".into()),
        pin_sha256: None,
        via_cisco: false,
    });
    mgr.install_test_lease(0, spec, lease);

    dropper.join().unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while mgr.running_process_count() != 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "lost wakeup: idle watcher stalled after last guard dropped before wait"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn route_via_same_route_rejects_same_index_node_or_credential_change() {
    use crate::split_proxy::{Kind, RouteVia, Server};
    use std::sync::Arc;

    let spec_a = Arc::new(ManagedSpec::Trojan(trojan::TrojanSpec {
        host: "a.example".into(),
        port: 443,
        password: "pw-a".into(),
        sni: Some("a.example".into()),
        pin_sha256: None,
        via_cisco: false,
    }));
    let spec_b = Arc::new(ManagedSpec::Trojan(trojan::TrojanSpec {
        host: "a.example".into(),
        port: 443,
        password: "pw-b".into(),
        sni: Some("a.example".into()),
        pin_sha256: None,
        via_cisco: false,
    }));
    let srv1 = Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: 10001, auth: None, via_cisco: false, bind_interface: None };
    let srv2 = Server { kind: Kind::Socks5, host: "127.0.0.1".into(), port: 10002, auth: None, via_cisco: false, bind_interface: None };

    let standby_a = RouteVia::ManagedStandby { index: 0, health_key: None, managed_spec: Some(spec_a.clone()) };
    let proxy_a = RouteVia::Proxy { server: srv1.clone(), index: 0, health_key: None, managed_spec: Some(spec_a.clone()) };
    let proxy_a2 = RouteVia::Proxy { server: srv2, index: 0, health_key: None, managed_spec: Some(spec_a) };
    let standby_b = RouteVia::ManagedStandby { index: 0, health_key: None, managed_spec: Some(spec_b.clone()) };
    let proxy_b = RouteVia::Proxy { server: srv1.clone(), index: 0, health_key: None, managed_spec: Some(spec_b) };
    let native_0 = RouteVia::Proxy { server: srv1, index: 0, health_key: None, managed_spec: None };

    // Same index + identical spec matches across Standby <-> Proxy transitions.
    assert!(standby_a.same_route(&proxy_a));
    assert!(proxy_a.same_route(&proxy_a2));
    // Same index with rotated password or switched to native MUST NOT match.
    assert!(!standby_a.same_route(&standby_b));
    assert!(!proxy_a.same_route(&standby_b));
    assert!(!proxy_a.same_route(&proxy_b));
    assert!(!proxy_a.same_route(&native_0));
    assert!(!standby_a.same_route(&native_0));
}

#[test]
fn sync_on_path_with_local_ip_revokes_live_entrance_when_same_network_local_ip_changes() {
    use crate::split_proxy::{Routing, Table};
    use std::collections::BTreeMap;

    let mgr = super::ManagedManager::isolated_for_test();
    let spec = ManagedSpec::Trojan(trojan::TrojanSpec {
        host: "t.example".into(),
        port: 443,
        password: "pw".into(),
        sni: Some("t.example".into()),
        pin_sha256: None,
        via_cisco: false,
    });
    let mut specs = BTreeMap::new();
    specs.insert(0, spec.clone());
    let routing = Routing::new(Table::default());

    let lease = super::process::GenerationLease::dummy_for_test();
    mgr.install_test_lease(0, spec.clone(), lease);

    // First sync binds (en0, 192.168.127.1) + local IP .2 -> keeps live entrance.
    mgr.sync_on_path_with_local_ip(
        specs.clone(),
        routing.clone(),
        None,
        Some(("en0", "192.168.127.1")),
        Some("192.168.127.2"),
        None,
    );
    assert!(
        mgr.running_socks_for(&spec).is_some(),
        "initial sync on same local IP must keep running managed entrance"
    );

    // Same interface + same gateway + SAME local IP -> still reuses live entrance.
    mgr.sync_on_path_with_local_ip(
        specs.clone(),
        routing.clone(),
        None,
        Some(("en0", "192.168.127.1")),
        Some("192.168.127.2"),
        None,
    );
    assert!(
        mgr.running_socks_for(&spec).is_some(),
        "unchanged local IP must reuse live managed entrance"
    );

    // Same interface + same gateway + DIFFERENT local IP (DHCP renewal) ->
    // MUST revoke the old-source-IP entrance so sockets do not hang until timeout.
    mgr.sync_on_path_with_local_ip(
        specs,
        routing,
        None,
        Some(("en0", "192.168.127.1")),
        Some("192.168.127.12"),
        None,
    );
    assert!(
        mgr.running_socks_for(&spec).is_none(),
        "same-network local IP change must revoke stale-source-IP managed entrance"
    );
}

/// R4-5 (review4-a): When `reconcile_worker` sees `fingerprints.is_empty()`
/// while terminating a running generation whose child ignores SIGTERM briefly,
/// it MUST drop `LockRank::SplitProxyManaged` (`inner`) BEFORE `terminate_now()`
/// so concurrent disconnect/status/stream-drop callers are not blocked for 2 s.
#[test]
fn r4_5_empty_fingerprints_drops_manager_lock_before_terminating_child() {
    use super::{configure_binary, reconcile_worker, GenerationLease, HostResolver, ManagedManager};
    use crate::split_proxy::{Routing, Table};
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let fake_bin = dir.path().join("fake-proxy");
    // Dummy executable just to pass `resolve_verified_binary` (non-root mode).
    std::fs::write(&fake_bin, "#!/bin/sh\nexit 0\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&fake_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    configure_binary(fake_bin, None, true);

    // Spawn a real child that confirms `trap '' TERM` is armed before reconcile runs,
    // so `terminate_now()` sleeps ~2 s before SIGKILL.
    let ready_file = dir.path().join("term-trapped");
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.args([
        "-c",
        &format!(
            "trap '' TERM; touch '{}'; while :; do sleep 0.2; done",
            ready_file.display()
        ),
    ]);
    let child = crate::child_io::spawn(&mut cmd).unwrap();
    let ready_deadline = Instant::now() + Duration::from_secs(2);
    while !ready_file.exists() && Instant::now() < ready_deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(ready_file.exists(), "child armed SIGTERM trap");
    let lease = GenerationLease::new(1, child);

    let mgr = ManagedManager::isolated_for_test();
    let mk_spec = |host: &str| {
        ManagedSpec::Trojan(trojan::TrojanSpec {
            host: host.into(),
            port: 443,
            password: "pw".into(),
            sni: Some(host.into()),
            pin_sha256: None,
            via_cisco: false,
        })
    };
    let spec = mk_spec("proxy.example");
    mgr.install_test_lease(1, spec.clone(), lease);

    // Replace with an unresolvable hostname while the SIGTERM-ignoring child is running.
    let bad_spec = mk_spec("unresolvable.invalid");
    let mut specs = BTreeMap::new();
    specs.insert(1, bad_spec);
    let routing = Routing::new(Table::default());
    let empty_resolver: HostResolver = Arc::new(|_| Vec::new());

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let inner = Arc::clone(&mgr.inner);
    let ready_cv = Arc::clone(&mgr.ready_cv);
    let idle_cv = Arc::clone(&mgr.idle_cv);
    let rev = {
        let mut st = inner.lock().unwrap();
        st.specs = specs.clone();
        st.desired_rev += 1;
        st.reconciling_rev = Some(st.desired_rev);
        st.desired_rev
    };
    let worker = std::thread::spawn(move || {
        reconcile_worker(
            inner,
            ready_cv,
            idle_cv,
            rev,
            2,
            specs,
            routing,
            Some(empty_resolver),
            None,
        );
        let _ = done_tx.send(());
    });

    // Give the worker 150 ms to reach `fingerprints.is_empty()` and start `terminate_now()` (~2 s).
    std::thread::sleep(Duration::from_millis(150));
    let t0 = Instant::now();
    let _count = mgr.running_process_count();
    let lock_wait = t0.elapsed();
    let _ = done_rx.recv_timeout(Duration::from_secs(5));
    let _ = worker.join();
    assert!(
        lock_wait < Duration::from_millis(400),
        "R4-5: ManagerInner lock was held across terminate_now() for {lock_wait:?}"
    );
}
