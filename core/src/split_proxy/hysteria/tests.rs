use super::*;

#[test]
fn stalled_peer_reports_only_the_authentication_attempt_failure() {
    let failed = r#"{"msg":"failed to initialize client","error":"connect error: connection refused"}"#;
    assert_eq!(authentication_failure(failed), Some("服务器没回应"));
    let refused = r#"{"msg":"failed to initialize client","error":"authentication error"}"#;
    assert_eq!(authentication_failure(refused), Some("密码不对"));
    let local_error = r#"{"msg":"failed to load client config","error":"permission denied"}"#;
    assert_eq!(authentication_failure(local_error), None);
}

#[test]
fn uri_parses_all_supported_parameters_and_defaults() {
    let u = parse_uri(
        "hy2://user%3Ap%40ss@203.0.113.10:443,20000-50000/?sni=edge.example.com&pinSHA256=AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99&obfs=salamander&obfs-password=ob%20fs&ech=QUJDRA==&upmbps=50&downmbps=200&hop=15#%E7%A4%BA%E4%BE%8B%E8%8A%82%E7%82%B9",
    )
    .expect("valid uri");
    assert_eq!(u.host, "203.0.113.10");
    assert_eq!(u.ports, "443,20000-50000");
    assert_eq!(u.first_port, 443);
    assert!(u.has_port_hopping);
    assert_eq!(u.auth.as_deref(), Some("user:p@ss"));
    assert_eq!(u.sni.as_deref(), Some("edge.example.com"));
    assert_eq!(
        u.pin_sha256.as_deref(),
        Some("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899")
    );
    assert_eq!(u.obfs.as_deref(), Some("salamander"));
    assert_eq!(u.obfs_password.as_deref(), Some("ob fs"));
    assert_eq!(u.ech.as_deref(), Some("QUJDRA=="));
    assert_eq!(u.up_mbps, Some(50));
    assert_eq!(u.down_mbps, Some(200));
    assert_eq!(u.hop_secs, Some(15));
    assert_eq!(u.name.as_deref(), Some("示例节点"));
    assert!(u.summary.contains("Hysteria2"));
    assert!(u.summary.contains("端口跳跃（每 15 秒）"));
    assert!(u.summary.contains("证书指纹已固定"));
    assert!(u.summary.contains("salamander 混淆"));
    assert!(u.summary.contains("上 50 / 下 200 Mbps"));

    // Default port 443 & gecko obfs
    let d = parse_uri("hysteria2://pw@proxy.example.com/?obfs=gecko&obfs-password=gp").expect("default port");
    assert_eq!(d.ports, "443");
    assert_eq!(d.first_port, 443);
    assert!(!d.has_port_hopping);
    assert_eq!(d.obfs.as_deref(), Some("gecko"));
}

#[test]
fn uri_refuses_insecure_ipv6_ip_without_sni_or_pin_and_unsupported() {
    assert!(parse_uri("hy2://pw@proxy.example.com:443/?insecure=1")
        .unwrap_err()
        .contains("pinSHA256"));
    assert!(parse_uri("hy2://pw@proxy.example.com:443/?insecure=true")
        .unwrap_err()
        .contains("insecure"));
    assert!(parse_uri("hy2://pw@proxy.example.com:443/?insecure=0").is_ok());

    // IP without sni requires pinSHA256
    assert!(parse_uri("hy2://pw@203.0.113.10:443").unwrap_err().contains("pinSHA256"));
    let pin = "0".repeat(64);
    assert!(parse_uri(&format!("hy2://pw@203.0.113.10:443/?pinSHA256={pin}")).is_ok());
    assert!(parse_uri("hy2://pw@203.0.113.10:443/?sni=edge.example.com").is_ok());

    // IPv6 refused
    assert!(parse_uri("hy2://pw@[2001:db8::1]:443").unwrap_err().contains("IPv6"));
    // Realm refused
    assert!(parse_uri("hysteria2+realm://tok@rendezvous.example.com/room?auth=pw")
        .unwrap_err()
        .contains("不支持"));
    // Unsupported params never silently dropped
    assert!(parse_uri("hy2://pw@proxy.example.com:443/?ca=/tmp/ca.pem")
        .unwrap_err()
        .contains("不支持"));
    assert!(parse_uri("hy2://pw@proxy.example.com:443/?unknown=1")
        .unwrap_err()
        .contains("不支持：unknown"));
    assert!(parse_uri("hy2://pw@proxy.example.com:443/?hop=4")
        .unwrap_err()
        .contains("至少 5 秒"));
    assert!(parse_uri("hy2://pw@proxy.example.com:50000-20000")
        .unwrap_err()
        .contains("大于"));
}

#[test]
fn rule_line_round_trip_and_config_generation_keep_secrets_safe() {
    let pin = "ab".repeat(32);
    let spec = HysteriaSpec {
        host: "proxy.example.com".into(),
        ports: "20000-50000".into(),
        auth: "sec ret%1:2".into(),
        sni: Some("cdn.example.com".into()),
        pin_sha256: Some(pin.clone()),
        obfs: Some("salamander".into()),
        obfs_password: Some("obfs pw".into()),
        ech: Some("QUJD".into()),
        up_mbps: Some(50),
        down_mbps: Some(200),
        hop_secs: Some(20),
    };
    let line = spec.to_rule_line();
    assert_eq!(HysteriaSpec::parse_rule_line(&line), Some(spec.clone()));
    // Debug never exposes passwords
    let dbg = format!("{spec:?}");
    assert!(!dbg.contains("sec ret") && !dbg.contains("obfs pw"));

    // Old Server::parse refuses hysteria2 (fail closed on older service)
    assert!(Server::parse(&line).is_none());

    // Client JSON puts resolved IP in server and keeps sni separate
    let json_str = spec.client_config_json(Ipv4Addr::new(203, 0, 113, 10), 18080, "u1", "p1");
    let v: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(v["server"], "203.0.113.10:20000-50000");
    assert_eq!(v["tls"]["sni"], "cdn.example.com");
    assert_eq!(v["tls"]["insecure"], true, "pinSHA256 enables VerifyPeerCertificate for self-signed certs");
    assert_eq!(v["tls"]["pinSHA256"], pin);
    let mut no_pin = spec.clone();
    no_pin.pin_sha256 = None;
    let v2: serde_json::Value =
        serde_json::from_str(&no_pin.client_config_json(Ipv4Addr::new(203, 0, 113, 10), 18080, "u1", "p1")).unwrap();
    assert_eq!(v2["tls"]["insecure"], false, "without pinSHA256, strict CA verification is always enforced");
    assert_eq!(v["tls"]["ech"], "QUJD");
    assert_eq!(v["obfs"]["type"], "salamander");
    assert_eq!(v["obfs"]["salamander"]["password"], "obfs pw");
    assert_eq!(v["transport"]["udp"]["hopInterval"], "20s");
    assert_eq!(v["bandwidth"]["up"], "50 mbps");
    assert_eq!(v["bandwidth"]["down"], "200 mbps");
    assert_eq!(v["socks5"]["listen"], "127.0.0.1:18080");
    assert_eq!(v["fastOpen"], true, "no wait for the server's reply per connection (§70.7)");
    assert_eq!(v["socks5"]["username"], "u1");
    assert_eq!(v["socks5"]["password"], "p1");
    assert_eq!(v["socks5"]["disableUDP"], false);
}

#[test]
fn error_classification_and_redaction() {
    assert_eq!(
        parse_log_line(r#"{"level":"info","msg":"SOCKS5 server listening","addr":"127.0.0.1:1234"}"#),
        LogEvent::Ready
    );
    assert_eq!(
        parse_log_line(r#"{"level":"fatal","msg":"failed to initialize client","error":"authentication error, HTTP status code: 404"}"#),
        LogEvent::Failure("密码不对")
    );
    assert_eq!(
        parse_log_line(r#"{"level":"fatal","msg":"failed to initialize client","error":"connect error: no certificate matches the pinned hash"}"#),
        LogEvent::Failure("证书对不上")
    );
    assert_eq!(
        parse_log_line(r#"{"level":"fatal","msg":"failed to initialize client","error":"connect error: x509: certificate signed by unknown authority"}"#),
        LogEvent::Failure("证书对不上")
    );
    assert_eq!(
        parse_log_line(r#"{"level":"fatal","msg":"failed to initialize client","error":"connect error: timeout: no recent network activity"}"#),
        LogEvent::Failure("UDP 出不去")
    );
    assert_eq!(
        parse_log_line(r#"{"level":"fatal","msg":"failed to initialize client","error":"connect error: write udp: operation not permitted"}"#),
        LogEvent::Failure("UDP 出不去")
    );
    assert_eq!(
        parse_log_line(r#"{"level":"fatal","msg":"failed to initialize client","error":"connect error: read udp: connection refused"}"#),
        LogEvent::Failure("服务器没回应")
    );
    // Benign quic-go buffer warning ignored
    assert_eq!(
        parse_log_line("failed to sufficiently increase receive buffer size (was: 208 kiB, wanted: 7168 kiB)"),
        LogEvent::Ignore
    );

    let redacted = redact_log_line(
        "uri=hysteria2://mysecret@203.0.113.10:443/?obfs-password=obfspw auth=mysecret",
        &["mysecret", "obfspw"],
    );
    assert!(!redacted.contains("mysecret") && !redacted.contains("obfspw") && !redacted.contains("203.0.113.10"));
}

#[test]
fn supervisor_plan_start_keep_on_handover_backoff_and_stop() {
    let mut plan = SupervisorPlan::new();
    let spec = HysteriaSpec {
        host: "proxy.example.com".into(),
        ports: "443".into(),
        auth: "pw".into(),
        sni: None,
        pin_sha256: None,
        obfs: None,
        obfs_password: None,
        ech: None,
        up_mbps: None,
        down_mbps: None,
        hop_secs: None,
    };
    let ip = Some(Ipv4Addr::new(203, 0, 113, 10));
    let mut desired = BTreeMap::new();
    desired.insert(0, (spec.clone(), ip));

    // Start
    let a1 = plan.sync(&desired);
    assert_eq!(a1, vec![SlotAction::Start { index: 0, generation: 1 }]);

    // Handover then re-sync with same spec & IP: kept alive, no restart!
    let t0 = Instant::now();
    plan.begin_handover(t0, Duration::from_secs(15));
    assert!(plan.expire_handover(t0 + Duration::from_secs(5)).is_empty());
    assert!(plan.sync(&desired).is_empty(), "unchanged spec kept across handover");

    // Unexpected exit -> backoff 1s, 2s, 5s...
    assert_eq!(plan.on_exit(0, 1, Some("UDP 出不去".into()), t0), Some(Duration::from_secs(1)));
    assert!(plan.due_retries(t0 + Duration::from_millis(500)).is_empty());
    let retry1 = plan.due_retries(t0 + Duration::from_secs(1));
    assert_eq!(retry1, vec![SlotAction::Start { index: 0, generation: 2 }]);
    assert_eq!(plan.on_exit(0, 2, None, t0 + Duration::from_secs(1)), Some(Duration::from_secs(2)));
    let retry2 = plan.due_retries(t0 + Duration::from_secs(3));
    assert_eq!(retry2, vec![SlotAction::Start { index: 0, generation: 3 }]);
    // Ready resets backoff to 1s
    plan.on_ready(0, 3);
    assert_eq!(plan.on_exit(0, 3, None, t0 + Duration::from_secs(10)), Some(Duration::from_secs(1)));

    // Handover expiry stops all
    plan.begin_handover(t0 + Duration::from_secs(10), Duration::from_secs(15));
    let stopped = plan.expire_handover(t0 + Duration::from_secs(26));
    assert_eq!(stopped.len(), 1);
    assert!(plan.is_empty());
}
