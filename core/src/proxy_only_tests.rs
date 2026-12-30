#[test]
fn only_a_busy_dns_socket_retries_proxy_startup() {
    assert_eq!(super::startup_retry_ms(super::PORT_BUSY), 2_000);
    assert_eq!(super::startup_retry_ms(super::DNS_FAILED), 0);
    assert_eq!(super::startup_retry_ms(super::REDIRECT_FAILED), 0);
}

use super::*;
use std::net::UdpSocket;
use std::time::Duration;

fn query(name: &str) -> Vec<u8> {
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') { q.push(label.len() as u8); q.extend_from_slice(label.as_bytes()); }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

fn ask(port: u16, name: &str) -> Option<Vec<Ipv4Addr>> {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    s.send_to(&query(name), ("127.0.0.1", port)).unwrap();
    let mut buf = [0u8; 512];
    let n = s.recv(&mut buf).ok()?;
    Some(crate::dns_forwarder::ipv4_answers(&buf[..n]))
}

/// A local "network DNS" answering 203.0.113.9 for everything.
fn upstream() -> (u16, std::sync::mpsc::Receiver<String>) {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = s.local_addr().unwrap().port();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = s.recv_from(&mut buf) {
            let q = &buf[..n];
            let mut i = 12; let mut labels = Vec::new();
            while q[i] != 0 { let l = q[i] as usize; labels.push(String::from_utf8_lossy(&q[i + 1..i + 1 + l]).to_string()); i += l + 1; }
            let _ = tx.send(labels.join("."));
            let mut out = q[..2].to_vec();
            out.extend_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
            out.extend_from_slice(&q[12..i + 5]);
            out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 203, 0, 113, 9]);
            let _ = s.send_to(&out, from);
        }
    });
    (port, rx)
}

#[test]
fn runs_only_when_wanted_and_nothing_else_owns_the_proxies() {
    assert!(should_run(true, false));
    assert!(!should_run(false, false));
    assert!(!should_run(true, true), "the own connection's split runs them");
}

#[test]
fn the_dns_entry_is_ours_alone_and_only_dns() {
    let on = dns_script(true);
    assert!(on.contains("State:/Network/Service/AlwaysConnect-Proxy/DNS"));
    assert!(on.contains("ServerAddresses * 127.0.0.1") && on.contains("SupplementalMatchDomains * \"\""));
    assert!(!on.contains("IPv4") && !on.contains("OverridePrimary"), "never a primary service or a route");
    assert_eq!(dns_script(false), "open\nremove State:/Network/Service/AlwaysConnect-Proxy/DNS\nclose\n");
}

#[test]
fn proxied_names_get_our_address_and_the_rest_ask_the_local_network() {
    // §69.20: with Cisco off, names of proxied sites never reach any
    // DNS server; every other name is asked of the local network's.
    let (upstream_port, asked) = upstream();
    let dir = std::env::temp_dir().join(format!("ac-proxy-only-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let lines = vec!["proxy:0 socks5 192.0.2.5 1080".to_string(), "via:0:proxied.example".to_string()];
    let listen = 25353;
    let lo = if cfg!(target_os = "macos") { "lo0" } else { "lo" };
    let mut session = ProxyOnly::start_inner(
        lines,
        Network { interface: Some(lo.into()), gateway: None, dns: vec![format!("127.0.0.1:{upstream_port}")], default_interface: None, local_ip: None },
        &dir, "B1".into(), listen, true, None, None, Arc::new(|_| true), true,
    ).expect("started");
    let proxied = ask(listen, "www.proxied.example").expect("answered");
    assert!(proxied.len() == 1 && crate::split_proxy::is_fake(proxied[0]), "our address: {proxied:?}");
    assert!(asked.try_recv().is_err(), "the proxied name was asked of no server");
    assert_eq!(ask(listen, "plain.example").expect("answered"), vec![Ipv4Addr::new(203, 0, 113, 9)]);
    assert_eq!(asked.recv_timeout(Duration::from_secs(2)).unwrap(), "plain.example");
    let status: serde_json::Value = serde_json::from_str(&session.status_json()).unwrap();
    assert_eq!(status["proxyOnly"], true);
    assert_eq!(status["dnsHealth"], serde_json::json!([]));
    // Rules change in place: the site is no longer proxied.
    session.update_rules(vec![]);
    assert_eq!(ask(listen, "www.proxied.example").expect("answered"), vec![Ipv4Addr::new(203, 0, 113, 9)]);
    session.stop();
    assert!(ask(listen, "plain.example").is_none(), "stopped: the port is free again");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn proxy_only_pauses_without_usable_ipv4_dns_or_with_loopback_or_other_vpn() {
    // Single rule covers all three unsuitable conditions (DESIGN §138, F-20).
    let net = |iface: Option<&str>, dns: &[&str], def: Option<&str>| Network {
        interface: iface.map(Into::into),
        gateway: iface.map(|_| "192.0.2.1".into()),
        dns: dns.iter().map(|s| (*s).into()).collect(),
        default_interface: def.map(Into::into),
        local_ip: None,
    };
    assert_eq!(check_dns_takeover(&net(Some("en0"), &[], Some("en0"))), Err(TakeoverIssue::NoIpv4Dns));
    assert_eq!(check_dns_takeover(&net(Some("en0"), &["2001:db8::53"], Some("en0"))), Err(TakeoverIssue::NoIpv4Dns));
    assert_eq!(check_dns_takeover(&net(Some("en0"), &["127.0.0.1"], Some("en0"))), Err(TakeoverIssue::LoopbackDns));
    assert_eq!(check_dns_takeover(&net(Some("en0"), &["127.0.0.53"], Some("en0"))), Err(TakeoverIssue::LoopbackDns));
    assert_eq!(check_dns_takeover(&net(Some("en0"), &["192.0.2.53"], Some("utun7"))), Err(TakeoverIssue::OtherVpn));
    assert_eq!(check_dns_takeover(&net(Some("en0"), &["127.0.0.1", "192.0.2.53"], Some("en0"))), Ok(vec!["192.0.2.53".into()]));

    // Full lifecycle with a recording DNS writer: start paused -> resume ->
    // withdraw on other VPN -> stay paused on loopback -> resume again.
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
    let recorded = events.clone();
    let writer: DnsWriter = Arc::new(move |on| { recorded.lock().unwrap().push(on); true });
    let lines = vec!["proxy:0 socks5 192.0.2.5 1080".to_string(), "via:0:proxied.example".to_string()];

    let mut session = ProxyOnly::start_inner(
        lines, net(Some("en0"), &[], Some("en0")),
        dir.path(), "B1".into(), 0, true, None, None, writer, false,
    ).expect("starts paused");
    let status = |s: &ProxyOnly| -> serde_json::Value { serde_json::from_str(&s.status_json()).unwrap() };
    assert_eq!(status(&session)["proxyOnly"], false);
    assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);
    assert!(events.lock().unwrap().is_empty(), "must not register DNS while paused");

    // Network gains usable IPv4 DNS: resumes automatically and registers DNS.
    session.update_network(net(Some("en0"), &["192.0.2.53"], Some("en0")));
    assert_eq!(status(&session)["proxyOnly"], true);
    assert!(status(&session)["proxyOnlyPaused"].is_null());
    assert_eq!(*events.lock().unwrap(), vec![true]);

    // Another VPN takes default route on utun8: withdraws DNS and pauses.
    session.update_network(net(Some("en0"), &["192.0.2.53"], Some("utun8")));
    assert_eq!(status(&session)["proxyOnly"], false);
    assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_OTHER_VPN);
    assert_eq!(*events.lock().unwrap(), vec![true, false]);

    // Other VPN disconnects, but system DNS is 127.0.0.1: stays paused with loopback reason.
    session.update_network(net(Some("en0"), &["127.0.0.1"], Some("en0")));
    assert_eq!(status(&session)["proxyOnly"], false);
    assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_LOOPBACK_DNS);
    assert_eq!(*events.lock().unwrap(), vec![true, false]);

    // System DNS returns to network IPv4 DNS: resumes automatically.
    session.update_network(net(Some("en0"), &["192.0.2.53"], Some("en0")));
    assert_eq!(status(&session)["proxyOnly"], true);
    assert_eq!(*events.lock().unwrap(), vec![true, false, true]);

    session.stop();
    assert_eq!(*events.lock().unwrap(), vec![true, false, true, false]);
}

#[test]
fn proxy_only_keeps_active_egress_closed_across_network_and_toggle_transitions() {
    use crate::egress_control::{EgressPath, Group, RelayVerdict};

    let net = |iface: Option<&str>, dns: &[&str], def: Option<&str>| Network {
        interface: iface.map(Into::into),
        gateway: iface.map(|_| "192.0.2.1".into()),
        dns: dns.iter().map(|s| (*s).into()).collect(),
        default_interface: def.map(Into::into),
        local_ip: None,
    };
    let active_egress = EgressConfig {
        enabled: true,
        groups: vec![Group {
            id: 1,
            name: "Strict".into(),
            enabled: true,
            sites: vec!["protected.example".into()],
            exceptions: None,
            expect: vec!["ZZ".into()],
            unverified: Default::default(),
            matches: None,
            exception_matches: None,
            dns: None,
        }],
        prefetch: None,
        half_life: None,
        steer: None,
        local_policy: Some(LocalPolicy::Block),
    };
    let disabled_egress = EgressConfig { enabled: false, ..active_egress.clone() };
    let status = |s: &ProxyOnly| -> serde_json::Value { serde_json::from_str(&s.status_json()).unwrap() };
    let assert_protected_never_direct = |s: &ProxyOnly, phase: &str| {
        let port = s.forwarder.local_addr().expect(phase).port();
        let ips = ask(port, "protected.example").expect(phase);
        assert!(ips.len() == 1 && crate::split_proxy::is_fake(ips[0]),
                "{phase}: protected site must resolve to proxy fake IP, got {ips:?}");
        let routing = s.routing().expect(phase);
        assert!(routing.local_egress_active(), "{phase}: local egress must stay active");
        let gate = s.egress.as_ref().expect(phase).relay_gate();
        assert_eq!(
            gate.check_connection("protected.example", &[], EgressPath::Local, None),
            Some(RelayVerdict::Block),
            "{phase}: protected site must stay blocked from direct exit"
        );
        assert!(s.egress_status().contains("\"running\":true"), "{phase}: egress controller must stay running");
    };

    // Direction 1: active with exit protection -> unsuitable networks (NoIpv4Dns,
    // LoopbackDns, OtherVpn) -> recovered usable IPv4 DNS. DNS is never withdrawn
    // and the protected site can never go direct at any point.
    let dir = tempfile::tempdir().unwrap();
    let events = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
    let recorded = events.clone();
    let writer: DnsWriter = Arc::new(move |on| { recorded.lock().unwrap().push(on); true });
    let mut session = ProxyOnly::start_inner(
        vec![],
        net(Some("en0"), &["192.0.2.53"], Some("en0")),
        dir.path(), "B1".into(), 0, true, Some(active_egress.clone()), None, writer, false,
    ).expect("starts active with egress");
    assert_eq!(*events.lock().unwrap(), vec![true]);
    assert_protected_never_direct(&session, "initial active");

    // No IPv4 DNS: stays active & holding instead of pausing.
    session.update_network(net(Some("en0"), &[], Some("en0")));
    assert_eq!(status(&session)["proxyOnly"], true);
    assert!(status(&session)["proxyOnlyPaused"].is_null());
    assert_eq!(status(&session)["dnsNotice"], HOLDING_NO_IPV4_DNS);
    assert_eq!(*events.lock().unwrap(), vec![true], "DNS must NOT be withdrawn while egress is active");
    assert_protected_never_direct(&session, "no ipv4 dns");

    // Loopback DNS: stays active & holding with loopback notice.
    session.update_network(net(Some("en0"), &["127.0.0.1"], Some("en0")));
    assert_eq!(status(&session)["proxyOnly"], true);
    assert_eq!(status(&session)["dnsNotice"], HOLDING_LOOPBACK_DNS);
    assert_eq!(*events.lock().unwrap(), vec![true], "DNS must stay registered on loopback DNS");
    assert_protected_never_direct(&session, "loopback dns");

    // Another VPN owns default route: stays active & holding with other-VPN notice.
    session.update_network(net(Some("en0"), &["192.0.2.53"], Some("utun9")));
    assert_eq!(status(&session)["proxyOnly"], true);
    assert_eq!(status(&session)["dnsNotice"], HOLDING_OTHER_VPN);
    assert_eq!(*events.lock().unwrap(), vec![true], "DNS must stay registered with another VPN");
    assert_protected_never_direct(&session, "other vpn");
    let check_items = (session.network_check_job())();
    assert!(check_items.iter().any(|item| item.id == "proxy.dns" && item.detail == HOLDING_OTHER_VPN),
            "checkup must explain holding notice while egress stays active");

    // Network recovers: notice clears in place without tearing down DNS or egress.
    session.update_network(net(Some("en0"), &["192.0.2.53"], Some("en0")));
    assert_eq!(status(&session)["proxyOnly"], true);
    assert!(status(&session)["dnsNotice"].is_null());
    assert_eq!(*events.lock().unwrap(), vec![true], "recovery keeps DNS continuously registered");
    assert_protected_never_direct(&session, "recovered");
    session.stop();
    assert_eq!(*events.lock().unwrap(), vec![true, false]);

    // Direction 2 & 3: start paused (no egress, no IPv4 DNS) -> user turns ON
    // exit protection (immediately engages fail-closed holding) -> user turns
    // OFF exit protection (immediately transitions back to paused).
    let events2 = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
    let recorded2 = events2.clone();
    let writer2: DnsWriter = Arc::new(move |on| { recorded2.lock().unwrap().push(on); true });
    let mut paused = ProxyOnly::start_inner(
        vec![],
        net(Some("en0"), &[], Some("en0")),
        dir.path(), "B1".into(), 0, true, None, None, writer2, false,
    ).expect("starts paused without egress");
    assert_eq!(status(&paused)["proxyOnly"], false);
    assert_eq!(status(&paused)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);
    assert!(events2.lock().unwrap().is_empty());

    // Turn ON exit protection while paused -> engages immediately.
    paused.update_egress(Some(active_egress.clone()));
    assert_eq!(status(&paused)["proxyOnly"], true);
    assert!(status(&paused)["proxyOnlyPaused"].is_null());
    assert_eq!(status(&paused)["dnsNotice"], HOLDING_NO_IPV4_DNS);
    assert_eq!(*events2.lock().unwrap(), vec![true]);
    assert_protected_never_direct(&paused, "enabled egress while paused");

    // Turn OFF exit protection while holding -> transitions immediately to paused.
    paused.update_egress(Some(disabled_egress));
    assert_eq!(status(&paused)["proxyOnly"], false);
    assert_eq!(status(&paused)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);
    assert_eq!(status(&paused)["dnsNotice"], PAUSED_NO_IPV4_DNS);
    assert_eq!(*events2.lock().unwrap(), vec![true, false]);
    assert!(paused.routing().is_none(), "paused session must release proxy routing when egress is off");
    assert_eq!(paused.egress_status(), "{}");
    assert!(paused.forwarder.local_addr().is_none(), "forwarder must stop when paused without egress");

    // Starting directly on an unsuitable network WITH active egress engages immediately.
    let events3 = Arc::new(std::sync::Mutex::new(Vec::<bool>::new()));
    let recorded3 = events3.clone();
    let writer3: DnsWriter = Arc::new(move |on| { recorded3.lock().unwrap().push(on); true });
    let mut cold_hold = ProxyOnly::start_inner(
        vec![],
        net(Some("en0"), &[], Some("en0")),
        dir.path(), "B1".into(), 0, true, Some(active_egress), None, writer3, false,
    ).expect("starts holding directly when egress is active");
    assert_eq!(status(&cold_hold)["proxyOnly"], true);
    assert_eq!(status(&cold_hold)["dnsNotice"], HOLDING_NO_IPV4_DNS);
    assert_eq!(*events3.lock().unwrap(), vec![true]);
    assert_protected_never_direct(&cold_hold, "started directly with active egress");
    cold_hold.stop();
    assert_eq!(*events3.lock().unwrap(), vec![true, false]);
}

#[test]
fn status_view_does_not_wait_for_slow_network_update() {
    // Regression (§141): while update_network holds the ProxyOnly mutex
    // during a slow scutil/DNS write, StatusView::status_json returns at once.
    let dir = tempfile::tempdir().unwrap();
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_writer = Arc::clone(&calls);
    let writer: DnsWriter = Arc::new(move |_on| {
        if calls_writer.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
            if let Some(tx) = entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(4));
        }
        true
    });
    let net = |dns: &[&str]| Network {
        interface: Some("en0".into()),
        gateway: Some("192.0.2.1".into()),
        dns: dns.iter().map(|s| (*s).into()).collect(),
        default_interface: Some("en0".into()),
        local_ip: None,
    };
    let session = ProxyOnly::start_inner(
        vec!["proxy:0 socks5 192.0.2.5 1080".into(), "via:0:proxied.example".into()],
        net(&[]),
        dir.path(), "B1".into(), 0, true, None, None, writer, false,
    ).expect("starts paused");
    let view = session.status_view();
    let handle = Arc::new(Mutex::new(session));
    let worker_handle = Arc::clone(&handle);
    let worker = std::thread::spawn(move || {
        worker_handle.lock().unwrap().update_network(net(&["192.0.2.53"]));
    });
    entered_rx.recv_timeout(Duration::from_secs(2)).expect("dns writer entered");

    let started = std::time::Instant::now();
    let json: serde_json::Value = serde_json::from_str(&view.status_json()).unwrap();
    let elapsed = started.elapsed();
    assert_eq!(json["proxyOnly"], false);
    assert!(elapsed < Duration::from_millis(300), "StatusView waited {:?}", elapsed);
    let _ = release_tx.send(());
    worker.join().unwrap();
    let after: serde_json::Value = serde_json::from_str(&view.status_json()).unwrap();
    assert_eq!(after["proxyOnly"], true);
    handle.lock().unwrap().stop();
}

#[test]
fn proxy_only_wake_invalidates_egress_cache_even_when_network_is_unchanged() {
    use crate::egress_control::{EgressPath, Group, RelayOpener, RelayVerdict};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let remote = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let remote_addr = remote.local_addr().unwrap();
    std::thread::spawn(move || for _ in remote.incoming() {});
    let opener: RelayOpener = Arc::new(move |_path, _host, peer_ip| {
        let stream = std::net::TcpStream::connect(remote_addr).map_err(|e| e.to_string())?;
        Ok((stream, Vec::new(), peer_ip))
    });

    let probe_calls = Arc::new(AtomicUsize::new(0));
    let calls_hook = Arc::clone(&probe_calls);
    let hook: ProbeHook = Arc::new(move |req, peer| {
        let n = calls_hook.fetch_add(1, Ordering::SeqCst);
        *peer = req.connect_ip.or(Some(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST)));
        // Pre-sleep probe sees US (expected); post-wake probe sees DE (unexpected).
        let country = if n == 0 { "US" } else { "DE" };
        Some(
            format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nip=192.0.2.200\nloc={country}\n")
                .into_bytes(),
        )
    });
    let cfg = EgressConfig {
        enabled: true,
        groups: vec![Group {
            id: 1,
            name: "US-only".into(),
            enabled: true,
            sites: vec!["protected.example".into()],
            exceptions: None,
            expect: vec!["US".into()],
            unverified: Default::default(),
            matches: None,
            exception_matches: None,
            dns: None,
        }],
        prefetch: Some(0),
        half_life: None,
        steer: None,
        local_policy: Some(LocalPolicy::Probe),
    };
    let same_net = Network {
        interface: Some("en0".into()),
        gateway: Some("192.168.127.1".into()),
        dns: vec!["192.0.2.53".into()],
        default_interface: Some("en0".into()),
        local_ip: Some("192.168.127.2".into()),
    };
    let mut session = ProxyOnly::start_inner(
        vec![],
        same_net.clone(),
        dir.path(),
        "B1".into(),
        0,
        true,
        Some(cfg),
        Some(hook),
        Arc::new(|_| true),
        false,
    )
    .expect("proxy_only with egress must start");

    let gate = session.egress.as_ref().expect("egress controller").relay_gate();
    gate.set_relay_opener(Some(opener));
    assert_eq!(
        gate.check_connection("protected.example", &[], EgressPath::Local, None),
        Some(RelayVerdict::Allow),
        "initial probe sees US and caches Allow"
    );
    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

    // Network change with identical (iface, gw, dns, local_ip) is a no-op -> stays cached.
    session.update_network(same_net.clone());
    assert_eq!(
        gate.check_connection("protected.example", &[], EgressPath::Local, None),
        Some(RelayVerdict::Allow)
    );
    assert_eq!(probe_calls.load(Ordering::SeqCst), 1);

    // System wakes on a different Wi-Fi with identical subnet/IP/gateway/DNS:
    // ProxyOnly::woke() MUST invalidate the egress cache so protected traffic re-probes.
    session.woke();
    session.update_network(same_net);
    assert_eq!(
        gate.check_connection("protected.example", &[], EgressPath::Local, None),
        Some(RelayVerdict::Block),
        "post-wake re-probe sees DE and must block instead of trusting pre-sleep US cache"
    );
    assert!(
        probe_calls.load(Ordering::SeqCst) >= 2,
        "wake must trigger fresh egress probe"
    );
    session.stop();
}

#[test]
fn update_rules_with_same_lines_retries_after_redirect_error() {
    let dir = tempfile::tempdir().unwrap();
    let lines = vec!["proxy:0 socks5 192.0.2.5 1080".to_string(), "via:0:proxied.example".to_string()];
    let net = Network {
        interface: Some("en0".into()),
        gateway: Some("192.0.2.1".into()),
        dns: vec!["192.0.2.53".into()],
        default_interface: Some("en0".into()),
        local_ip: None,
    };
    let mut session = ProxyOnly::start_inner(
        lines.clone(), net, dir.path(), "B1".into(), 0, true, None, None, Arc::new(|_| true), false,
    ).expect("started");
    // Simulate a failed initial redirect (Supervisor did not start, error = REDIRECT_FAILED).
    session.session = None;
    session.error = Some(REDIRECT_FAILED);
    session.publish_view();
    let before: serde_json::Value = serde_json::from_str(&session.status_json()).unwrap();
    assert_eq!(before["dnsNotice"], REDIRECT_FAILED);

    // Re-pushing identical rules must retry sync_all and recover the redirect session.
    session.update_rules(lines);
    assert!(session.error.is_none(), "expected redirect error cleared after retry");
    assert!(session.session.is_some(), "expected redirect session restored after retry");
    let after: serde_json::Value = serde_json::from_str(&session.status_json()).unwrap();
    assert!(after["dnsNotice"].is_null(), "expected REDIRECT_FAILED notice cleared: {after}");
    session.stop();
}

#[test]
fn transient_dns_failure_on_resume_retries_on_same_network_with_capped_backoff() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let dns_ok = Arc::new(AtomicBool::new(false));
    let dns_calls = Arc::new(AtomicUsize::new(0));
    let ok_flag = Arc::clone(&dns_ok);
    let calls_flag = Arc::clone(&dns_calls);
    let writer: DnsWriter = Arc::new(move |on| {
        if on {
            calls_flag.fetch_add(1, Ordering::SeqCst);
            ok_flag.load(Ordering::SeqCst)
        } else {
            true
        }
    });
    let net = |dns: &[&str]| Network {
        interface: Some("en0".into()),
        gateway: Some("192.0.2.1".into()),
        dns: dns.iter().map(|s| (*s).into()).collect(),
        default_interface: Some("en0".into()),
        local_ip: Some("192.0.2.10".into()),
    };
    let offline = net(&[]);
    let online = net(&["192.0.2.53"]);
    let status = |s: &ProxyOnly| -> serde_json::Value { serde_json::from_str(&s.status_json()).unwrap() };

    let mut session = ProxyOnly::start_inner(
        vec!["proxy:0 socks5 192.0.2.5 1080".into(), "via:0:proxied.example".into()],
        offline.clone(),
        dir.path(),
        "B1".into(),
        0,
        true,
        None,
        None,
        writer,
        false,
    )
    .expect("starts paused offline");
    assert_eq!(status(&session)["proxyOnly"], false);
    assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);

    // Network recovers while scutil/DNS write fails transiently: must return
    // progressive capped backoff (1, 2, 5, 10, 30, 30s) and retry even when
    // the network does not change at all.
    let now = std::time::Instant::now();
    for (idx, expected_secs) in [1u64, 2, 5, 10, 30, 30].into_iter().enumerate() {
        let wait = session.update_network_at(online.clone(), now);
        assert_eq!(
            wait,
            Some(Duration::from_secs(expected_secs)),
            "attempt {} should back off {}s",
            idx + 1,
            expected_secs
        );
        assert_eq!(status(&session)["proxyOnly"], false);
        assert_eq!(status(&session)["proxyOnlyPaused"], DNS_FAILED);
        assert_eq!(dns_calls.load(Ordering::SeqCst), idx + 1);
    }

    // DNS write recovers without any network change: next retry activates and resets backoff.
    dns_ok.store(true, Ordering::SeqCst);
    assert_eq!(session.update_network_at(online.clone(), now), None);
    assert_eq!(status(&session)["proxyOnly"], true);
    assert!(status(&session)["proxyOnlyPaused"].is_null());

    // Subsequent pause -> transient failure must restart backoff at 1s (not 30s).
    assert_eq!(session.update_network_at(offline, now), None);
    assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);
    dns_ok.store(false, Ordering::SeqCst);
    assert_eq!(
        session.update_network_at(online, now),
        Some(Duration::from_secs(1)),
        "backoff must reset after a successful resume"
    );
    session.stop();
}

#[test]
fn transient_port_busy_on_resume_retries_and_recovers_when_port_frees() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = UdpSocket::bind("127.0.0.1:0").expect("bind blocker port");
    let busy_port = blocker.local_addr().unwrap().port();
    let net = |dns: &[&str]| Network {
        interface: Some("en0".into()),
        gateway: Some("192.0.2.1".into()),
        dns: dns.iter().map(|s| (*s).into()).collect(),
        default_interface: Some("en0".into()),
        local_ip: Some("192.0.2.10".into()),
    };
    let online = net(&["192.0.2.53"]);
    let status = |s: &ProxyOnly| -> serde_json::Value { serde_json::from_str(&s.status_json()).unwrap() };

    let mut session = ProxyOnly::start_inner(
        vec!["proxy:0 socks5 192.0.2.5 1080".into(), "via:0:proxied.example".into()],
        net(&[]),
        dir.path(),
        "B1".into(),
        busy_port,
        true,
        None,
        None,
        Arc::new(|_| true),
        false,
    )
    .expect("starts paused offline without binding busy_port");
    assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);

    let now = std::time::Instant::now();
    assert_eq!(session.update_network_at(online.clone(), now), Some(Duration::from_secs(1)));
    assert_eq!(status(&session)["proxyOnly"], false);
    assert_eq!(status(&session)["proxyOnlyPaused"], PORT_BUSY);

    assert_eq!(session.update_network_at(online.clone(), now), Some(Duration::from_secs(2)));
    assert_eq!(status(&session)["proxyOnlyPaused"], PORT_BUSY);

    // Port frees with no network change: next retry binds and resumes.
    drop(blocker);
    assert_eq!(session.update_network_at(online, now), None);
    assert_eq!(status(&session)["proxyOnly"], true);
    assert!(status(&session)["proxyOnlyPaused"].is_null());
    session.stop();
}

#[test]
fn egress_holding_deferred_retries_with_backoff_and_stops_when_egress_disabled() {
    use crate::egress_control::Group;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let dns_ok = Arc::new(AtomicBool::new(false));
    let dns_calls = Arc::new(AtomicUsize::new(0));
    let ok_flag = Arc::clone(&dns_ok);
    let calls_flag = Arc::clone(&dns_calls);
    let writer: DnsWriter = Arc::new(move |on| {
        if on {
            calls_flag.fetch_add(1, Ordering::SeqCst);
            ok_flag.load(Ordering::SeqCst)
        } else {
            true
        }
    });
    let active_egress = EgressConfig {
        enabled: true,
        groups: vec![Group {
            id: 1,
            name: "Strict".into(),
            enabled: true,
            sites: vec!["protected.example".into()],
            exceptions: None,
            expect: vec!["ZZ".into()],
            unverified: Default::default(),
            matches: None,
            exception_matches: None,
            dns: None,
        }],
        prefetch: None,
        half_life: None,
        steer: None,
        local_policy: Some(LocalPolicy::Block),
    };
    let disabled_egress = EgressConfig { enabled: false, ..active_egress.clone() };
    let offline = Network {
        interface: Some("en0".into()),
        gateway: Some("192.0.2.1".into()),
        dns: vec![],
        default_interface: Some("en0".into()),
        local_ip: None,
    };
    let status = |s: &ProxyOnly| -> serde_json::Value { serde_json::from_str(&s.status_json()).unwrap() };

    let mut session = ProxyOnly::start_inner(
        vec![],
        offline.clone(),
        dir.path(),
        "B1".into(),
        0,
        true,
        None,
        None,
        writer,
        false,
    )
    .expect("starts paused offline");

    // User enables exit protection while offline and scutil fails transiently -> holding deferred.
    session.update_egress(Some(active_egress.clone()));
    assert_eq!(status(&session)["proxyOnly"], false);
    assert_eq!(status(&session)["proxyOnlyPaused"], DNS_FAILED);

    // Same offline network retries holding activation with backoff.
    let now = std::time::Instant::now();
    let w1 = session.update_network_at(offline.clone(), now);
    assert!(w1.is_some(), "holding deferred must schedule retry on same network");
    let w2 = session.update_network_at(offline.clone(), now);
    assert!(w2 > w1, "holding deferred retry delay must grow: w1={w1:?}, w2={w2:?}");

    // DNS write recovers with no network change -> enters holding mode cleanly.
    dns_ok.store(true, Ordering::SeqCst);
    assert_eq!(session.update_network_at(offline.clone(), now), None);
    assert_eq!(status(&session)["proxyOnly"], true);
    assert_eq!(status(&session)["dnsNotice"], HOLDING_NO_IPV4_DNS);

    // Turn off egress while offline -> returns to non-transient pause, no retry spin.
    session.update_egress(Some(disabled_egress.clone()));
    assert_eq!(status(&session)["proxyOnly"], false);
    assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);
    let calls_before = dns_calls.load(Ordering::SeqCst);
    assert_eq!(session.update_network_at(offline.clone(), now), None);
    assert_eq!(dns_calls.load(Ordering::SeqCst), calls_before);

    // Re-enter holding deferred, then disable egress before recovery -> must cancel retry and not spin.
    dns_ok.store(false, Ordering::SeqCst);
    session.update_egress(Some(active_egress));
    assert_eq!(status(&session)["proxyOnlyPaused"], DNS_FAILED);
    session.update_egress(Some(disabled_egress));
    assert_eq!(status(&session)["proxyOnlyPaused"], PAUSED_NO_IPV4_DNS);
    let calls_after_disable = dns_calls.load(Ordering::SeqCst);
    assert_eq!(session.update_network_at(offline, now), None);
    assert_eq!(dns_calls.load(Ordering::SeqCst), calls_after_disable);
    session.stop();
}

#[test]
fn non_transient_pauses_never_retry_and_cancel_pending_resume_retry() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let dir = tempfile::tempdir().unwrap();
    let dns_calls = Arc::new(AtomicUsize::new(0));
    let calls_flag = Arc::clone(&dns_calls);
    let writer: DnsWriter = Arc::new(move |on| {
        if on { calls_flag.fetch_add(1, Ordering::SeqCst); }
        false
    });
    let net = |dns: &[&str], def: &str| Network {
        interface: Some("en0".into()),
        gateway: Some("192.0.2.1".into()),
        dns: dns.iter().map(|s| (*s).into()).collect(),
        default_interface: Some(def.into()),
        local_ip: None,
    };
    let no_dns = net(&[], "en0");
    let loopback = net(&["127.0.0.1"], "en0");
    let other_vpn = net(&["192.0.2.53"], "utun9");
    let online = net(&["192.0.2.53"], "en0");
    let now = std::time::Instant::now();

    let mut session = ProxyOnly::start_inner(
        vec![],
        no_dns.clone(),
        dir.path(),
        "B1".into(),
        0,
        true,
        None,
        None,
        writer,
        false,
    )
    .expect("starts paused");

    // Genuine pause conditions never schedule retries or invoke dns_writer.
    for unsuitable in [&no_dns, &loopback, &other_vpn, &other_vpn, &loopback, &no_dns] {
        assert_eq!(session.update_network_at((*unsuitable).clone(), now), None);
    }
    assert_eq!(dns_calls.load(Ordering::SeqCst), 0);

    // Enter transient failure, then another VPN takes over: retry stops and backoff resets.
    assert_eq!(session.update_network_at(online.clone(), now), Some(Duration::from_secs(1)));
    assert_eq!(session.update_network_at(online.clone(), now), Some(Duration::from_secs(2)));
    assert_eq!(session.update_network_at(other_vpn.clone(), now), None);
    let calls_at_vpn = dns_calls.load(Ordering::SeqCst);
    assert_eq!(session.update_network_at(other_vpn, now), None);
    assert_eq!(dns_calls.load(Ordering::SeqCst), calls_at_vpn, "must not spin while another VPN owns default route");

    // Recovering later starts fresh at 1s.
    assert_eq!(session.update_network_at(online, now), Some(Duration::from_secs(1)));
    session.stop();

    // Direct classification boundary for transient vs non-transient pause reasons
    // (kills `is_transient_resume_failure -> true`).
    assert!(is_transient_resume_failure(DNS_FAILED));
    assert!(is_transient_resume_failure(PORT_BUSY));
    assert!(!is_transient_resume_failure(PAUSED_OTHER_VPN));
    assert!(!is_transient_resume_failure(PAUSED_LOOPBACK_DNS));
    assert!(!is_transient_resume_failure(PAUSED_NO_IPV4_DNS));
}
