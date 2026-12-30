use super::*;
use std::collections::BTreeSet;
use std::ffi::CString;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn process_thread_count() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/self/status").ok()?;
        text.lines()
            .find_map(|line| line.strip_prefix("Threads:")?.trim().parse::<usize>().ok())
    }
    #[cfg(target_os = "macos")]
    {
        let mut cmd = std::process::Command::new("/bin/ps");
        cmd.args(["-M", "-p", &std::process::id().to_string()]);
        let out = crate::child_io::output(&mut cmd).ok()?;
        if !out.status.success() {
            return None;
        }
        let lines = String::from_utf8_lossy(&out.stdout).lines().count();
        lines.checked_sub(1)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

fn net_json(ip: &str) -> CString {
    CString::new(format!(
        r#"{{"interface":"en0","gateway":"192.168.127.1","dns":["192.0.2.53"],"defaultInterface":"en0","localIp":"{ip}"}}"#
    ))
    .unwrap()
}

fn mk_net(ip: &str) -> crate::proxy_only::Network {
    crate::proxy_only::Network {
        interface: Some("en0".into()),
        gateway: Some("192.168.127.1".into()),
        dns: vec!["192.0.2.53".into()],
        default_interface: Some("en0".into()),
        local_ip: Some(ip.into()),
    }
}

fn make_test_handle(
    dir: &std::path::Path,
    ip: &str,
    dns_writer: crate::proxy_only::DnsWriter,
) -> *mut ProxyOnlyHandle {
    let session = crate::proxy_only::ProxyOnly::start_for_ffi_test(
        vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
        mk_net(ip),
        dir,
        "B1".into(),
        dns_writer,
    )
    .expect("proxy_only test session must start");
    let view = session.status_view();
    Box::into_raw(Box::new(ProxyOnlyHandle {
        session: crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::ProxyOnlyEngine,
            session,
        ),
        view,
    }))
}

/// Rapid same-network DHCP IP changes return cooldown ms (> 0) without spawning
/// any background retry thread; once cooldown elapses, re-applying the latest
/// IP succeeds (returns 0) and updates the session to that final IP (§157.1).
#[test]
fn rapid_ip_changes_return_cooldown_without_spawning_threads_and_apply_last_ip() {
    let dir = tempfile::tempdir().unwrap();
    let dns_live = Arc::new(AtomicBool::new(false));
    let dns_flag = Arc::clone(&dns_live);
    let handle = make_test_handle(
        dir.path(),
        "192.168.127.2",
        Arc::new(move |on| {
            dns_flag.store(on, Ordering::SeqCst);
            true
        }),
    );
    assert!(dns_live.load(Ordering::SeqCst));

    // Hold 24 live sessions open simultaneously, measure thread count *before*
    // triggering throttled IP bursts on all 24, and measure again *while* all 24
    // are in cooldown. If throttling spawned even one retry thread per session
    // (like the deleted `ac-proxy-ip-retry`), thread count would jump by >= 24.
    let handles: Vec<_> = (0..24)
        .map(|_| make_test_handle(dir.path(), "192.168.127.2", Arc::new(|_| true)))
        .collect();
    let threads_before = process_thread_count();
    for &burst in &handles {
        let mut wait = 0u32;
        for octet in 10..=16 {
            wait = ac_proxy_only_update_network(burst, net_json(&format!("192.168.127.{octet}")).as_ptr());
        }
        assert!(wait > 0, "rapid IP bursts must return positive cooldown ms");
    }
    let threads_after = process_thread_count();
    for burst in handles {
        ac_proxy_only_stop_handover(burst, 0);
    }
    if let (Some(before), Some(after)) = (threads_before, threads_after) {
        assert!(
            after < before + 20,
            "throttled update_network must not spawn retry threads (before={before}, after={after})"
        );
    }

    let mut last_wait = 0u32;
    for octet in 10..=18 {
        last_wait = ac_proxy_only_update_network(handle, net_json(&format!("192.168.127.{octet}")).as_ptr());
    }
    assert!(last_wait > 0, "rapid IP bursts must return positive cooldown ms");

    // Simulate cooldown expiry (Swift DispatchWorkItem re-reading fresh network).
    unsafe { (*handle).session.lock().unwrap().force_budget_ready_for_test() };
    let after_cooldown = ac_proxy_only_update_network(handle, net_json("192.168.127.18").as_ptr());
    assert_eq!(after_cooldown, 0, "post-cooldown retry must apply immediately");
    let final_ip = unsafe { (*handle).session.lock().unwrap().network_for_test().local_ip.clone() };
    assert_eq!(final_ip.as_deref(), Some("192.168.127.18"));
    assert!(dns_live.load(Ordering::SeqCst), "DNS entry stays registered");

    ac_proxy_only_stop_handover(handle, 0);
    assert!(!dns_live.load(Ordering::SeqCst), "stop removes DNS entry cleanly");
}

/// Rule edits and exit-protection toggles during IP-change cooldown never drop
/// the pending post-cooldown IP update and never corrupt or delete live DNS.
#[test]
fn rules_and_egress_changes_during_cooldown_keep_dns_and_apply_final_ip() {
    let dir = tempfile::tempdir().unwrap();
    let dns_live = Arc::new(AtomicBool::new(false));
    let dns_flag = Arc::clone(&dns_live);
    let handle = make_test_handle(
        dir.path(),
        "192.168.127.2",
        Arc::new(move |on| {
            dns_flag.store(on, Ordering::SeqCst);
            true
        }),
    );

    // Exhaust budget so `.15` hits cooldown.
    let mut wait_ms = 0u32;
    for octet in 10..=15 {
        wait_ms = ac_proxy_only_update_network(handle, net_json(&format!("192.168.127.{octet}")).as_ptr());
    }
    assert!(wait_ms > 0);

    // Edit rules and toggle exit protection during cooldown.
    let rules = CString::new("proxy:0 socks5 203.0.113.20 1080\nvia:0:example.com\n").unwrap();
    ac_proxy_only_update_rules(handle, rules.as_ptr());
    let egress_on = CString::new(
        r#"{"enabled":true,"groups":[{"id":1,"name":"US","enabled":true,"sites":["protected.example"],"expect":["US"]}],"localPolicy":"block"}"#,
    )
    .unwrap();
    ac_proxy_only_update_egress(handle, egress_on.as_ptr());
    let egress_off = CString::new(r#"{"enabled":false,"groups":[]}"#).unwrap();
    ac_proxy_only_update_egress(handle, egress_off.as_ptr());
    assert!(dns_live.load(Ordering::SeqCst), "live session DNS must stay active");

    // Cooldown elapses: Swift timer re-reads current network (`.15`) and applies it.
    unsafe { (*handle).session.lock().unwrap().force_budget_ready_for_test() };
    assert_eq!(ac_proxy_only_update_network(handle, net_json("192.168.127.15").as_ptr()), 0);
    let final_ip = unsafe { (*handle).session.lock().unwrap().network_for_test().local_ip.clone() };
    assert_eq!(final_ip.as_deref(), Some("192.168.127.15"));
    assert!(dns_live.load(Ordering::SeqCst), "DNS remains active after post-cooldown apply");

    ac_proxy_only_stop_handover(handle, 0);
    assert!(!dns_live.load(Ordering::SeqCst));
}

/// Stopping during cooldown, stopping and immediately reopening ProxyOnly, and
/// stopping for Cisco (own VPN) handover leave zero residual work and never
/// disturb the new session's DNS or routes (no stale worker or rollback exists).
#[test]
fn stop_reopen_and_cisco_handover_during_cooldown_leave_clean_state() {
    let dir = tempfile::tempdir().unwrap();
    let dns_live = Arc::new(AtomicBool::new(false));
    let dns_flag = Arc::clone(&dns_live);
    let writer: crate::proxy_only::DnsWriter = Arc::new(move |on| {
        dns_flag.store(on, Ordering::SeqCst);
        true
    });

    // 1. Stop during cooldown -> returns immediately, DNS removed, no residual state.
    let h1 = make_test_handle(dir.path(), "192.168.127.2", Arc::clone(&writer));
    let mut wait = 0u32;
    for octet in 10..=15 {
        wait = ac_proxy_only_update_network(h1, net_json(&format!("192.168.127.{octet}")).as_ptr());
    }
    assert!(wait > 0);
    let t0 = Instant::now();
    ac_proxy_only_stop_handover(h1, 0);
    assert!(t0.elapsed() < Duration::from_millis(500));
    assert!(!dns_live.load(Ordering::SeqCst), "stop during cooldown removed DNS");

    // 2. Immediately reopen a new ProxyOnly session -> DNS and tracked routes stay intact.
    let h2 = make_test_handle(dir.path(), "192.168.127.15", Arc::clone(&writer));
    let installed_routes = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    {
        let routes_set = Arc::clone(&installed_routes);
        let routes_table = Arc::clone(&installed_routes);
        let s = unsafe { (*h2).session.lock().unwrap() };
        s.routes_for_test().test_local_ip_hook(Box::new(|_| Some(std::net::Ipv4Addr::new(192, 168, 127, 15))));
        s.routes_for_test().test_ifa_health_hook(Box::new(|_, _, _| {
            crate::route_owner::local_addr::RouteIfaHealth::Healthy
        }));
        s.routes_for_test().test_route_table(
            Box::new(move |args| {
                let target = args.iter().copied().find(|a| a.starts_with("203.0.113.")).map(str::to_owned);
                if args.contains(&"delete") {
                    if let Some(t) = target { routes_set.lock().unwrap().remove(&t); }
                } else if let Some(t) = target {
                    routes_set.lock().unwrap().insert(t);
                }
                0
            }),
            Box::new(move || {
                let mut text = String::from(
                    "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.168.127.1      UGScIg              en0\n",
                );
                for host in routes_table.lock().unwrap().iter() {
                    text.push_str(&format!("{host:<18} 192.168.127.1      UGHS                en0\n"));
                }
                crate::network_check::Output { ok: true, text }
            }),
        );
        assert!(s.routes_for_test().add_via(&["203.0.113.20".into()], "192.168.127.1", Some("en0")));
    }
    assert!(dns_live.load(Ordering::SeqCst), "new ProxyOnly DNS stays live");
    assert!(installed_routes.lock().unwrap().contains("203.0.113.20"));

    // 3. Handover to Cisco (own VPN) during cooldown -> DNS removed, Cisco's routes untouched.
    for octet in 20..=26 {
        wait = ac_proxy_only_update_network(h2, net_json(&format!("192.168.127.{octet}")).as_ptr());
    }
    assert!(wait > 0);
    ac_proxy_only_stop_handover(h2, 1);
    assert!(!dns_live.load(Ordering::SeqCst), "handover removed ProxyOnly DNS");
    assert!(
        installed_routes.lock().unwrap().contains("203.0.113.20"),
        "handover to Cisco must not delete shared proxy routes"
    );

    let guard = Arc::new(crate::network_guard::Guard::new(crate::network_guard::Settings {
        support_dir: dir.path().to_path_buf(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: None,
    }));
    let engine = crate::oc_engine::Engine::new(
        crate::oc_engine::Config {
            no_routes: true,
            test_active: true,
            support_dir: dir.path().to_string_lossy().into(),
            boot_session: "B1".into(),
            script_path: "/usr/bin/true".into(),
            physical_if: "en0".into(),
            ..crate::oc_engine::Config::default()
        },
        crate::oc_engine::Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            network_available: Box::new(|| true),
            physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        },
        guard,
    );
    assert!(!dns_live.load(Ordering::SeqCst));
    assert!(installed_routes.lock().unwrap().contains("203.0.113.20"));
    engine.stop(false, false);
}

/// FFI contract for transient resume failure: `ac_proxy_only_update_network`
/// returns progressive retry milliseconds (> 0), recovers on identical network
/// once DNS writing succeeds, and stop/handover cleans up immediately.
#[test]
fn transient_resume_failure_returns_retry_ms_and_stop_or_handover_cleans_up() {
    let dir = tempfile::tempdir().unwrap();
    let dns_ok = Arc::new(AtomicBool::new(false));
    let dns_live = Arc::new(AtomicBool::new(false));
    let ok_flag = Arc::clone(&dns_ok);
    let live_flag = Arc::clone(&dns_live);
    let writer: crate::proxy_only::DnsWriter = Arc::new(move |on| {
        if on {
            if ok_flag.load(Ordering::SeqCst) {
                live_flag.store(true, Ordering::SeqCst);
                true
            } else {
                false
            }
        } else {
            live_flag.store(false, Ordering::SeqCst);
            true
        }
    });
    let offline = crate::proxy_only::Network {
        interface: Some("en0".into()),
        gateway: Some("192.168.127.1".into()),
        dns: vec![],
        default_interface: Some("en0".into()),
        local_ip: Some("192.168.127.2".into()),
    };
    let make_paused = |w: crate::proxy_only::DnsWriter| -> *mut ProxyOnlyHandle {
        let session = crate::proxy_only::ProxyOnly::start_for_ffi_test(
            vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
            offline.clone(),
            dir.path(),
            "B1".into(),
            w,
        )
        .expect("paused proxy_only test session must start");
        let view = session.status_view();
        Box::into_raw(Box::new(ProxyOnlyHandle {
            session: crate::lock_order::OrderedMutex::new(
                crate::lock_order::LockRank::ProxyOnlyEngine,
                session,
            ),
            view,
        }))
    };

    let h = make_paused(Arc::clone(&writer));
    let recovered = net_json("192.168.127.2");
    assert_eq!(ac_proxy_only_update_network(h, recovered.as_ptr()), 1_000);
    assert_eq!(ac_proxy_only_update_network(h, recovered.as_ptr()), 2_000);
    assert!(!dns_live.load(Ordering::SeqCst));

    dns_ok.store(true, Ordering::SeqCst);
    assert_eq!(ac_proxy_only_update_network(h, recovered.as_ptr()), 0);
    assert!(dns_live.load(Ordering::SeqCst));
    let raw = ac_proxy_only_status(h);
    let text = unsafe { std::ffi::CStr::from_ptr(raw) }.to_string_lossy().into_owned();
    crate::ffi::ac_string_free(raw);
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(json["proxyOnly"], true);
    ac_proxy_only_stop_handover(h, 0);
    assert!(!dns_live.load(Ordering::SeqCst));

    // Enabling exit protection while paused & DNS write failing also returns retry ms.
    dns_ok.store(false, Ordering::SeqCst);
    let h_egress = make_paused(Arc::clone(&writer));
    let egress_on = CString::new(
        r#"{"enabled":true,"groups":[{"id":1,"name":"US","enabled":true,"sites":["protected.example"],"expect":["US"]}],"localPolicy":"block"}"#,
    )
    .unwrap();
    assert_eq!(ac_proxy_only_update_egress(h_egress, egress_on.as_ptr()), 1_000);
    ac_proxy_only_stop_handover(h_egress, 0);
    assert!(!dns_live.load(Ordering::SeqCst));

    // Stop and handover while retry is pending both exit immediately without DNS leak.
    dns_ok.store(false, Ordering::SeqCst);
    let h_stop = make_paused(Arc::clone(&writer));
    assert_eq!(ac_proxy_only_update_network(h_stop, recovered.as_ptr()), 1_000);
    ac_proxy_only_stop_handover(h_stop, 0);
    assert!(!dns_live.load(Ordering::SeqCst));

    let h_handover = make_paused(writer);
    assert_eq!(ac_proxy_only_update_network(h_handover, recovered.as_ptr()), 1_000);
    ac_proxy_only_stop_handover(h_handover, 1);
    assert!(!dns_live.load(Ordering::SeqCst));
}
