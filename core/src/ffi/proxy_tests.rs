use super::*;
use std::ffi::CString;
use std::time::{Duration, Instant};

#[test]
fn proxy_only_stop_cancels_throttled_retry_immediately_and_never_leaves_sleeping_thread() {
    let dir = tempfile::tempdir().unwrap();
    let rules = CString::new("proxy:0 socks5 203.0.113.20 1080\nvia:0:proxied.example\n").unwrap();
    let mk_net = |ip: &str| {
        CString::new(format!(
            r#"{{"interface":"en0","gateway":"192.168.127.1","dns":["192.0.2.53"],"defaultInterface":"en0","localIp":"{ip}"}}"#
        ))
        .unwrap()
    };
    let support = CString::new(dir.path().to_str().unwrap()).unwrap();
    let boot = CString::new("B1").unwrap();
    let mut err: *mut c_char = std::ptr::null_mut();
    let handle = ac_proxy_only_start_with_egress(
        rules.as_ptr(),
        mk_net("192.168.127.2").as_ptr(),
        std::ptr::null(),
        support.as_ptr(),
        boot.as_ptr(),
        1,
        &mut err,
    );
    assert!(!handle.is_null(), "proxy_only handle must start");

    // Trigger >4 same-network IP changes to schedule a ~60s deferred retry worker.
    for octet in 10..=16 {
        let net = mk_net(&format!("192.168.127.{octet}"));
        ac_proxy_only_update_network(handle, net.as_ptr());
    }
    let shared = unsafe { std::sync::Arc::clone(&(*handle).shared) };
    {
        let guard = shared.0.lock().unwrap();
        assert!(guard.retry_worker_active, "retry worker must be scheduled under ProxyOnlyEngine lock");
        assert!(guard.retry_deadline.is_some());
    }

    let started = Instant::now();
    ac_proxy_only_stop_handover(handle, 0);
    assert!(started.elapsed() < Duration::from_secs(2), "stop must wake and join retry worker immediately");
    {
        let guard = shared.0.lock().unwrap();
        assert!(!guard.retry_worker_active, "retry worker must have exited immediately on stop");
        assert!(guard.stopped);
    }
}

#[test]
fn proxy_only_retry_worker_reschedules_in_lock_without_losing_last_refresh() {
    let dir = tempfile::tempdir().unwrap();
    let rules = CString::new("proxy:0 socks5 203.0.113.20 1080\nvia:0:proxied.example\n").unwrap();
    let mk_net = |ip: &str| {
        CString::new(format!(
            r#"{{"interface":"en0","gateway":"192.168.127.1","dns":["192.0.2.53"],"defaultInterface":"en0","localIp":"{ip}"}}"#
        ))
        .unwrap()
    };
    let support = CString::new(dir.path().to_str().unwrap()).unwrap();
    let boot = CString::new("B1").unwrap();
    let mut err: *mut c_char = std::ptr::null_mut();
    let handle = ac_proxy_only_start_with_egress(
        rules.as_ptr(),
        mk_net("192.168.127.2").as_ptr(),
        std::ptr::null(),
        support.as_ptr(),
        boot.as_ptr(),
        1,
        &mut err,
    );
    assert!(!handle.is_null());
    let shared = unsafe { std::sync::Arc::clone(&(*handle).shared) };
    {
        // Schedule a short retry via the same locked helper, then immediately
        // shorten/overwrite deadline while worker is active: must converge to inactive.
        let mut guard = shared.0.lock().unwrap();
        let _ = spawn_proxy_ip_retry_locked(&shared, &mut guard, Duration::from_millis(40));
        assert!(guard.retry_worker_active);
        let _ = spawn_proxy_ip_retry_locked(&shared, &mut guard, Duration::from_millis(10));
        assert!(guard.retry_worker_active);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if !shared.0.lock().unwrap().retry_worker_active {
            break;
        }
        assert!(Instant::now() < deadline, "retry worker did not finish cleanly");
        std::thread::sleep(Duration::from_millis(10));
    }
    // Scheduling a subsequent refresh after clean exit must spawn a fresh worker cleanly.
    {
        let mut guard = shared.0.lock().unwrap();
        let prev = spawn_proxy_ip_retry_locked(&shared, &mut guard, Duration::from_millis(10));
        assert!(guard.retry_worker_active);
        drop(guard);
        if let Some(j) = prev { let _ = j.join(); }
    }
    ac_proxy_only_stop_handover(handle, 0);
    assert!(!shared.0.lock().unwrap().retry_worker_active);
}

#[test]
fn proxy_only_stop_returns_within_1s_while_retry_command_blocks_2s_and_leaves_no_routes_or_dns() {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};

    let dir = tempfile::tempdir().unwrap();
    let dns_live = Arc::new(AtomicBool::new(false));
    let dns_writer_flag = Arc::clone(&dns_live);
    let dns_writer: crate::proxy_only::DnsWriter = Arc::new(move |on| {
        dns_writer_flag.store(on, Ordering::SeqCst);
        true
    });
    let mk_net = |ip: &str| crate::proxy_only::Network {
        interface: Some("en0".into()),
        gateway: Some("192.168.127.1".into()),
        dns: vec!["192.0.2.53".into()],
        default_interface: Some("en0".into()),
        local_ip: Some(ip.into()),
    };
    let session = crate::proxy_only::ProxyOnly::start_for_ffi_test(
        vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
        mk_net("192.168.127.2"),
        dir.path(),
        "B1".into(),
        dns_writer,
    )
    .expect("proxy_only test session must start");
    assert!(dns_live.load(Ordering::SeqCst), "DNS entry must be active after start");

    // Install a tracked route and simulate a 2s stall on repoint (change/add)
    // while delete completes immediately and removes from `installed_routes`.
    let installed_routes = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let stall_repoint = Arc::new(AtomicBool::new(false));
    let current_ip = Arc::new(Mutex::new(std::net::Ipv4Addr::new(192, 168, 127, 2)));
    let (repoint_entered_tx, repoint_entered_rx) = mpsc::channel::<()>();
    let repoint_entered_tx = Arc::new(Mutex::new(Some(repoint_entered_tx)));
    {
        let routes_set = Arc::clone(&installed_routes);
        let stall = Arc::clone(&stall_repoint);
        let tx_slot = Arc::clone(&repoint_entered_tx);
        let ip_slot = Arc::clone(&current_ip);
        session.routes_for_test().test_local_ip_hook(Box::new(move |_| Some(*ip_slot.lock().unwrap())));
        session.routes_for_test().test_ifa_health_hook(Box::new(|_, _, _| {
            crate::route_owner::local_addr::RouteIfaHealth::Healthy
        }));
        let routes_set_table = Arc::clone(&installed_routes);
        session.routes_for_test().test_route_table(
            Box::new(move |args| {
                let is_delete = args.contains(&"delete");
                let target = args.iter().copied().find(|a| a.starts_with("203.0.113.")).map(str::to_owned);
                if is_delete {
                    if let Some(t) = target {
                        routes_set.lock().unwrap().remove(&t);
                    }
                    return 0;
                }
                if stall.load(Ordering::SeqCst) {
                    if let Some(tx) = tx_slot.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
                if let Some(t) = target {
                    routes_set.lock().unwrap().insert(t);
                }
                0
            }),
            Box::new(move || {
                let mut text = String::from(
                    "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.168.127.1      UGScIg              en0\n",
                );
                for host in routes_set_table.lock().unwrap().iter() {
                    text.push_str(&format!("{host:<18} 192.168.127.1      UGHS                en0\n"));
                }
                crate::network_check::Output { ok: true, text }
            }),
        );
        assert!(session.routes_for_test().add_via(&["203.0.113.20".into()], "192.168.127.1", Some("en0")));
        assert!(installed_routes.lock().unwrap().contains("203.0.113.20"));
    }

    let view = session.status_view();
    let shared = Arc::new((
        crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::ProxyOnlyEngine,
            ProxyOnlyShared {
                session,
                generation: 0,
                retry_deadline: None,
                retry_worker_active: false,
                in_flight_job: false,
                stopped: false,
                handover: false,
                retry_thread: None,
            },
        ),
        crate::lock_order::OrderedCondvar::new(),
    ));
    let handle = Box::into_raw(Box::new(ProxyOnlyHandle {
        shared: Arc::clone(&shared),
        view,
    }));

    // Exhaust burst budget so the next same-network IP change is deferred.
    for octet in 10..=15 {
        let mut guard = shared.0.lock().unwrap();
        let _ = guard.session.update_network_at(mk_net(&format!("192.168.127.{octet}")), Instant::now());
    }
    // Switch kernel local IP so repoint_via sees drift, enable the 2s stall
    // on repoint, reset budget so the worker runs right away, and schedule
    // a short retry deadline (20ms).
    *current_ip.lock().unwrap() = std::net::Ipv4Addr::new(192, 168, 127, 15);
    stall_repoint.store(true, Ordering::SeqCst);
    {
        let mut guard = shared.0.lock().unwrap();
        guard.session.force_budget_ready_for_test();
        let _ = spawn_proxy_ip_retry_locked(&shared, &mut guard, Duration::from_millis(20));
    }

    // Wait until the worker is blocked inside the 2s external route command.
    repoint_entered_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("retry worker must enter the 2s blocking route command");

    // User disconnects while the external command is blocked for 2s:
    // stop MUST return within 1s (not block on ProxyOnlyEngine lock!).
    let stop_started = Instant::now();
    ac_proxy_only_stop_handover(handle, 0);
    let stop_elapsed = stop_started.elapsed();
    assert!(
        stop_elapsed < Duration::from_secs(1),
        "disconnect stalled {:?} waiting on 2s retry worker command",
        stop_elapsed
    );

    // Wait for the background worker to finish its 2s command and roll back.
    let rollback_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if !shared.0.lock().unwrap().retry_worker_active {
            break;
        }
        assert!(Instant::now() < rollback_deadline, "retry worker did not finish rollback");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        installed_routes.lock().unwrap().is_empty(),
        "rollback must leave zero routes behind, remaining={:?}",
        *installed_routes.lock().unwrap()
    );
    assert!(
        !dns_live.load(Ordering::SeqCst),
        "rollback must leave zero DNS entries behind"
    );
}

#[test]
fn proxy_only_deferred_worker_rolls_back_slow_dns_write_on_stop_and_does_not_overwrite_newer_generation() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc, Mutex};

    let dir = tempfile::tempdir().unwrap();
    let dns_live = Arc::new(AtomicBool::new(false));
    let stall_dns_on = Arc::new(AtomicBool::new(false));
    let (dns_entered_tx, dns_entered_rx) = mpsc::channel::<()>();
    let dns_entered_tx = Arc::new(Mutex::new(Some(dns_entered_tx)));
    let dns_flag = Arc::clone(&dns_live);
    let stall_flag = Arc::clone(&stall_dns_on);
    let dns_writer: crate::proxy_only::DnsWriter = Arc::new(move |on| {
        if on && stall_flag.load(Ordering::SeqCst) {
            if let Some(tx) = dns_entered_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        dns_flag.store(on, Ordering::SeqCst);
        true
    });
    let paused_net = crate::proxy_only::Network {
        interface: Some("en0".into()),
        gateway: Some("192.168.127.1".into()),
        dns: vec![], // Starts paused (NoIpv4Dns)
        default_interface: Some("en0".into()),
        local_ip: Some("192.168.127.2".into()),
    };
    let session = crate::proxy_only::ProxyOnly::start_for_ffi_test(
        vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
        paused_net.clone(),
        dir.path(),
        "B1".into(),
        dns_writer,
    )
    .expect("starts paused");
    assert!(!dns_live.load(Ordering::SeqCst));

    // 1. Slow dns_writer(true) (2s) interrupted by stop: stop returns < 1s
    //    and worker rolls back DNS to false once the slow scutil returns.
    let view = session.status_view();
    let shared = Arc::new((
        crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::ProxyOnlyEngine,
            ProxyOnlyShared {
                session,
                generation: 0,
                retry_deadline: None,
                retry_worker_active: false,
                in_flight_job: false,
                stopped: false,
                handover: false,
                retry_thread: None,
            },
        ),
        crate::lock_order::OrderedCondvar::new(),
    ));
    let handle = Box::into_raw(Box::new(ProxyOnlyHandle {
        shared: Arc::clone(&shared),
        view,
    }));
    stall_dns_on.store(true, Ordering::SeqCst);
    {
        let mut guard = shared.0.lock().unwrap();
        let resumed_net = crate::proxy_only::Network {
            dns: vec!["192.0.2.53".into()],
            local_ip: Some("192.168.127.9".into()),
            ..paused_net.clone()
        };
        guard.session.set_pending_ip_refresh_for_test(resumed_net);
        let _ = spawn_proxy_ip_retry_locked(&shared, &mut guard, Duration::from_millis(20));
    }
    dns_entered_rx.recv_timeout(Duration::from_secs(2)).expect("worker entered slow dns_writer(true)");
    let stop_started = Instant::now();
    ac_proxy_only_stop_handover(handle, 0);
    assert!(stop_started.elapsed() < Duration::from_secs(1), "stop stalled on slow dns_writer");
    let deadline = Instant::now() + Duration::from_secs(5);
    while shared.0.lock().unwrap().retry_worker_active {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(!dns_live.load(Ordering::SeqCst), "slow dns_writer(true) must be rolled back to false on stop");

    // 2. Generation supersede: a newer update_network arrives while worker is
    //    blocked in-flight -> stale job must NOT overwrite newer session state.
    let (entered2_tx, entered2_rx) = mpsc::channel::<()>();
    let entered2_tx = Arc::new(Mutex::new(Some(entered2_tx)));
    let (release2_tx, release2_rx) = mpsc::channel::<()>();
    let release2_rx = Arc::new(Mutex::new(release2_rx));
    let call_count = Arc::new(AtomicUsize::new(0));
    let cc = Arc::clone(&call_count);
    let dns_live2 = Arc::new(AtomicBool::new(false));
    let df2 = Arc::clone(&dns_live2);
    let dns_writer2: crate::proxy_only::DnsWriter = Arc::new(move |on| {
        if on && cc.fetch_add(1, Ordering::SeqCst) == 0 {
            if let Some(tx) = entered2_tx.lock().unwrap().take() {
                let _ = tx.send(());
            }
            let _ = release2_rx.lock().unwrap().recv_timeout(Duration::from_secs(3));
        }
        df2.store(on, Ordering::SeqCst);
        true
    });
    let session2 = crate::proxy_only::ProxyOnly::start_for_ffi_test(
        vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
        paused_net.clone(),
        dir.path(),
        "B1".into(),
        dns_writer2,
    )
    .expect("starts paused");
    let view2 = session2.status_view();
    let shared2 = Arc::new((
        crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::ProxyOnlyEngine,
            ProxyOnlyShared {
                session: session2,
                generation: 0,
                retry_deadline: None,
                retry_worker_active: false,
                in_flight_job: false,
                stopped: false,
                handover: false,
                retry_thread: None,
            },
        ),
        crate::lock_order::OrderedCondvar::new(),
    ));
    let handle2 = Box::into_raw(Box::new(ProxyOnlyHandle {
        shared: Arc::clone(&shared2),
        view: view2,
    }));
    {
        let mut guard = shared2.0.lock().unwrap();
        guard.session.set_pending_ip_refresh_for_test(crate::proxy_only::Network {
            dns: vec!["192.0.2.53".into()],
            local_ip: Some("192.168.127.11".into()),
            ..paused_net.clone()
        });
        let _ = spawn_proxy_ip_retry_locked(&shared2, &mut guard, Duration::from_millis(20));
    }
    entered2_rx.recv_timeout(Duration::from_secs(2)).expect("worker 2 entered slow dns_writer");
    // Newer network update bumps generation and keeps session paused with a different IP.
    let newer_json = CString::new(
        r#"{"interface":"en0","gateway":"192.168.127.1","dns":[],"defaultInterface":"en0","localIp":"192.168.127.99"}"#,
    )
    .unwrap();
    ac_proxy_only_update_network(handle2, newer_json.as_ptr());
    let _ = release2_tx.send(());
    let deadline2 = Instant::now() + Duration::from_secs(3);
    while shared2.0.lock().unwrap().retry_worker_active {
        assert!(Instant::now() < deadline2);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        shared2.0.lock().unwrap().session.network_for_test().local_ip.as_deref(),
        Some("192.168.127.99"),
        "superseded worker must not overwrite newer session network"
    );
    assert!(
        !dns_live2.load(Ordering::SeqCst),
        "superseded worker must undo its stale dns_writer(true) when newer session is paused"
    );
    ac_proxy_only_stop_handover(handle2, 0);
}

#[test]
fn proxy_only_stop_then_reopen_keeps_new_sessions_dns_and_routes_when_old_2s_worker_returns() {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};

    let dir = tempfile::tempdir().unwrap();
    let dns_live = Arc::new(AtomicBool::new(false));
    let installed_routes = Arc::new(Mutex::new(BTreeSet::<String>::new()));

    let mk_dns_writer = |flag: Arc<AtomicBool>, stall: Arc<AtomicBool>, tx: Arc<Mutex<Option<mpsc::Sender<()>>>>| -> crate::proxy_only::DnsWriter {
        Arc::new(move |on| {
            if on && stall.load(Ordering::SeqCst) {
                if let Some(s) = tx.lock().unwrap().take() {
                    let _ = s.send(());
                }
                std::thread::sleep(Duration::from_secs(2));
            }
            flag.store(on, Ordering::SeqCst);
            true
        })
    };
    let mk_net = |ip: &str, dns: Vec<String>| crate::proxy_only::Network {
        interface: Some("en0".into()),
        gateway: Some("192.168.127.1".into()),
        dns,
        default_interface: Some("en0".into()),
        local_ip: Some(ip.into()),
    };

    // 1. Old handle starts active with a tracked route + shared DNS key,
    //    then worker blocks for 2s inside repoint_via.
    let no_stall = Arc::new(AtomicBool::new(false));
    let no_tx = Arc::new(Mutex::new(None));
    let old_session = crate::proxy_only::ProxyOnly::start_for_ffi_test(
        vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
        mk_net("192.168.127.2", vec!["192.0.2.53".into()]),
        dir.path(),
        "B1".into(),
        mk_dns_writer(Arc::clone(&dns_live), Arc::clone(&no_stall), Arc::clone(&no_tx)),
    )
    .expect("old proxy_only starts");
    assert!(dns_live.load(Ordering::SeqCst));

    let stall_repoint = Arc::new(AtomicBool::new(false));
    let current_ip = Arc::new(Mutex::new(std::net::Ipv4Addr::new(192, 168, 127, 2)));
    let (repoint_tx, repoint_rx) = mpsc::channel::<()>();
    let repoint_tx = Arc::new(Mutex::new(Some(repoint_tx)));
    {
        let routes_set = Arc::clone(&installed_routes);
        let routes_table = Arc::clone(&installed_routes);
        let stall = Arc::clone(&stall_repoint);
        let tx_slot = Arc::clone(&repoint_tx);
        let ip_slot = Arc::clone(&current_ip);
        old_session.routes_for_test().test_local_ip_hook(Box::new(move |_| Some(*ip_slot.lock().unwrap())));
        old_session.routes_for_test().test_ifa_health_hook(Box::new(|_, _, _| {
            crate::route_owner::local_addr::RouteIfaHealth::Healthy
        }));
        old_session.routes_for_test().test_route_table(
            Box::new(move |args| {
                let is_delete = args.contains(&"delete");
                let target = args.iter().copied().find(|a| a.starts_with("203.0.113.")).map(str::to_owned);
                if is_delete {
                    if let Some(t) = target {
                        routes_set.lock().unwrap().remove(&t);
                    }
                    return 0;
                }
                if stall.load(Ordering::SeqCst) {
                    if let Some(tx) = tx_slot.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
                if let Some(t) = target {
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
        assert!(old_session.routes_for_test().add_via(&["203.0.113.20".into()], "192.168.127.1", Some("en0")));
    }

    let old_view = old_session.status_view();
    let old_shared = Arc::new((
        crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::ProxyOnlyEngine,
            ProxyOnlyShared {
                session: old_session,
                generation: 0,
                retry_deadline: None,
                retry_worker_active: false,
                in_flight_job: false,
                stopped: false,
                handover: false,
                retry_thread: None,
            },
        ),
        crate::lock_order::OrderedCondvar::new(),
    ));
    let old_handle = Box::into_raw(Box::new(ProxyOnlyHandle {
        shared: Arc::clone(&old_shared),
        view: old_view,
    }));
    for octet in 10..=15 {
        let mut guard = old_shared.0.lock().unwrap();
        let _ = guard.session.update_network_at(
            mk_net(&format!("192.168.127.{octet}"), vec!["192.0.2.53".into()]),
            Instant::now(),
        );
    }
    *current_ip.lock().unwrap() = std::net::Ipv4Addr::new(192, 168, 127, 15);
    stall_repoint.store(true, Ordering::SeqCst);
    {
        let mut guard = old_shared.0.lock().unwrap();
        guard.session.force_budget_ready_for_test();
        let _ = spawn_proxy_ip_retry_locked(&old_shared, &mut guard, Duration::from_millis(20));
    }
    repoint_rx.recv_timeout(Duration::from_secs(2)).expect("old worker entered 2s repoint");

    // 2. User stops ProxyOnly AND immediately reopens a brand-new ProxyOnly handle!
    let stop_started = Instant::now();
    ac_proxy_only_stop_handover(old_handle, 0);
    assert!(stop_started.elapsed() < Duration::from_secs(1));

    let mut new_session = crate::proxy_only::ProxyOnly::start_for_ffi_test(
        vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
        mk_net("192.168.127.15", vec!["192.0.2.53".into()]),
        dir.path(),
        "B1".into(),
        mk_dns_writer(Arc::clone(&dns_live), Arc::clone(&no_stall), Arc::clone(&no_tx)),
    )
    .expect("new proxy_only starts immediately after stop");
    {
        let routes_set = Arc::clone(&installed_routes);
        let routes_table = Arc::clone(&installed_routes);
        new_session.routes_for_test().test_local_ip_hook(Box::new(|_| Some(std::net::Ipv4Addr::new(192, 168, 127, 15))));
        new_session.routes_for_test().test_ifa_health_hook(Box::new(|_, _, _| {
            crate::route_owner::local_addr::RouteIfaHealth::Healthy
        }));
        new_session.routes_for_test().test_route_table(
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
        assert!(new_session.routes_for_test().add_via(&["203.0.113.20".into()], "192.168.127.1", Some("en0")));
    }
    assert!(dns_live.load(Ordering::SeqCst));
    assert!(installed_routes.lock().unwrap().contains("203.0.113.20"));

    // 3. Wait for old worker to finish its 2s command and attempt rollback:
    //    new session's DNS and routes MUST stay intact!
    let deadline = Instant::now() + Duration::from_secs(5);
    while old_shared.0.lock().unwrap().retry_worker_active {
        assert!(Instant::now() < deadline, "old worker did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        dns_live.load(Ordering::SeqCst),
        "old worker rollback MUST NOT delete new ProxyOnly session's DNS entry"
    );
    assert!(
        installed_routes.lock().unwrap().contains("203.0.113.20"),
        "old worker rollback MUST NOT delete new ProxyOnly session's routes"
    );
    new_session.stop();

    // 4. Also verify slow dns_writer(true) on old handle -> stop -> immediate reopen
    //    does NOT clobber new handle's DNS entry.
    let stall_dns = Arc::new(AtomicBool::new(false));
    let (dns_tx, dns_rx) = mpsc::channel::<()>();
    let dns_tx = Arc::new(Mutex::new(Some(dns_tx)));
    let paused_old = crate::proxy_only::ProxyOnly::start_for_ffi_test(
        vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
        mk_net("192.168.127.2", vec![]),
        dir.path(),
        "B1".into(),
        mk_dns_writer(Arc::clone(&dns_live), Arc::clone(&stall_dns), Arc::clone(&dns_tx)),
    )
    .expect("paused old starts");
    let pv = paused_old.status_view();
    let ps = Arc::new((
        crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::ProxyOnlyEngine,
            ProxyOnlyShared {
                session: paused_old,
                generation: 0,
                retry_deadline: None,
                retry_worker_active: false,
                in_flight_job: false,
                stopped: false,
                handover: false,
                retry_thread: None,
            },
        ),
        crate::lock_order::OrderedCondvar::new(),
    ));
    let ph = Box::into_raw(Box::new(ProxyOnlyHandle { shared: Arc::clone(&ps), view: pv }));
    stall_dns.store(true, Ordering::SeqCst);
    {
        let mut guard = ps.0.lock().unwrap();
        guard.session.set_pending_ip_refresh_for_test(mk_net("192.168.127.9", vec!["192.0.2.53".into()]));
        let _ = spawn_proxy_ip_retry_locked(&ps, &mut guard, Duration::from_millis(20));
    }
    dns_rx.recv_timeout(Duration::from_secs(2)).expect("old worker entered slow dns_writer");
    ac_proxy_only_stop_handover(ph, 0);
    let mut reopened = crate::proxy_only::ProxyOnly::start_for_ffi_test(
        vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
        mk_net("192.168.127.9", vec!["192.0.2.53".into()]),
        dir.path(),
        "B1".into(),
        mk_dns_writer(Arc::clone(&dns_live), Arc::clone(&no_stall), Arc::clone(&no_tx)),
    )
    .expect("reopened starts");
    assert!(dns_live.load(Ordering::SeqCst));
    let deadline2 = Instant::now() + Duration::from_secs(5);
    while ps.0.lock().unwrap().retry_worker_active {
        assert!(Instant::now() < deadline2);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        dns_live.load(Ordering::SeqCst),
        "old slow-DNS worker rollback MUST NOT delete reopened ProxyOnly session's DNS entry"
    );
    reopened.stop();
}

#[test]
fn proxy_only_stop_then_own_vpn_takeover_keeps_vpn_proxy_routes_when_old_2s_worker_returns() {
    use std::collections::BTreeSet;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex};

    let dir = tempfile::tempdir().unwrap();
    let dns_live = Arc::new(AtomicBool::new(false));
    let installed_routes = Arc::new(Mutex::new(BTreeSet::<String>::new()));
    let dns_flag = Arc::clone(&dns_live);
    let dns_writer: crate::proxy_only::DnsWriter = Arc::new(move |on| {
        dns_flag.store(on, Ordering::SeqCst);
        true
    });
    let mk_net = |ip: &str| crate::proxy_only::Network {
        interface: Some("en0".into()),
        gateway: Some("192.168.127.1".into()),
        dns: vec!["192.0.2.53".into()],
        default_interface: Some("en0".into()),
        local_ip: Some(ip.into()),
    };

    let old_session = crate::proxy_only::ProxyOnly::start_for_ffi_test(
        vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
        mk_net("192.168.127.2"),
        dir.path(),
        "B1".into(),
        dns_writer,
    )
    .expect("old proxy_only starts");
    let stall_repoint = Arc::new(AtomicBool::new(false));
    let current_ip = Arc::new(Mutex::new(std::net::Ipv4Addr::new(192, 168, 127, 2)));
    let (repoint_tx, repoint_rx) = mpsc::channel::<()>();
    let repoint_tx = Arc::new(Mutex::new(Some(repoint_tx)));
    {
        let routes_set = Arc::clone(&installed_routes);
        let routes_table = Arc::clone(&installed_routes);
        let stall = Arc::clone(&stall_repoint);
        let tx_slot = Arc::clone(&repoint_tx);
        let ip_slot = Arc::clone(&current_ip);
        old_session.routes_for_test().test_local_ip_hook(Box::new(move |_| Some(*ip_slot.lock().unwrap())));
        old_session.routes_for_test().test_ifa_health_hook(Box::new(|_, _, _| {
            crate::route_owner::local_addr::RouteIfaHealth::Healthy
        }));
        old_session.routes_for_test().test_route_table(
            Box::new(move |args| {
                let target = args.iter().copied().find(|a| a.starts_with("203.0.113.")).map(str::to_owned);
                if args.contains(&"delete") {
                    if let Some(t) = target { routes_set.lock().unwrap().remove(&t); }
                    return 0;
                }
                if stall.load(Ordering::SeqCst) {
                    if let Some(tx) = tx_slot.lock().unwrap().take() { let _ = tx.send(()); }
                    std::thread::sleep(Duration::from_secs(2));
                }
                if let Some(t) = target { routes_set.lock().unwrap().insert(t); }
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
        assert!(old_session.routes_for_test().add_via(&["203.0.113.20".into()], "192.168.127.1", Some("en0")));
    }

    let old_view = old_session.status_view();
    let old_shared = Arc::new((
        crate::lock_order::OrderedMutex::new(
            crate::lock_order::LockRank::ProxyOnlyEngine,
            ProxyOnlyShared {
                session: old_session,
                generation: 0,
                retry_deadline: None,
                retry_worker_active: false,
                in_flight_job: false,
                stopped: false,
                handover: false,
                retry_thread: None,
            },
        ),
        crate::lock_order::OrderedCondvar::new(),
    ));
    let old_handle = Box::into_raw(Box::new(ProxyOnlyHandle {
        shared: Arc::clone(&old_shared),
        view: old_view,
    }));
    for octet in 10..=15 {
        let mut guard = old_shared.0.lock().unwrap();
        let _ = guard.session.update_network_at(mk_net(&format!("192.168.127.{octet}")), Instant::now());
    }
    *current_ip.lock().unwrap() = std::net::Ipv4Addr::new(192, 168, 127, 15);
    stall_repoint.store(true, Ordering::SeqCst);
    {
        let mut guard = old_shared.0.lock().unwrap();
        guard.session.force_budget_ready_for_test();
        let _ = spawn_proxy_ip_retry_locked(&old_shared, &mut guard, Duration::from_millis(20));
    }
    repoint_rx.recv_timeout(Duration::from_secs(2)).expect("old worker entered 2s repoint");

    // User stops ProxyOnly (even with handover=0!) and immediately starts an
    // own VPN Engine taking over the shared proxy-routes ledger.
    ac_proxy_only_stop_handover(old_handle, 0);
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

    let deadline = Instant::now() + Duration::from_secs(5);
    while old_shared.0.lock().unwrap().retry_worker_active {
        assert!(Instant::now() < deadline, "old worker did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        installed_routes.lock().unwrap().contains("203.0.113.20"),
        "old ProxyOnly worker rollback MUST NOT delete routes after own VPN took over"
    );
    assert!(!dns_live.load(Ordering::SeqCst), "ProxyOnly DNS entry remains removed under own VPN");
    engine.stop(false, false);
}
