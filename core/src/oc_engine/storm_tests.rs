//! One test for a whole class of incidents (DESIGN §134.6): some route will
//! not settle, and the kernel echoes every write of ours as news. Whatever
//! the reason, the damage stays with that route. On 2026-12-29 two routes on
//! the wrong card took every site down, and neither the panel nor a
//! disconnect got through.

use super::*;
use std::sync::atomic::AtomicUsize;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Fault {
    /// New routes land on another card than the session's.
    OtherCard,
    /// `route change` is refused.
    MoveRefused,
    /// `route add` is refused: somebody else's route is there.
    Foreign,
    /// A route of ours will not go.
    Undeletable,
    /// The routing table cannot be read.
    NoTable,
    /// The ledger cannot be written.
    NoLedger,
}

struct Mac {
    engine: Arc<Engine>,
    support: PathBuf,
    writes: Arc<AtomicUsize>,
    fault: Arc<Mutex<Option<Fault>>>,
    quit: Arc<AtomicBool>,
    echo: Option<std::thread::JoinHandle<()>>,
}

const ROUTER: &str = "192.0.2.1";

impl Mac {
    fn new(name: &str) -> Self {
        let support = std::env::temp_dir().join(format!("ac-storm-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&support);
        std::fs::create_dir_all(&support).unwrap();
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: support.clone(), boot: Some("test-boot".into()), grace: Duration::from_secs(120), pfctl: None,
        }));
        let router: Arc<Mutex<&'static str>> = Arc::new(Mutex::new(ROUTER));
        let engine = Arc::new(Engine::new(Config {
            no_routes: true, test_active: true, support_dir: support.to_string_lossy().into_owned(),
            boot_session: "test-boot".into(), script_path: "/usr/bin/true".into(), ..Config::default()
        }, Hooks {
            state: Box::new(|_, _| {}), terminal: Box::new(|_| {}), network_available: Box::new(|| true),
            physical_network: Box::new(move |_| Some((router.lock().unwrap().to_string(), "en0".into()))),
            local_dns: Box::new(|_| vec![]), system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}),
        }, guard));
        let writes = Arc::new(AtomicUsize::new(0));
        let fault: Arc<Mutex<Option<Fault>>> = Arc::default();
        // Destination → card; the router is always ours or, for `Foreign`, not.
        let rows: Arc<Mutex<std::collections::BTreeMap<String, (&'static str, &'static str)>>> = Arc::default();
        let (run, read, count) = (rows.clone(), rows, writes.clone());
        let (while_running, while_reading) = (fault.clone(), fault.clone());
        engine.shared.routes.test_route_table(Box::new(move |args| {
            std::thread::sleep(Duration::from_millis(4)); // one /sbin/route
            count.fetch_add(1, Ordering::SeqCst);
            let fault = *while_running.lock().unwrap();
            let card = if fault == Some(Fault::OtherCard) { "en11" } else { "en0" };
            let mut rows = run.lock().unwrap();
            match args {
                ["-n", "add", _, dst, _] if fault == Some(Fault::Foreign) => { rows.insert(dst.to_string(), ("192.0.2.99", "en0")); 1 }
                ["-n", "add", _, dst, _] if !rows.contains_key(*dst) => { rows.insert(dst.to_string(), (ROUTER, card)); 0 }
                ["-n", "change", ..] if fault == Some(Fault::MoveRefused) => 1,
                ["-n", "change", _, dst, _] if rows.contains_key(*dst) => { rows.insert(dst.to_string(), (ROUTER, card)); 0 }
                ["-n", "delete", ..] if fault == Some(Fault::Undeletable) => 1,
                ["-n", "delete", _, dst] if rows.remove(*dst).is_some() => 0,
                _ => 1,
            }
        }), Box::new(move || {
            std::thread::sleep(Duration::from_millis(12)); // one netstat
            if *while_reading.lock().unwrap() == Some(Fault::NoTable) { return crate::network_check::Output::default(); }
            let mut text = "Destination Gateway Flags Netif Expire\n".to_string();
            for (dst, (gateway, card)) in read.lock().unwrap().iter() { text += &format!("{dst} {gateway} UGHS {card}\n"); }
            crate::network_check::Output { ok: true, text }
        }));
        {
            let mut c = engine.shared.core.lock().unwrap();
            c.physical_gateway = Some(ROUTER.into());
            c.config.physical_if = "en0".into();
            c.forwarder = Some(Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53, Duration::from_millis(50),
                vec!["direct.example".into()], Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }, None));
            c.hook_fired = true;
            c.watching = true;
            c.tunnel_if = Some("lo0".into());
            engine.shared.route_networks_direct(&mut c);
        }
        // Every write comes back as a routing event, as RouteWatch delivers
        // them; it settles 500 ms there, much less here to make it worse.
        let quit = Arc::new(AtomicBool::new(false));
        let echo = { let (engine, quit, writes) = (engine.clone(), quit.clone(), writes.clone()); std::thread::spawn(move || {
            let mut seen = 0;
            while !quit.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(20));
                let now = writes.load(Ordering::SeqCst);
                if now != seen {
                    seen = now;
                    engine.send(Event::Availability(true));
                    engine.send(Event::NetWatch { gateway_routes: true });
                }
            }
        }) };
        Self { engine, support, writes, fault, quit, echo: Some(echo) }
    }

    /// What a DNS worker does with an answer: how long it took, None when refused.
    fn ask(&self, name: &str, ip: Ipv4Addr, direct: bool) -> Option<Duration> {
        let source = self.engine.info().dns_source.upgrade()?;
        let epoch = self.engine.shared.core.lock().unwrap().forwarder.as_ref()?.epoch();
        let began = Instant::now();
        self.engine.shared.gate.commit(dns_forwarder::Observation {
            epoch, name: name.into(), entry: direct.then(|| "direct.example".into()),
            addresses: vec![ip], direct: if direct { vec![ip] } else { vec![] },
        }, &|| source.current(epoch, None), || self.engine.send(Event::Converge)).then(|| began.elapsed())
    }

    fn settle(&self) {
        let (done, rx) = mpsc::channel();
        self.engine.send(Event::Barrier(done));
        rx.recv_timeout(Duration::from_secs(10)).unwrap();
    }
}

impl Drop for Mac {
    fn drop(&mut self) {
        self.quit.store(true, Ordering::SeqCst);
        if let Some(echo) = self.echo.take() { let _ = echo.join(); }
        *self.fault.lock().unwrap() = None;
        self.engine.stop(false, false);
        let _ = std::fs::remove_dir_all(&self.support);
    }
}

fn site(n: u8) -> Ipv4Addr { Ipv4Addr::new(203, 0, 113, n) }

fn storm(fault: Fault) {
    // One at a time: six at once starve the timed tests beside them.
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mac = Arc::new(Mac::new(&format!("{fault:?}")));
    mac.settle();
    for n in 1..=12 { assert!(mac.ask(&format!("s{n}.direct.example"), site(n), true).is_some(), "{fault:?}: a healthy Mac routes {n}"); }

    // The fault begins, and the minute's audit is due.
    *mac.fault.lock().unwrap() = Some(fault);
    let ledger = mac.support.join(crate::route_owner::LEDGER);
    let kept = mac.support.join("kept");
    if fault == Fault::NoLedger { std::fs::rename(&ledger, &kept).unwrap(); std::fs::create_dir(&ledger).unwrap(); }
    for n in 13..=14 { let _ = mac.ask(&format!("s{n}.direct.example"), site(n), true); }
    if fault == Fault::Undeletable { let _ = mac.ask("claims.vpn.example", site(3), false); }
    {
        let mut c = mac.engine.shared.core.lock().unwrap();
        c.last_route_audit = Instant::now() - Duration::from_secs(61);
        if matches!(fault, Fault::MoveRefused | Fault::NoTable | Fault::NoLedger) { c.need_repoint(); }
    }
    mac.engine.send(Event::NetWatch { gateway_routes: true });

    let before = mac.writes.load(Ordering::SeqCst);
    let (mut slowest, mut refused, mut status) = (Duration::ZERO, 0, Duration::ZERO);
    let began = Instant::now();
    let mut n = 0u32;
    // Long enough for a loop to show, whatever the machine's speed.
    while began.elapsed() < Duration::from_secs(2) || n < 30 {
        n += 1;
        // The apps go on asking, for direct sites and for others.
        let (asking, n_) = (mac.clone(), n);
        std::thread::spawn(move || asking.ask(&format!("n{n_}.direct.example"), site(100 + (n_ % 100) as u8), true));
        match mac.ask(&format!("n{n}.vpn.example"), Ipv4Addr::from(0xC633_6400 + n % 250), false) {
            Some(took) => slowest = slowest.max(took),
            None => refused += 1,
        }
        let asked = Instant::now();
        let _ = mac.engine.split_status_json();
        status = status.max(asked.elapsed());
        std::thread::sleep(Duration::from_millis(60));
    }
    assert_eq!(refused, 0, "{fault:?}: {refused} of {n} names that have nothing to do with it were not answered");
    assert!(slowest < Duration::from_millis(500), "{fault:?}: a name of the tunnel waited {slowest:?}");
    assert!(status < Duration::from_millis(500), "{fault:?}: the panel waited {status:?} for the status");
    // One write per new direct site at most three times over (add, take back,
    // add again), and a handful of repairs; a loop makes hundreds.
    let spent = mac.writes.load(Ordering::SeqCst) - before;
    assert!(spent < 3 * n as usize + 60, "{fault:?}: {spent} route writes in {:?} for {n} new sites", began.elapsed());
    if matches!(fault, Fault::OtherCard | Fault::MoveRefused | Fault::Foreign | Fault::Undeletable) {
        assert!(mac.ask("s1.direct.example", site(1), true).is_some(), "{fault:?}: a direct site that was fine must stay reachable");
        assert!(mac.engine.shared.core.lock().unwrap().proxy_routes_ready, "{fault:?}: the proxies must not wait for one route");
    }

    let asked = Instant::now();
    mac.engine.stop(false, false);
    while !mac.engine.shared.core.lock().unwrap().stop_requested {
        assert!(asked.elapsed() < Duration::from_secs(1), "{fault:?}: the disconnect did not get through");
        std::thread::sleep(Duration::from_millis(2));
    }
    if fault == Fault::NoLedger { std::fs::remove_dir(&ledger).unwrap(); std::fs::rename(&kept, &ledger).unwrap(); }
}

#[test]
fn a_route_on_another_card_hurts_nobody_else() { storm(Fault::OtherCard); }
#[test]
fn a_refused_move_hurts_nobody_else() { storm(Fault::MoveRefused); }
#[test]
fn somebody_elses_route_hurts_nobody_else() { storm(Fault::Foreign); }
#[test]
fn a_route_that_will_not_go_hurts_nobody_else() { storm(Fault::Undeletable); }
#[test]
fn an_unreadable_table_leaves_the_tunnel_alone() { storm(Fault::NoTable); }
#[test]
fn an_unwritable_ledger_leaves_the_tunnel_alone() { storm(Fault::NoLedger); }

/// However long the engine is at something, only its own work waits.
#[test]
fn a_busy_engine_holds_nobody_up() {
    let mac = Mac::new("busy");
    mac.settle();
    assert!(mac.ask("s1.direct.example", site(1), true).is_some());
    let source = mac.engine.info().dns_source.upgrade().unwrap();
    let epoch = mac.engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
    let commit = |name: &str, ip: Ipv4Addr, direct: bool| mac.engine.shared.gate.commit(dns_forwarder::Observation {
        epoch, name: name.into(), entry: None, addresses: vec![ip], direct: if direct { vec![ip] } else { vec![] },
    }, &|| source.current(epoch, None), || mac.engine.send(Event::Converge));
    let (started, busy) = mpsc::channel();
    mac.engine.send(Event::Ask(Box::new(move |_, _| { started.send(()).unwrap(); std::thread::sleep(Duration::from_millis(1500)); })));
    busy.recv_timeout(Duration::from_secs(5)).unwrap();
    let began = Instant::now();
    for n in 0..40 { assert!(commit(&format!("n{n}.vpn.example"), Ipv4Addr::new(198, 51, 100, n), false)); }
    assert!(commit("s1.direct.example", site(1), true), "a direct site that is already set up");
    assert!(mac.engine.split_status_json().contains("splitRunning") && mac.engine.connections_json().starts_with('['));
    assert!(!mac.engine.retry_now() && !mac.engine.verified_tunnel(7) && !mac.engine.recheck_egress(1));
    mac.engine.stop(false, false);
    assert!(began.elapsed() < Duration::from_millis(900), "somebody waited for the engine: {:?}", began.elapsed());
    // A name that does need the engine is let go with the session.
    assert!(!commit("s2.direct.example", site(2), true));
    assert!(began.elapsed() < Duration::from_millis(1000));
}

#[test]
fn unfinished_work_is_tried_again_by_itself_and_ever_less_often() {
    assert_eq!((1..=8).map(|n| Repair::pause(n).as_secs()).collect::<Vec<_>>(), [1, 2, 4, 8, 16, 32, 60, 60]);
    // Nothing but the clock: no event, no DNS query.
    let mac = Mac::new("repair");
    mac.settle();
    assert!(mac.ask("s1.direct.example", site(1), true).is_some());
    *mac.fault.lock().unwrap() = Some(Fault::NoTable);
    mac.engine.shared.core.lock().unwrap().need_repoint();
    assert!(mac.ask("s2.direct.example", site(2), true).is_none());
    *mac.fault.lock().unwrap() = None;
    let began = Instant::now();
    while mac.engine.shared.core.lock().unwrap().routes_need_repoint {
        assert!(began.elapsed() < Duration::from_secs(4), "the repair never came");
        std::thread::sleep(Duration::from_millis(20));
    }
    mac.settle();
    assert!(mac.ask("s2.direct.example", site(2), true).is_some());
}

#[test]
fn stop_aborts_inflight_network_change_and_signals_child_immediately() {
    // Regression (§141): when disconnect arrives while ac-engine is busy inside
    // follow_network (blocked on a slow route command), Engine::stop must flag
    // manual disconnect and signal openconnect immediately instead of waiting
    // behind the rest of follow_network, and follow_network must not reload PF.
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path().to_path_buf();
    let script = support.join("fake-oc.sh");
    let got_term = support.join("got-term");
    // POSIX /bin/sh defers traps until a foreground child exits; backgrounding
    // sleep and waiting lets SIGTERM interrupt wait immediately (<5 ms).
    std::fs::write(&script, format!(
        "#!/bin/sh\n\
         trap 'echo term > \"{}\"; kill $! 2>/dev/null || true; exit 0' TERM\n\
         echo 'AC_HOOK connect tun=utun9 gateway=192.0.2.10 phys=en0 physgw=192.0.2.1'\n\
         while :; do sleep 60 & wait $!; done\n",
        got_term.display()
    )).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

    let pf_stub = support.join("pfctl");
    let pf_count_file = support.join("pf-loads");
    std::fs::write(&pf_stub, format!(
        "#!/bin/sh\n\
         case \"$*\" in\n\
           -E) echo 'Token: 7' >&2 ;;\n\
           '-s info') echo 'Status: Enabled' ;;\n\
           *'-s rules') echo 'block drop out quick all' ;;\n\
           *' -f -') echo x >> \"{}\"; cat >/dev/null ;;\n\
         esac\n",
        pf_count_file.display()
    )).unwrap();
    std::fs::set_permissions(&pf_stub, std::fs::Permissions::from_mode(0o700)).unwrap();

    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: support.clone(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(pf_stub.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let router = Arc::new(Mutex::new("192.0.2.1".to_string()));
    let router_hook = Arc::clone(&router);
    let stopped = Arc::new(AtomicBool::new(false));
    let stopped_hook = Arc::clone(&stopped);
    let engine = Engine::new(Config {
        server: "vpn.example".into(),
        username: "u".into(),
        password: "p".into(),
        openconnect_path: Some(script.to_string_lossy().into_owned()),
        script_path: "/usr/bin/true".into(),
        cookie_store_path: support.join("cookie.json").to_string_lossy().into_owned(),
        physical_if: "en0".into(),
        no_routes: true,
        test_active: true,
        support_dir: support.to_string_lossy().into_owned(),
        boot_session: "B1".into(),
        drop_protection: true,
        direct_domains: Some(vec!["direct.example".into()]),
        ..Config::default()
    }, Hooks {
        state: Box::new(|_, _| {}),
        terminal: Box::new(|_| {}),
        network_available: Box::new(|| true),
        physical_network: Box::new(move |_| Some((router_hook.lock().unwrap().clone(), "en0".into()))),
        local_dns: Box::new(|_| vec!["192.0.2.53".into()]),
        system_roots: Box::new(|| None),
        verify_bundled_code: Box::new(|_| true),
        stopped: Box::new(move || stopped_hook.store(true, Ordering::SeqCst)),
    }, Arc::clone(&guard));

    let (route_entered_tx, route_entered_rx) = mpsc::channel();
    let (route_release_tx, route_release_rx) = mpsc::channel();
    let route_release_rx = Arc::new(Mutex::new(route_release_rx));
    let route_entered_tx = Arc::new(Mutex::new(Some(route_entered_tx)));
    let stall_next_route = Arc::new(AtomicBool::new(false));
    let stall_flag = Arc::clone(&stall_next_route);
    engine.shared.routes.test_route_table(
        Box::new(move |_args| {
            if stall_flag.swap(false, Ordering::SeqCst) {
                if let Some(tx) = route_entered_tx.lock().unwrap().take() { let _ = tx.send(()); }
                let _ = route_release_rx.lock().unwrap().recv_timeout(Duration::from_secs(4));
            }
            0
        }),
        Box::new(|| crate::network_check::Output {
            ok: true,
            text: "Destination Gateway Flags Netif Expire\n203.0.113.9 192.0.2.1 UGHS en0\n".into(),
        }),
    );

    engine.start();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !engine.info().tunnel_ready {
        assert!(Instant::now() < deadline, "fake openconnect did not connect");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(engine.shared.routes.add_via(&["203.0.113.9".into()], "192.0.2.1", Some("en0")));
    engine.shared.core.lock().unwrap().watching = true;

    // Trigger a router switch whose route repoint stalls for up to 4 s.
    *router.lock().unwrap() = "192.0.2.2".into();
    stall_next_route.store(true, Ordering::SeqCst);
    engine.network_changed();
    route_entered_rx.recv_timeout(Duration::from_secs(3)).expect("follow_network entered slow route");

    // Disconnect while follow_network is stuck in the slow route command.
    let loads_before = std::fs::read_to_string(&pf_count_file).unwrap_or_default().lines().count();
    let stop_started = Instant::now();
    guard.supersede_own_holders();
    guard.release(None, network_guard::reason::USER);
    engine.stop(false, true);

    // Child must receive SIGTERM right away (while the slow route is still blocked).
    let term_deadline = Instant::now() + Duration::from_secs(1);
    while !got_term.exists() {
        assert!(Instant::now() < term_deadline, "child was not signaled immediately during slow network change");
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(stop_started.elapsed() < Duration::from_secs(1));
    assert!(support.join("manual-disconnect").exists());

    // Release the slow route and confirm follow_network does NOT reload PF.
    let _ = route_release_tx.send(());
    let done_deadline = Instant::now() + Duration::from_secs(3);
    while !stopped.load(Ordering::SeqCst) {
        assert!(Instant::now() < done_deadline, "engine did not finish manual stop");
        std::thread::sleep(Duration::from_millis(20));
    }
    let loads_after = std::fs::read_to_string(&pf_count_file).unwrap_or_default().lines().count();
    assert_eq!(loads_after, loads_before, "follow_network must not reload PF after stop");
    assert!(!guard.is_holding_locked(), "PF must remain released after stop");
    drop(engine);
}

#[test]
fn stop_kills_hung_child_process_group_within_four_seconds() {
    // Regression (§141): when openconnect ignores SIGTERM (e.g. hung logout on
    // a changed network) and has a subshell holding stdout open, manual stop
    // must kill the whole process group and finish well under 5 s (not 8 s+).
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path().to_path_buf();
    let script = support.join("hung-oc.sh");
    let sub_pid_file = support.join("sub.pid");
    std::fs::write(&script, format!(
        "#!/bin/sh\n\
         trap '' TERM\n\
         /bin/sleep 30 &\n\
         echo $! > \"{}\"\n\
         echo 'AC_HOOK connect tun=utun9 gateway=192.0.2.10 phys=en0 physgw=192.0.2.1'\n\
         wait\n",
        sub_pid_file.display()
    )).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: support.clone(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: None,
    }));
    let stopped = Arc::new(AtomicBool::new(false));
    let stopped_hook = Arc::clone(&stopped);
    let engine = Engine::new(Config {
        server: "vpn.example".into(),
        username: "u".into(),
        password: "p".into(),
        openconnect_path: Some(script.to_string_lossy().into_owned()),
        script_path: "/usr/bin/true".into(),
        cookie_store_path: support.join("cookie.json").to_string_lossy().into_owned(),
        physical_if: "en0".into(),
        no_routes: true,
        test_active: true,
        support_dir: support.to_string_lossy().into_owned(),
        boot_session: "B1".into(),
        drop_protection: false,
        ..Config::default()
    }, Hooks {
        state: Box::new(|_, _| {}),
        terminal: Box::new(|_| {}),
        network_available: Box::new(|| true),
        physical_network: Box::new(|_| Some(("192.0.2.1".into(), "en0".into()))),
        local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None),
        verify_bundled_code: Box::new(|_| true),
        stopped: Box::new(move || stopped_hook.store(true, Ordering::SeqCst)),
    }, guard);

    engine.start();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !engine.info().tunnel_ready || !sub_pid_file.exists() {
        assert!(Instant::now() < deadline, "hung openconnect stub did not connect");
        std::thread::sleep(Duration::from_millis(20));
    }
    let sub_pid: i32 = std::fs::read_to_string(&sub_pid_file).unwrap().trim().parse().unwrap();

    let started = Instant::now();
    engine.stop(false, true);
    let stop_deadline = Instant::now() + Duration::from_secs(5);
    while !stopped.load(Ordering::SeqCst) {
        assert!(Instant::now() < stop_deadline, "manual stop exceeded 5 s on hung child");
        std::thread::sleep(Duration::from_millis(25));
    }
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_millis(4500), "manual stop took {:?} (expected < 4.5s)", elapsed);
    // The grandchild sleeping process in the process group must also be gone.
    std::thread::sleep(Duration::from_millis(100));
    assert_ne!(unsafe { libc::kill(sub_pid, 0) }, 0, "grandchild process survived StopKill");
    drop(engine);
}

#[test]
fn stop_kills_hung_child_when_the_kill_thread_cannot_start() {
    // §169: without the kill thread the engine ends the child itself.
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path().to_path_buf();
    let script = support.join("hung-oc.sh");
    let sub_pid_file = support.join("sub.pid");
    std::fs::write(&script, format!(
        "#!/bin/sh\n\
         trap '' TERM\n\
         /bin/sleep 30 &\n\
         echo $! > \"{}\"\n\
         echo 'AC_HOOK connect tun=utun9 gateway=192.0.2.10 phys=en0 physgw=192.0.2.1'\n\
         wait\n",
        sub_pid_file.display()
    )).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: support.clone(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: None,
    }));
    let stopped = Arc::new(AtomicBool::new(false));
    let stopped_hook = Arc::clone(&stopped);
    let engine = Engine::new(Config {
        server: "vpn.example".into(),
        username: "u".into(),
        password: "p".into(),
        openconnect_path: Some(script.to_string_lossy().into_owned()),
        script_path: "/usr/bin/true".into(),
        cookie_store_path: support.join("cookie.json").to_string_lossy().into_owned(),
        physical_if: "en0".into(),
        no_routes: true,
        test_active: true,
        support_dir: support.to_string_lossy().into_owned(),
        boot_session: "B1".into(),
        drop_protection: false,
        ..Config::default()
    }, Hooks {
        state: Box::new(|_, _| {}),
        terminal: Box::new(|_| {}),
        network_available: Box::new(|| true),
        physical_network: Box::new(|_| Some(("192.0.2.1".into(), "en0".into()))),
        local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None),
        verify_bundled_code: Box::new(|_| true),
        stopped: Box::new(move || stopped_hook.store(true, Ordering::SeqCst)),
    }, guard);

    engine.start();
    let deadline = Instant::now() + Duration::from_secs(5);
    while !engine.info().tunnel_ready || !sub_pid_file.exists() {
        assert!(Instant::now() < deadline, "hung openconnect stub did not connect");
        std::thread::sleep(Duration::from_millis(20));
    }
    let sub_pid: i32 = std::fs::read_to_string(&sub_pid_file).unwrap().trim().parse().unwrap();

    let started = Instant::now();
    crate::threads::fail_next("ac-stop-kill", usize::MAX);
    engine.stop(false, true);
    let stop_deadline = Instant::now() + Duration::from_secs(5);
    while !stopped.load(Ordering::SeqCst) {
        assert!(Instant::now() < stop_deadline, "manual stop exceeded 5 s on hung child");
        std::thread::sleep(Duration::from_millis(25));
    }
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_millis(4500), "manual stop took {:?} (expected < 4.5s)", elapsed);
    // The grandchild sleeping process in the process group must also be gone.
    std::thread::sleep(Duration::from_millis(100));
    assert_ne!(unsafe { libc::kill(sub_pid, 0) }, 0, "grandchild process survived StopKill");
    drop(engine);
}

#[test]
fn openconnect_only_starts_once_its_end_can_be_noticed() {
    // §169: without the thread that waits for it, openconnect's end would go
    // unnoticed: no reconnect, and a disconnect that never finishes.
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path().to_path_buf();
    let (script, runs) = (support.join("oc.sh"), support.join("runs"));
    std::fs::write(&script, format!("#!/bin/sh\necho run >> \"{}\"\nexit 1\n", runs.display())).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: support.clone(), boot: Some("B1".into()), grace: Duration::from_secs(120), pfctl: None,
    }));
    let stopped = Arc::new(AtomicBool::new(false));
    let stopped_hook = Arc::clone(&stopped);
    let engine = Engine::new(Config {
        server: "vpn.example".into(), username: "u".into(), password: "p".into(),
        openconnect_path: Some(script.to_string_lossy().into_owned()), script_path: "/usr/bin/true".into(),
        cookie_store_path: support.join("cookie.json").to_string_lossy().into_owned(),
        physical_if: "en0".into(), no_routes: true, test_active: true,
        support_dir: support.to_string_lossy().into_owned(), boot_session: "B1".into(), drop_protection: false,
        ..Config::default()
    }, Hooks {
        state: Box::new(|_, _| {}), terminal: Box::new(|_| {}), network_available: Box::new(|| true),
        physical_network: Box::new(|_| Some(("192.0.2.1".into(), "en0".into()))), local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| true),
        stopped: Box::new(move || stopped_hook.store(true, Ordering::SeqCst)),
    }, guard);
    // Runs on the engine's own thread, where openconnect is started.
    engine.ask(|_, _| crate::threads::fail_next("ac-engine-wait", usize::MAX)).expect("engine answers");
    engine.start();
    std::thread::sleep(Duration::from_millis(400));
    assert!(!runs.exists(), "openconnect ran with nobody waiting for it");
    engine.stop(false, true);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !stopped.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "the disconnect never finished");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn an_engine_whose_hold_was_given_away_ends_with_a_reason_instead_of_waiting() {
    // §171: it used to return without a word and stay on "正在连接" for good.
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path().to_path_buf();
    let (script, runs) = (support.join("oc.sh"), support.join("runs"));
    std::fs::write(&script, format!("#!/bin/sh\necho run >> \"{}\"\nexit 1\n", runs.display())).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: support.clone(), boot: Some("B1".into()), grace: Duration::from_secs(120), pfctl: None,
    }));
    let stopped = Arc::new(AtomicBool::new(false));
    let stopped_hook = Arc::clone(&stopped);
    let engine = Engine::new(Config {
        server: "vpn.example".into(), username: "u".into(), password: "p".into(),
        openconnect_path: Some(script.to_string_lossy().into_owned()), script_path: "/usr/bin/true".into(),
        cookie_store_path: support.join("cookie.json").to_string_lossy().into_owned(),
        physical_if: "en0".into(), no_routes: true, test_active: true,
        support_dir: support.to_string_lossy().into_owned(), boot_session: "B1".into(), drop_protection: false,
        ..Config::default()
    }, Hooks {
        state: Box::new(|_, _| {}), terminal: Box::new(|_| {}), network_available: Box::new(|| true),
        physical_network: Box::new(|_| Some(("192.0.2.1".into(), "en0".into()))), local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| true),
        stopped: Box::new(move || stopped_hook.store(true, Ordering::SeqCst)),
    }, guard);
    let holder_guard = Arc::clone(&engine.shared.guard);
    holder_guard.supersede_own_holders();
    engine.start();
    let deadline = Instant::now() + Duration::from_secs(10);
    while engine.info().last_terminal.is_none() {
        assert!(Instant::now() < deadline, "the engine waits in silence");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(engine.info().last_terminal, Some(Terminal::AttemptsExhausted as i32));
    assert_eq!(engine.info().last_error.as_deref(), Some(LOGIN_SUPERSEDED));
    assert!(!runs.exists(), "it must not log in without its hold");
    // The stop of a really replaced engine is still answered.
    engine.stop(true, true);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !stopped.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "a late stop was not answered");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_kept_engine_logs_in_again_without_closing_the_network_after_drop_off() {
    // §171: drop protection goes off under the guard lock while the engine has
    // not heard of it yet. It keeps trying to log in, and the login rules it
    // would load before each try must not close the network again.
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path().to_path_buf();
    let (script, runs) = (support.join("oc.sh"), support.join("runs"));
    std::fs::write(&script, format!("#!/bin/sh\necho run >> \"{}\"\nexit 1\n", runs.display())).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    let (pfctl, loads) = (support.join("pfctl"), support.join("loads"));
    std::fs::write(&pfctl, format!("#!/bin/sh\ncase \"$*\" in\n    -E) echo 'Token : 88' >&2 ;;\n    '-s info') echo 'Status: Enabled' ;;\n    '-s rules') echo 'anchor \"com.apple/300.AlwaysConnect\" all' ;;\n    '-a com.apple -s Anchors') echo '  com.apple/300.AlwaysConnect' ;;\n    *' -f -') cat > \"{0}/rules\"; echo load >> \"{0}/loads\" ;;\n    *'AlwaysConnect -s rules') cat \"{0}/rules\" 2>/dev/null || true ;;\n    *' -F rules') : > \"{0}/rules\" ;;\nesac\nexit 0\n", support.display())).unwrap();
    std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o700)).unwrap();
    let lines = |path: &std::path::Path| std::fs::read_to_string(path).unwrap_or_default().lines().count();
    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: support.clone(), boot: Some("B1".into()), grace: Duration::from_secs(120), pfctl: Some(pfctl.to_string_lossy().into_owned()),
    }));
    let stopped = Arc::new(AtomicBool::new(false));
    let stopped_hook = Arc::clone(&stopped);
    let engine = Engine::new(Config {
        server: "vpn.example".into(), username: "u".into(), password: "p".into(),
        openconnect_path: Some(script.to_string_lossy().into_owned()), script_path: "/usr/bin/true".into(),
        cookie_store_path: support.join("cookie.json").to_string_lossy().into_owned(),
        physical_if: "en0".into(), no_routes: true, test_active: true,
        support_dir: support.to_string_lossy().into_owned(), boot_session: "B1".into(), drop_protection: true, login_port: Some(443), login_gateways: vec!["192.0.2.10".into()],
        test_backoff_cap: Some(0.05),
        ..Config::default()
    }, Hooks {
        state: Box::new(|_, _| {}), terminal: Box::new(|_| {}), network_available: Box::new(|| true),
        physical_network: Box::new(|_| Some(("192.0.2.1".into(), "en0".into()))), local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| true),
        stopped: Box::new(move || stopped_hook.store(true, Ordering::SeqCst)),
    }, guard);
    let engine_guard = Arc::clone(&engine.shared.guard);
    engine_guard.owner_attached();
    engine.start();
    let wait_runs = |wanted: usize| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while lines(&runs) < wanted {
            assert!(Instant::now() < deadline, "no further login attempt ({} of {wanted}): {:?}", lines(&runs), engine.info().last_error);
            std::thread::sleep(Duration::from_millis(10));
        }
    };
    wait_runs(1);
    assert!(lines(&loads) >= 1, "protected while drop protection is on");
    assert!(!engine_guard.disable_drop_protection_and_release(network_guard::reason::USER));
    let (loads_then, runs_then) = (lines(&loads), lines(&runs));
    wait_runs(runs_then + 2);
    assert_eq!(lines(&loads), loads_then, "a late load closed the network after drop-off");
    assert!(!engine_guard.is_holding_locked());
    engine.stop(true, true);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !stopped.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "a late stop was not answered");
        std::thread::sleep(Duration::from_millis(20));
    }
}
