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
