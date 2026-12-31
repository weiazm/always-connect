//! Multiple physical-network flaps through the real queue and child readers.
use super::*;
use std::sync::mpsc::Receiver;
use std::os::unix::fs::PermissionsExt;

struct Fixture {
    engine: Engine,
    dir: PathBuf,
    available: Arc<AtomicBool>,
    stopped: Receiver<()>,
}
fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    // Only a failure waits this long; two reconnects take almost four seconds.
    let deadline = Instant::now() + Duration::from_secs(15);
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}
impl Fixture {
    fn new() -> Self {
        Self::with_physical_facts(false)
    }
    fn with_physical_facts(stable: bool) -> Self {
        Self::scripted(
            r#"#!/bin/sh
root=$(dirname "$0")
read -r credential
if mkdir "$root/first" 2>/dev/null; then
    trap '' TERM
    touch "$root/ready"
    while [ ! -f "$root/exit" ]; do sleep 0.01; done
else
    printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
    printf 'SECOND_CHILD_OUTPUT\n'
    while [ ! -f "$root/finish" ]; do sleep 0.01; done
fi
"#,
            stable,
            |_| {},
        )
    }
    fn scripted(script: &str, stable: bool, tune: impl FnOnce(&mut Config)) -> Self {
        static NEXT_FIXTURE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ac-flaps-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&dir).unwrap();
        let cli = dir.join("openconnect");
        std::fs::write(&cli, script).unwrap();
        let pfctl = dir.join("pfctl");
        std::fs::write(
            &pfctl,
            "#!/bin/sh\ncase \"$*\" in\n  -E) echo 'Token : 123' >&2 ;;\n  '-s info') echo 'Status: Enabled' ;;\n  *'-s rules') echo 'block drop out quick all' ;;\n  *'-f -') cat >/dev/null ;;\nesac\n",
        )
        .unwrap();
        for file in [&cli, &pfctl] {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(),
            boot: Some("test".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into()),
        }));
        guard.owner_attached();
        let available = Arc::new(AtomicBool::new(true));
        let network = available.clone();
        let (stopped_tx, stopped) = mpsc::channel();
        let mut config = Config {
            no_routes: true,
            test_active: true,
            test_openconnect: Some(cli.to_string_lossy().into()),
            script_path: "/usr/bin/true".into(),
            support_dir: dir.to_string_lossy().into(),
            cookie_store_path: dir.join("cookie.json").to_string_lossy().into(),
            physical_if: "en0".into(),
            drop_protection: true,
            password: "p".into(),
            server: "https://vpn.example".into(),
            ..Config::default()
        };
        tune(&mut config);
        let engine = Engine::new(
            config,
            Hooks {
                state: Box::new(|_, _| {}),
                terminal: Box::new(|_| {}),
                physical_network: Box::new(move |_| {
                    stable.then(|| ("192.168.1.1".into(), "en0".into()))
                }),
                network_available: Box::new(move || network.load(Ordering::SeqCst)),
                local_dns: Box::new(|_| vec![]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| false),
                stopped: Box::new(move || {
                    let _ = stopped_tx.send(());
                }),
            },
            guard,
        );
        Self {
            engine,
            dir,
            available,
            stopped,
        }
    }
    fn barrier(&self) {
        let (sent, done) = mpsc::channel();
        self.engine.send(Event::Barrier(sent));
        done.recv_timeout(Duration::from_secs(5)).unwrap();
    }
    fn network(&self, available: bool, deadline: Option<u64>) {
        self.available.store(available, Ordering::SeqCst);
        self.engine.send(Event::Availability(available));
        if let Some(token) = deadline {
            self.engine.send(Event::OfflineDeadline(token));
        }
        self.barrier();
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::write(self.dir.join("exit"), "");
        let _ = std::fs::write(self.dir.join("finish"), "");
        if !self.engine.shared.core.lock().unwrap().finished {
            self.engine.stop(false, true);
            let _ = self.stopped.recv_timeout(Duration::from_secs(5));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn double_flap_consumes_exit_intent_and_processes_new_child_output() {
    let f = Fixture::new();
    f.engine.start();
    assert!(wait_until(|| f.dir.join("ready").exists()));
    let old_generation = f.engine.shared.core.lock().unwrap().generation;
    f.network(false, Some(1));
    f.network(true, None);
    assert!(f.engine.shared.core.lock().unwrap().resume_after_exit);
    f.network(false, Some(2));
    std::fs::write(f.dir.join("exit"), "").unwrap();
    assert!(wait_until(|| f
        .engine
        .shared
        .core
        .lock()
        .unwrap()
        .child
        .is_none()));
    let stale_after_exit = f.engine.shared.core.lock().unwrap().resume_after_exit;
    f.network(true, None);
    let output_received = wait_until(|| {
        f.engine
            .shared
            .core
            .lock()
            .unwrap()
            .tail
            .iter()
            .any(|line| line == "SECOND_CHILD_OUTPUT")
    });
    let core = f.engine.shared.core.lock().unwrap();
    let new_generation = core.generation;
    let hook_fired = core.hook_fired;
    let stale_on_new_child = core.resume_after_exit;
    let held = f.engine.shared.guard.held_locked().is_some();
    drop(core);
    // Cleanup also runs on any assertion failure, including negative controls.
    drop(f);
    assert!(
        output_received && hook_fired,
        "real child Output/AC_HOOK events must reach the new generation"
    );

    assert!(
        !stale_after_exit,
        "old exit intent must be consumed even while paused"
    );
    assert!(new_generation > old_generation);
    assert!(
        !stale_on_new_child,
        "new generation must not inherit output suppression"
    );
    assert!(
        held,
        "new hook must install protection through the fake guard"
    );
}

#[test]
fn paused_split_recovery_preserves_blocking_until_restoration() {
    let f = Fixture::new();
    let shared = &f.engine.shared;
    let inputs = Inputs {
        tunnel_if: "utun99".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        direct_table: true,
        strict_dns: true,
        block_direct: true,
        ..Inputs::default()
    };
    assert!(shared.guard.apply(&shared.holder, false, &inputs).is_none());
    let (blocked_while_paused, rearmed_after_restore, no_spawn, terminal_retired) = {
        let mut c = shared.core.lock().unwrap();
        c.network.start();
        c.network.observe(false);
        c.network.deadline(1, false);
        c.last_pf = Some((inputs.tunnel_if.clone(), inputs.gateway_ips.clone()));
        c.last_allow_direct_egress = false;
        c.pf_needs_load = true;
        // Upstream mandatory recovery must remain usable during a pause.
        assert!(shared.apply_base_pf(&mut c));
        assert!(!c.pf_needs_load);
        // Reinstall an upstream split base, as a route/PF retry would do.
        assert!(shared.guard.apply(&shared.holder, false, &inputs).is_none());
        assert!(shared.rearm_direct_after_sync(&mut c));
        let blocked = shared.guard.held_locked().unwrap().1.block_direct;
        shared.spawn_next(&mut c);
        let no_spawn = c.attempts == 0;
        c.network.observe(true);
        assert!(shared.rearm_direct_after_sync(&mut c));
        let rearmed = !shared.guard.held_locked().unwrap().1.block_direct;
        shared.guard.own_engine_started(&shared.holder);
        assert!(shared.guard.gateway_lookup_context_locked().context.is_some());
        shared.finish_terminal(&mut c, Terminal::AuthFailure, "fixture terminal");
        c.network.paused = true;
        let terminal_retired =
            shared.guard.gateway_lookup_context_locked().context.is_none() && c.network.observe(true).is_empty();
        (blocked, rearmed, no_spawn, terminal_retired)
    };
    drop(f);
    assert!(
        blocked_while_paused,
        "split recovery must not reopen bypasses during offline pause"
    );
    assert!(
        rearmed_after_restore,
        "restoration must retain upstream split recovery"
    );
    assert!(
        no_spawn,
        "mandatory recovery cannot respawn an offline engine"
    );
    assert!(
        terminal_retired,
        "terminal cleanup must retire both guard and network intent"
    );
}

#[test]
fn paused_engine_does_not_reconfirm_a_stopping_childs_interface() {
    let f = Fixture::new();
    let (paused, restored) = {
        let shared = &f.engine.shared;
        let mut c = shared.core.lock().unwrap();
        c.network.start();
        c.network.observe(false);
        c.network.deadline(1, false);
        c.hook_fired = true;
        c.child = Some(Child {
            pid: i32::MAX, // State-only fixture; never use a process-group signal target.
            generation: c.generation,
            alive: Arc::new(AtomicBool::new(true)),
        });
        let name = if cfg!(target_os = "macos") {
            "lo0"
        } else {
            "lo"
        };
        c.tunnel_lease = Some(TunnelLease {
            name: name.into(),
            index: interface_index(name).unwrap(),
            generation: c.generation,
            confirmed_at: Instant::now(),
        });
        let paused = shared.reconfirm_tunnel(&mut c);
        c.tunnel_if = None;
        c.network.observe(true);
        let restored = shared.reconfirm_tunnel(&mut c);
        c.child = None;
        c.finished = true;
        (paused, restored)
    };
    drop(f);
    assert!(
        !paused,
        "offline refresh must not reconfirm the child being cancelled"
    );
    assert!(
        restored,
        "restoration still permits upstream exact-interface reconfirmation"
    );
}

// F12: use the same Availability + NetWatch queue pair as the route watcher.
fn mandatory_retry_via_watcher(stable_facts: bool) {
    let f = Fixture::with_physical_facts(stable_facts);
    let shared = &f.engine.shared;
    let inputs = Inputs {
        tunnel_if: "utun99".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        ..Inputs::default()
    };
    assert!(shared.guard.apply(&shared.holder, true, &inputs).is_none());
    std::fs::write(
        f.dir.join("pfctl"),
        r#"#!/bin/sh
root=$(dirname "$0")
if [ -f "$root/fail" ]; then exit 1; fi
case "$*" in
    -E) echo 'Token : 123' >&2 ;;
    '-s info') echo 'Status: Enabled' ;;
    *'-s rules') echo 'block drop out quick all' ;;
    *'-f -') cat >/dev/null ;;
esac
"#,
    )
    .unwrap();
    {
        let mut c = shared.core.lock().unwrap();
        c.network.start();
        c.watching = true;
        c.physical_gateway = stable_facts.then(|| "192.168.1.1".into());
        c.last_pf = Some((inputs.tunnel_if.clone(), inputs.gateway_ips.clone()));
        c.last_allow_direct_egress = true;
    }
    std::fs::write(f.dir.join("fail"), "").unwrap();
    f.network(false, Some(1));
    let initial_pending = shared.core.lock().unwrap().pf_needs_load;
    std::fs::remove_file(f.dir.join("fail")).unwrap();
    f.network(false, None);
    shared.send(Event::NetWatch { gateway_routes: false });
    f.barrier();
    let (pending, paused, attempts) = {
        let mut c = shared.core.lock().unwrap();
        let result = (c.pf_needs_load, c.network.paused, c.attempts);
        c.finished = true;
        result
    };
    let record: network_guard::Record =
        serde_json::from_slice(&std::fs::read(f.dir.join("guard.json")).unwrap()).unwrap();
    drop(f);
    assert!(initial_pending && paused);
    assert_eq!(
        attempts, 0,
        "mandatory retry must not respawn while offline"
    );
    assert!(!pending && !record.connected,
        "offline watcher must retry mandatory blocking even with unchanged or absent physical facts");
}
#[test]
fn offline_watcher_retries_failed_blocking_load() {
    mandatory_retry_via_watcher(true);
}
#[test]
fn offline_watcher_retries_blocking_without_physical_facts() {
    mandatory_retry_via_watcher(false);
}

#[test]
fn offline_keeps_an_established_session_and_pauses_only_after_it_exits() {
    let f = Fixture::with_physical_facts(true);
    std::fs::write(
        f.dir.join("openconnect"),
        r#"#!/bin/sh
root=$(dirname "$0")
read -r credential
if mkdir "$root/first" 2>/dev/null; then
    trap 'touch "$root/term"' TERM
    printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
    while [ ! -f "$root/exit" ]; do sleep 0.01; done
else
    touch "$root/second"
    while [ ! -f "$root/finish" ]; do sleep 0.01; done
fi
"#,
    )
    .unwrap();
    f.engine.start();
    let hooked = wait_until(|| f.engine.shared.core.lock().unwrap().hook_fired);
    // Lose the network past the debounce: the live session is kept.
    f.network(false, Some(1));
    let (held, paused_while_held, alive) = {
        let c = f.engine.shared.core.lock().unwrap();
        (c.network.held(), c.network.paused, c.child_alive())
    };
    std::thread::sleep(Duration::from_millis(200));
    let terminated = f.dir.join("term").exists();
    // Network back while held: nothing to resume, the same child continues.
    f.network(true, None);
    let (cleared, attempts_after_restore) = {
        let c = f.engine.shared.core.lock().unwrap();
        (!c.network.held() && !c.resume_after_exit, c.attempts)
    };
    // Lose it again, then the session ends on its own while still offline.
    f.network(false, Some(2));
    std::fs::write(f.dir.join("exit"), "").unwrap();
    let exited = wait_until(|| f.engine.shared.core.lock().unwrap().child.is_none());
    f.barrier();
    let (paused_after_exit, attempts_offline, protected) = {
        let c = f.engine.shared.core.lock().unwrap();
        (c.network.paused, c.attempts, f.engine.shared.guard.held_locked().is_some())
    };
    // Restoration resumes exactly once.
    f.network(true, None);
    let respawned = wait_until(|| f.dir.join("second").exists());
    let attempts_final = f.engine.shared.core.lock().unwrap().attempts;
    drop(f);
    assert!(hooked && exited, "fixture must establish and then end a session");
    assert!(held && !paused_while_held && alive && !terminated,
        "an established session must not be cancelled when the network is lost");
    assert!(cleared && attempts_after_restore == 1,
        "restoration while held must not respawn or fence the live child");
    assert!(paused_after_exit && attempts_offline == 1 && protected,
        "a held session ending offline must pause without respawn and keep protection");
    assert!(respawned && attempts_final == 2, "restoration must resume exactly once");
}

#[test]
fn cancelled_child_cannot_rearm_bypasses_or_ack_current_epoch_dns() {
    let f = Fixture::new();
    let shared = &f.engine.shared;
    let inputs = Inputs {
        tunnel_if: "utun99".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        direct_table: true,
        block_direct: true,
        ..Inputs::default()
    };
    assert!(shared.guard.apply(&shared.holder, false, &inputs).is_none());
    let (epoch, remained_blocked) = {
        let mut c = shared.core.lock().unwrap();
        c.resume_after_exit = true;
        c.forwarder = Some(Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            53,
            Duration::from_millis(50),
            vec![],
            Upstreams {
                tunnel: vec![],
                local: vec![],
                physical_if: None,
                tunnel_if: None,
            },
            None,
        ));
        shared.rearm_direct_after_sync(&mut c);
        (
            c.forwarder.as_ref().unwrap().epoch(),
            shared.guard.held_locked().unwrap().1.block_direct,
        )
    };
    f.barrier();
    let acknowledged = shared.gate.commit(
        dns_forwarder::Observation {
            epoch,
            name: "direct.example".into(),
            entry: Some("direct.example".into()),
            addresses: vec![Ipv4Addr::new(203, 0, 113, 9)],
            direct: vec![Ipv4Addr::new(203, 0, 113, 9)],
        },
        &|| true,
        || shared.send(Event::Converge),
    );
    f.barrier();
    let claimed = shared.gate.ledger().policy.direct();
    {
        let mut c = shared.core.lock().unwrap();
        c.finished = true;
    }
    drop(f);
    assert!(
        remained_blocked,
        "cancel wait must keep optional rearm blocked"
    );
    assert!(
        !acknowledged && claimed.is_empty(),
        "cancel wait must reject even current-epoch DNS work"
    );
}

#[test]
fn suspended_rule_events_retire_routes_without_adding_optional_bypasses() {
    let f = Fixture::new();
    let shared = &f.engine.shared;
    let old = "203.0.113.9".to_string();
    let new = "203.0.113.10".to_string();
    let network = "198.18.0.0/24".to_string();
    assert!(shared
        .routes
        .add(&[old.clone(), network.clone()], "192.168.1.1"));
    let inputs = Inputs {
        tunnel_if: "utun99".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        physical_if: "en0".into(),
        direct_table: true,
        block_direct: true,
        ..Inputs::default()
    };
    assert!(shared.guard.apply(&shared.holder, false, &inputs).is_none());
    assert!(shared.guard.add_direct(std::slice::from_ref(&old)));
    {
        let mut c = shared.core.lock().unwrap();
        c.network.start();
        c.config.allow_networks = vec![network];
        c.watching = true;
        c.last_pf = Some((inputs.tunnel_if.clone(), inputs.gateway_ips.clone()));
        c.routes_need_repoint = true; // No gateway fact; must not block retirement.
        c.forwarder = Some(Forwarder::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            53,
            Duration::from_millis(50),
            vec!["old.example".into(), "new.example".into()],
            Upstreams {
                tunnel: vec![],
                local: vec![],
                physical_if: None,
                tunnel_if: None,
            },
            None,
        ));
        shared.gate.ledger().policy.observe(
            "old.example".into(),
            &[old.parse().unwrap()],
            &[old.parse().unwrap()],
        );
        shared.gate.ledger().policy.observe(
            "new.example".into(),
            &[new.parse().unwrap()],
            &[new.parse().unwrap()],
        );
    }
    f.network(false, Some(1));
    shared.send(Event::DirectDomains(vec!["new.example".into()]));
    shared.send(Event::AllowNetworks(vec![]));
    shared.send(Event::Availability(false));
    shared.send(Event::NetWatch { gateway_routes: false });
    f.barrier();
    let (paused, pending, attempts) = {
        let mut c = shared.core.lock().unwrap();
        let result = (c.network.paused, c.split_needs_sync, c.attempts);
        c.finished = true;
        result
    };
    let routes = shared.routes.addresses();
    let direct = shared.guard.direct_addresses_locked();
    let blocked = shared.guard.held_locked().unwrap().1.block_direct;
    drop(f);
    assert!(paused && pending && attempts == 0);
    assert!(routes.is_empty() && direct.is_empty(),
        "suspended rule events must retire revoked routes/table entries without adding replacements");
    assert!(blocked, "retirement must not rearm optional bypasses");
}

#[test]
fn new_attempt_reads_the_link_before_the_offline_deadline() {
    for retry_now in [false, true] {
        let f = Fixture::new();
        let old_epoch = {
            let mut c = f.engine.shared.core.lock().unwrap();
            c.driver.start();
            c.network.start();
            c.respawn_waiting = true;
            c.network.observe(false); // Deliver the deadline explicitly below.
            c.respawn_epoch
        };
        f.available.store(false, Ordering::SeqCst);
        assert!(!f.engine.shared.core.lock().unwrap().network.paused);
        // A timer or an explicit retry can arrive during the debounce.
        if retry_now {
            f.barrier();
            assert!(f.engine.retry_now());
        } else {
            f.engine.send(Event::Respawn(old_epoch));
        }
        f.barrier();
        let (attempts, paused, waiting, epoch) = {
            let c = f.engine.shared.core.lock().unwrap();
            (c.attempts, c.network.paused, c.respawn_waiting, c.respawn_epoch)
        };
        assert_eq!(attempts, 0, "an offline retry must not spawn");
        assert!(paused);
        assert!(!waiting);
        assert_ne!(epoch, old_epoch);
        f.network(true, None);
        f.engine.send(Event::Respawn(old_epoch));
        f.engine.send(Event::OfflineDeadline(1));
        f.barrier();
        assert!(wait_until(|| f.dir.join("ready").exists()));
        assert_eq!(f.engine.shared.core.lock().unwrap().attempts, 1);
    }
}

#[test]
fn a_fresh_start_waits_for_a_physical_path() {
    let f = Fixture::new();
    // No watcher notification has arrived yet.
    f.available.store(false, Ordering::SeqCst);
    f.engine.start();
    f.barrier();
    let (attempts, paused) = {
        let c = f.engine.shared.core.lock().unwrap();
        (c.attempts, c.network.paused)
    };
    assert_eq!(attempts, 0, "an offline start must not spawn");
    assert!(paused);
    f.engine.stop(false, true);
    f.stopped.recv_timeout(Duration::from_secs(5)).unwrap();
    f.network(true, None);
    assert_eq!(f.engine.shared.core.lock().unwrap().attempts, 0);
}

#[test]
fn manual_stop_fences_a_queued_reconnect_even_after_the_link_returns() {
    let fixture = Fixture::new();
    let epoch = {
        let mut core = fixture.engine.shared.core.lock().unwrap();
        core.driver.start();
        core.network.start();
        core.network.observe(false);
        core.respawn_waiting = true;
        core.respawn_epoch
    };
    fixture.engine.stop(false, true);
    fixture.stopped.recv_timeout(Duration::from_secs(5)).unwrap();
    fixture.network(true, None);
    fixture.engine.send(Event::Respawn(epoch));
    fixture.barrier();
    let core = fixture.engine.shared.core.lock().unwrap();
    assert_eq!(core.attempts, 0);
    assert!(core.child.is_none() && !fixture.dir.join("ready").exists());
}

#[test]
fn queued_respawn_waits_for_exit_event_after_process_is_reaped() {
    let f = Fixture::new();
    {
        let mut c = f.engine.shared.core.lock().unwrap();
        c.network.start();
        c.resume_after_exit = true;
        c.child = Some(Child {
            pid: i32::MAX,
            generation: c.generation,
            alive: Arc::new(AtomicBool::new(false)),
        });
    }
    f.engine.shared.send(Event::Respawn(0));
    f.barrier();
    let attempts = {
        let mut c = f.engine.shared.core.lock().unwrap();
        let attempts = c.attempts;
        if attempts == 0 {
            c.child = None;
        }
        attempts
    };
    drop(f);
    assert_eq!(
        attempts, 0,
        "queued respawn must wait for the old Exited event to consume its intent"
    );
}

#[test]
fn restoration_after_reaping_still_fences_output_until_exited_is_consumed() {
    let f = Fixture::new();
    let generation = {
        let mut c = f.engine.shared.core.lock().unwrap();
        c.network.start();
        c.network.observe(false);
        c.network.deadline(1, false);
        c.child = Some(Child {
            pid: i32::MAX,
            generation: c.generation,
            alive: Arc::new(AtomicBool::new(false)),
        });
        c.generation
    };
    // The waiter has reaped the process, but its Exited message has not been
    // consumed yet. Production Resume must preserve the cancelled intent.
    f.network(true, None);
    f.engine.shared.send(Event::Output {
        generation,
        stdout: true,
        bytes: b"AC_HOOK connect tun=utun99 gateway=198.51.100.7\n".to_vec(),
        read_at_ms: f.engine.shared.now_ms(),
        read_at_awake_ms: f.engine.shared.awake_ms(),
    });
    f.engine.shared.send(Event::Respawn(0));
    f.barrier();
    let (waiting, hooked, attempts) = {
        let mut c = f.engine.shared.core.lock().unwrap();
        let result = (c.resume_after_exit, c.hook_fired, c.attempts);
        c.child = None;
        c.finished = true;
        result
    };
    drop(f);
    assert!(
        waiting && !hooked && attempts == 0,
        "restoration before Exited must fence even a reaped child's buffered output"
    );
}

// MARK: A tunnel that stays down (§125.1)

/// Logs each start's credential. The first child brings the tunnel up and
/// then retries forever; the ones after it end as `$root/answer` says.
const STUCK_TUNNEL: &str = r#"#!/bin/sh
root=$(dirname "$0")
read -r credential
case " $* " in *" --cookie-on-stdin "*) fed=cookie ;; *) fed=password ;; esac
echo "$fed $credential" >> "$root/starts"
trap 'echo HUP >> "$root/signals"; exit 0' HUP
trap 'echo TERM >> "$root/signals"; exit 0' TERM
if mkdir "$root/first" 2>/dev/null; then
    echo 'Cookie: webvpn=SESSION1'
    echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'
    echo 'AC_HOOK attempt-reconnect'
    while :; do sleep 0.02; done
fi
[ -f "$root/answer" ] && cat "$root/answer" >&2
exit 1
"#;

fn stuck(protection: bool) -> Fixture {
    Fixture::scripted(STUCK_TUNNEL, false, |config| {
        config.drop_protection = protection;
        config.test_hand_back = Some(0.1);
    })
}

impl Fixture {
    fn lines(&self, name: &str) -> Vec<String> {
        std::fs::read_to_string(self.dir.join(name)).unwrap_or_default().lines().map(str::to_owned).collect()
    }
}

#[test]
fn a_tunnel_that_stays_down_gives_the_network_back_and_keeps_the_session() {
    let f = stuck(false);
    f.engine.start();
    let retried = wait_until(|| f.lines("starts").len() >= 3);
    let (starts, signals) = (f.lines("starts"), f.lines("signals"));
    let state = f.engine.shared.core.lock().unwrap().driver.state;
    drop(f);
    assert!(retried, "the engine did not go on reconnecting: {starts:?}");
    assert_eq!(signals.first().map(String::as_str), Some("HUP"), "openconnect was not ended with its session intact");
    assert_eq!(&starts[..3], ["password p", "cookie SESSION1", "cookie SESSION1"],
               "a gateway that never answered cost the saved session");
    assert_ne!(state, SessionStatus::Disconnected);
}

/// A service that took over after a crash or an update: its first attempt can
/// end without a word from the gateway, too.
#[test]
fn a_new_login_keeps_the_saved_session_until_the_gateway_turns_it_down() {
    let f = stuck(true);
    std::fs::create_dir(f.dir.join("first")).unwrap();
    std::fs::write(f.dir.join("cookie.json"),
        r#"{"cookie":"SESSION1","gateway":"https://vpn.example","serverFingerprint":"","savedAtUnix":1}"#).unwrap();
    f.engine.start();
    let again = wait_until(|| f.lines("starts").len() >= 2);
    std::fs::write(f.dir.join("answer"), "Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized\n").unwrap();
    let refused = wait_until(|| f.lines("starts").iter().any(|start| start == "password p"));
    let starts = f.lines("starts");
    drop(f);
    assert!(again && refused, "{starts:?}");
    assert_eq!(&starts[..2], ["cookie SESSION1", "cookie SESSION1"], "a silent gateway cost the saved session");
}

/// launchd sends SIGTERM to the rest of a crashed daemon's process group.
#[test]
fn a_crash_of_the_service_does_not_sign_the_session_off() {
    let f = stuck(false);
    let script = std::fs::read_to_string(f.dir.join("openconnect")).unwrap();
    std::fs::write(f.dir.join("openconnect"), script.replacen("root=$(dirname \"$0\")\n",
        "root=$(dirname \"$0\")\necho $$ $(ps -o pgid= -p $$) >> \"$root/groups\"\n", 1)).unwrap();
    f.engine.start();
    assert!(wait_until(|| !f.lines("groups").is_empty() && !f.lines("starts").is_empty()));
    let line = f.lines("groups").remove(0);
    drop(f);
    let ids: Vec<u32> = line.split_whitespace().map(|id| id.parse().unwrap()).collect();
    assert_eq!(ids[0], ids[1], "openconnect shares the service's process group");
}

#[test]
fn a_gateway_that_turns_the_session_down_gets_the_password_at_once() {
    let f = stuck(false);
    std::fs::write(f.dir.join("answer"), "Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized\n").unwrap();
    f.engine.start();
    let retried = wait_until(|| f.lines("starts").len() >= 3);
    let starts = f.lines("starts");
    drop(f);
    assert!(retried);
    assert_eq!(&starts[..3], ["password p", "cookie SESSION1", "password p"]);
}

#[test]
fn drop_protection_keeps_the_dead_tunnel_until_it_is_switched_off() {
    let f = stuck(true);
    f.engine.start();
    assert!(wait_until(|| f.engine.shared.core.lock().unwrap().tunnel_retrying));
    std::thread::sleep(Duration::from_millis(400));
    let held = (f.lines("signals").len(), f.engine.shared.guard.held_locked().is_some());
    f.engine.update_drop_protection(false);
    // Attempt 2 may also receive HUP on a loaded runner before we poll; check the first signal.
    let given_back = wait_until(|| f.lines("signals").first().map(String::as_str) == Some("HUP"));
    let resumed = wait_until(|| f.lines("starts").len() >= 2);
    let released = f.engine.shared.guard.held_locked().is_none();
    let signals = f.lines("signals");
    drop(f);
    assert_eq!(held, (0, true), "protection on: the network stays closed while openconnect retries");
    assert!(
        given_back && resumed && released,
        "switching protection off did not end the dead tunnel (given_back={given_back}, resumed={resumed}, released={released}, signals={signals:?})"
    );
}

#[test]
fn idle_exit_step_retries_route_ledger_and_bounds_exit_when_pf_is_clear() {
    let (mut checks, mut retries) = (0, 0);
    // Active session or held PF (e.g. App crash 120s grace) never retries ledger or exits.
    assert_eq!(idle_exit_step(false, false, true, &mut checks, &mut retries, true), 0);
    assert_eq!(idle_exit_step(true, true, true, &mut checks, &mut retries, true), 0);
    assert_eq!((checks, retries), (0, 0));

    // Normal clean idle exits on the second consecutive check.
    assert_eq!(idle_exit_step(true, false, false, &mut checks, &mut retries, true), 0);
    assert_eq!(checks, 1);
    assert_eq!(idle_exit_step(true, false, false, &mut checks, &mut retries, true), 1);

    // PF clear + leftover route-ledger: non-retry ticks wait, retry ticks retry
    // IDLE_LEDGER_RETRY_LIMIT times, then exit keeping ledger on disk.
    checks = 0;
    retries = 0;
    assert_eq!(idle_exit_step(true, false, true, &mut checks, &mut retries, false), 0);
    assert_eq!(retries, 0);
    for expected in 1..=IDLE_LEDGER_RETRY_LIMIT {
        assert_eq!(idle_exit_step(true, false, true, &mut checks, &mut retries, true), 2);
        assert_eq!(retries, expected);
    }
    assert_eq!(idle_exit_step(true, false, true, &mut checks, &mut retries, true), 3);

    // If a retry clears the ledger, next ticks take the normal clean exit path.
    checks = 0;
    retries = 0;
    assert_eq!(idle_exit_step(true, false, true, &mut checks, &mut retries, true), 2);
    assert_eq!(retries, 1);
    assert_eq!(idle_exit_step(true, false, false, &mut checks, &mut retries, true), 0);
    assert_eq!((checks, retries), (1, 0));
    assert_eq!(idle_exit_step(true, false, false, &mut checks, &mut retries, true), 1);

    // Reattaching client or re-arming PF resets retries.
    checks = 0;
    retries = 2;
    assert_eq!(idle_exit_step(false, false, true, &mut checks, &mut retries, true), 0);
    assert_eq!((checks, retries), (0, 0));
    retries = 2;
    assert_eq!(idle_exit_step(true, true, true, &mut checks, &mut retries, true), 0);
    assert_eq!((checks, retries), (0, 0));
}

fn wait_for(limit: Duration, mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + limit;
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

#[test]
fn offline_pause_recovers_without_availability_event_via_bounded_recheck() {
    let f = Fixture::scripted(
        r#"#!/bin/sh
read -r credential
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
while [ ! -f "$(dirname "$0")/finish" ]; do sleep 0.01; done
"#,
        false,
        |_| {},
    );
    f.available.store(false, Ordering::SeqCst);
    f.engine.start();
    assert!(wait_for(Duration::from_secs(2), || {
        f.engine.shared.core.lock().unwrap().network.paused
    }));
    // Physical network returns WITHOUT any Event::Availability(true) notification.
    f.available.store(true, Ordering::SeqCst);
    let connected = wait_for(Duration::from_secs(4), || {
        let c = f.engine.shared.core.lock().unwrap();
        c.hook_fired && !c.network.paused
    });
    let recheck_pending = f.engine.shared.timers.pending_count();
    drop(f);
    assert!(
        connected,
        "paused engine must auto-resume via bounded OfflineRecheck timer even without Event::Availability"
    );
    assert_eq!(
        recheck_pending, 0,
        "OfflineRecheck timer must be cleared once network resumes"
    );
}

#[test]
fn offline_pause_recovers_immediately_when_network_returns_before_wait_armed() {
    use std::sync::atomic::AtomicUsize;
    let dir = tempfile::tempdir().unwrap();
    let cli = dir.path().join("openconnect");
    std::fs::write(
        &cli,
        "#!/bin/sh\nread -r c\nprintf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\\n'\nwhile [ ! -f \"$(dirname \"$0\")/finish\" ]; do sleep 0.01; done\n",
    )
    .unwrap();
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: dir.path().to_path_buf(),
        boot: Some("test".into()),
        grace: Duration::from_secs(60),
        pfctl: None,
    }));
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_hook = Arc::clone(&calls);
    let (stopped_tx, stopped_rx) = mpsc::channel();
    let engine = Engine::new(
        Config {
            no_routes: true,
            test_active: true,
            test_openconnect: Some(cli.to_string_lossy().into()),
            script_path: "/usr/bin/true".into(),
            support_dir: dir.path().to_string_lossy().into(),
            cookie_store_path: dir.path().join("cookie.json").to_string_lossy().into(),
            physical_if: "en0".into(),
            drop_protection: false,
            password: "p".into(),
            server: "https://vpn.example".into(),
            ..Config::default()
        },
        Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            physical_network: Box::new(|_| None),
            // 1st check (in spawn_next) sees offline; 2nd+ check (right after
            // arming pause in suspend_offline) sees network already back.
            network_available: Box::new(move || calls_hook.fetch_add(1, Ordering::SeqCst) >= 1),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(move || {
                let _ = stopped_tx.send(());
            }),
        },
        guard,
    );
    let started = Instant::now();
    engine.start();
    // Post-arm recheck unpauses immediately (well before the 1.5 s periodic timer)
    // and starts the child; wait separately for the shell child to emit AC_HOOK so
    // slow process spawning on loaded CI runners does not flake the sub-second check.
    let unpaused = wait_for(Duration::from_millis(1200), || {
        let c = engine.shared.core.lock().unwrap();
        !c.network.paused && c.attempts >= 1
    });
    let unpause_elapsed = started.elapsed();
    let connected = unpaused
        && wait_for(Duration::from_secs(5), || {
            let c = engine.shared.core.lock().unwrap();
            c.hook_fired && !c.network.paused
        });
    let elapsed = started.elapsed();
    let _ = std::fs::write(dir.path().join("finish"), "");
    engine.stop(false, true);
    let _ = stopped_rx.recv_timeout(Duration::from_secs(3));
    assert!(
        unpaused && connected,
        "network returning before wait armed must recover promptly via post-arm recheck (unpaused={unpaused} in {unpause_elapsed:?}, connected={connected} in {elapsed:?}, calls={})",
        calls.load(Ordering::SeqCst)
    );
}

#[test]
fn offline_pause_recovers_immediately_on_woke_and_network_changed() {
    for use_woke in [true, false] {
        let f = Fixture::scripted(
            r#"#!/bin/sh
read -r credential
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
while [ ! -f "$(dirname "$0")/finish" ]; do sleep 0.01; done
"#,
            false,
            |_| {},
        );
        f.available.store(false, Ordering::SeqCst);
        f.engine.start();
        assert!(wait_for(Duration::from_secs(2), || {
            f.engine.shared.core.lock().unwrap().network.paused
        }));
        f.available.store(true, Ordering::SeqCst);
        if use_woke {
            f.engine.system_woke();
        } else {
            f.engine.network_changed();
        }
        // Must leave paused state well before the 1.5 s periodic fallback timer;
        // wait separately for the spawned shell child to report AC_HOOK.
        let unpaused = wait_for(Duration::from_millis(1200), || {
            let c = f.engine.shared.core.lock().unwrap();
            !c.network.paused && c.attempts >= 1
        });
        let connected = unpaused
            && wait_for(Duration::from_secs(5), || {
                let c = f.engine.shared.core.lock().unwrap();
                c.hook_fired && !c.network.paused
            });
        drop(f);
        assert!(
            unpaused && connected,
            "paused engine must resume immediately on {} without Event::Availability (unpaused={unpaused}, connected={connected})",
            if use_woke { "Event::Woke" } else { "Event::NetworkChanged" }
        );
    }
}

#[test]
fn manual_stop_cancels_offline_recheck_cleanly() {
    let f = Fixture::scripted(
        r#"#!/bin/sh
read -r credential
printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
while [ ! -f "$(dirname "$0")/finish" ]; do sleep 0.01; done
"#,
        false,
        |_| {},
    );
    f.available.store(false, Ordering::SeqCst);
    f.engine.start();
    assert!(wait_for(Duration::from_secs(2), || {
        f.engine.shared.core.lock().unwrap().network.paused
    }));
    assert!(
        f.engine.shared.timers.pending_count() >= 1,
        "paused engine should have armed OfflineRecheck timer"
    );
    f.engine.stop(false, true);
    f.stopped
        .recv_timeout(Duration::from_secs(3))
        .expect("stopped callback");
    assert_eq!(f.engine.shared.timers.pending_count(), 0);
    f.available.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(150));
    assert!(f.engine.shared.core.lock().unwrap().child.is_none());
}
