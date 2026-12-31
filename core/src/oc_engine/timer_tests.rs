use super::*;
use crate::oc_engine::{Config, Engine, Hooks};
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Mutex};

#[cfg(target_os = "linux")]
fn process_thread_count() -> Option<usize> {
    let text = std::fs::read_to_string("/proc/self/status").ok()?;
    text.lines()
        .find_map(|line| line.strip_prefix("Threads:")?.trim().parse::<usize>().ok())
}

#[cfg(not(target_os = "linux"))]
fn process_thread_count() -> Option<usize> {
    None
}

fn make_test_engine(dir: &std::path::Path, openconnect_path: Option<String>) -> Engine {
    let guard = Arc::new(network_guard::Guard::new(network_guard::Settings {
        support_dir: dir.to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(60),
        pfctl: None,
    }));
    let net_avail = Arc::new(AtomicBool::new(true));
    Engine::new(
        Config {
            no_routes: true,
            test_active: true,
            drop_protection: false,
            support_dir: dir.to_string_lossy().into_owned(),
            boot_session: "B1".into(),
            script_path: "/usr/bin/true".into(),
            openconnect_path,
            server: "https://vpn.example".into(),
            username: "alice".into(),
            password: "pw".into(),
            cookie_store_path: dir.join("cookie.json").to_string_lossy().into_owned(),
            ..Config::default()
        },
        Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            network_available: Box::new(move || net_avail.load(Ordering::SeqCst)),
            physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        },
        guard,
    )
}

#[test]
fn thousand_schedule_and_cancel_cycles_do_not_grow_threads() {
    let dir = tempfile::tempdir().unwrap();
    let engine = make_test_engine(dir.path(), None);

    // Idle engine starts with 0 timer threads.
    assert_eq!(engine.shared.timers.live_worker_count(), 0);
    assert_eq!(engine.shared.timers.worker_spawn_count(), 0);

    let threads_before = process_thread_count();
    {
        let mut c = engine.shared.core.lock().unwrap();
        for _ in 0..1000 {
            engine.shared.timer(&mut c, Timer::ApprovalUnanswered, 600.0);
            engine.shared.timer(&mut c, Timer::ConnectHook, 600.0);
            engine.shared.respawn_after(&mut c, 600.0);
            engine.shared.cancel(&mut c, Timer::ApprovalUnanswered);
            engine.shared.cancel(&mut c, Timer::ConnectHook);
            engine.shared.timers.cancel(TimerKey::Respawn, &engine.shared.inbox);
        }
    }

    assert_eq!(
        engine.shared.timers.worker_spawn_count(),
        1,
        "1000 timer cycles must reuse a single timer thread"
    );
    assert_eq!(engine.shared.timers.live_worker_count(), 1);
    assert_eq!(engine.shared.timers.pending_count(), 0);
    if let (Some(before), Some(after)) = (threads_before, process_thread_count()) {
        assert!(
            after <= before + 4,
            "OS thread count grew across 1000 schedule/cancel cycles: before={before}, after={after}"
        );
    }

    engine.stop(false, false);
}

#[test]
fn timer_thread_exits_promptly_after_engine_stops() {
    let dir = tempfile::tempdir().unwrap();
    let (stopped_tx, stopped_rx) = mpsc::channel();
    let stopped_tx = Mutex::new(stopped_tx);
    let guard = Arc::new(network_guard::Guard::new(network_guard::Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(60),
        pfctl: None,
    }));
    let engine = Engine::new(
        Config {
            no_routes: true,
            test_active: true,
            drop_protection: false,
            support_dir: dir.path().to_string_lossy().into_owned(),
            boot_session: "B1".into(),
            script_path: "/usr/bin/true".into(),
            ..Config::default()
        },
        Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            network_available: Box::new(|| true),
            physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(move || {
                let _ = stopped_tx.lock().unwrap().send(());
            }),
        },
        guard,
    );

    {
        let mut c = engine.shared.core.lock().unwrap();
        engine.shared.timer(&mut c, Timer::ApprovalUnanswered, 3600.0);
        engine.shared.respawn_after(&mut c, 3600.0);
    }
    assert_eq!(engine.shared.timers.live_worker_count(), 1);
    assert_eq!(engine.shared.timers.pending_count(), 2);

    let started = Instant::now();
    engine.stop(false, true);
    stopped_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("engine stop callback");

    let deadline = Instant::now() + Duration::from_secs(2);
    while engine.shared.timers.live_worker_count() > 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(
        engine.shared.timers.live_worker_count(),
        0,
        "timer thread must exit immediately when engine stops"
    );
    assert_eq!(engine.shared.timers.pending_count(), 0);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "stop + timer thread exit took too long: {:?}",
        started.elapsed()
    );
}

#[test]
fn reconnect_still_fires_via_engine_loop_when_timer_thread_spawn_fails() {
    let dir = tempfile::tempdir().unwrap();
    let runs_file = dir.path().join("runs.txt");
    let fake_oc = dir.path().join("fake-oc.sh");
    let script = format!(
        "#!/bin/sh\nIFS= read -r _cred\necho run >> '{}'\nexit 1\n",
        runs_file.display()
    );
    std::fs::write(&fake_oc, script).unwrap();
    std::fs::set_permissions(&fake_oc, std::fs::Permissions::from_mode(0o700)).unwrap();

    let engine = make_test_engine(dir.path(), Some(fake_oc.to_string_lossy().into_owned()));
    // Inject timer-thread spawn failure so every timer must ride the fallback path.
    engine.shared.timers.set_fail_spawn_for_test(true);

    // Override respawn backoff via direct respawn_after on a short delay after first run,
    // plus start() so attempt 1 spawns fake-oc and triggers reconnect scheduling.
    engine.start();

    let first_deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < first_deadline {
        let count = std::fs::read_to_string(&runs_file)
            .map(|s| s.lines().count())
            .unwrap_or(0);
        if count >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let after_first = std::fs::read_to_string(&runs_file)
        .map(|s| s.lines().count())
        .unwrap_or(0);
    assert!(after_first >= 1, "first openconnect attempt must run");

    // Wait for engine to enter respawn_waiting, then shorten the pending respawn
    // to 60ms (still with fail_spawn=true) so the test completes swiftly while
    // proving the fallback path delivers Event::Respawn and spawns attempt 2.
    let wait_respawn = Instant::now() + Duration::from_secs(3);
    while Instant::now() < wait_respawn {
        let already_two = std::fs::read_to_string(&runs_file)
            .map(|s| s.lines().count())
            .unwrap_or(0)
            >= 2;
        if already_two {
            break;
        }
        let ready = {
            let mut c = engine.shared.core.lock().unwrap();
            if c.respawn_waiting && c.child.is_none() {
                engine.shared.respawn_after(&mut c, 0.06);
                true
            } else {
                false
            }
        };
        if ready {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let reconnect_deadline = Instant::now() + Duration::from_secs(4);
    let mut final_count = 0;
    while Instant::now() < reconnect_deadline {
        final_count = std::fs::read_to_string(&runs_file)
            .map(|s| s.lines().count())
            .unwrap_or(0);
        if final_count >= 2 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        final_count >= 2,
        "reconnect must still fire when timer thread spawn fails (got {final_count} runs)"
    );
    assert_eq!(
        engine.shared.timers.live_worker_count(),
        0,
        "no timer worker thread should exist when spawn fails"
    );

    engine.stop(false, false);
}

#[test]
fn timers_fire_in_deadline_and_fifo_order_and_cancels_never_fire() {
    // 1. Deterministic unit check of pop_due_sorted with identical deadlines (FIFO tie-break).
    let t0 = Instant::now();
    let t1 = t0 + Duration::from_millis(10);
    let mut entries = vec![
        TimerEntry {
            key: TimerKey::Once(3),
            due: t1,
            seq: 3,
            event: Event::OfflineDeadline(30),
        },
        TimerEntry {
            key: TimerKey::Once(2),
            due: t0,
            seq: 2,
            event: Event::OfflineDeadline(20),
        },
        TimerEntry {
            key: TimerKey::Once(1),
            due: t0,
            seq: 1,
            event: Event::OfflineDeadline(10),
        },
    ];
    let popped: Vec<u64> = pop_due_sorted(&mut entries, t1)
        .into_iter()
        .map(|ev| match ev {
            Event::OfflineDeadline(n) => n,
            _ => panic!("unexpected event"),
        })
        .collect();
    assert_eq!(popped, vec![10, 20, 30], "equal deadlines must fire in FIFO seq order");

    // 2. End-to-end ordering through live Engine + single timer thread.
    let dir = tempfile::tempdir().unwrap();
    let engine = make_test_engine(dir.path(), None);
    let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

    let push = |label: &'static str| {
        let log = Arc::clone(&order);
        Event::Ask(Box::new(move |_, _| {
            log.lock().unwrap().push(label);
        }))
    };

    // Schedule out of deadline order + one canceled timer.
    engine.shared.after(0.16, push("third"));
    engine.shared.after(0.02, push("first"));
    engine.shared.after(0.09, push("second"));
    engine.shared.after(0.02, push("first-b"));
    let cancel_key = engine.shared.timers.next_once_key();
    engine
        .shared
        .timers
        .schedule(&engine.shared, cancel_key, 0.04, push("canceled"));
    engine
        .shared
        .timers
        .cancel(cancel_key, &engine.shared.inbox);

    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if order.lock().unwrap().len() >= 4 {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    // Give any stray canceled timer time to prove it never fires.
    std::thread::sleep(Duration::from_millis(40));
    let got = order.lock().unwrap().clone();
    assert_eq!(got, vec!["first", "first-b", "second", "third"]);
    assert_eq!(engine.shared.timers.worker_spawn_count(), 1);

    engine.stop(false, false);
}

#[test]
fn timer_scheduler_boundaries_drop_shutdown_cancel_all_and_fallback_guards() {
    // 1. delay_duration rejects NaN, +/-inf, and negative delays without panicking.
    assert_eq!(delay_duration(f64::NAN), Duration::ZERO);
    assert_eq!(delay_duration(f64::INFINITY), Duration::ZERO);
    assert_eq!(delay_duration(f64::NEG_INFINITY), Duration::ZERO);
    assert_eq!(delay_duration(-1.0), Duration::ZERO);
    assert_eq!(delay_duration(0.0), Duration::ZERO);
    assert_eq!(delay_duration(0.25), Duration::from_millis(250));

    let dir = tempfile::tempdir().unwrap();
    let engine = make_test_engine(dir.path(), None);

    // 2. WorkerExitGuard only clears active_gen when my_gen matches.
    {
        let sched = TimerScheduler::default();
        {
            let mut st = sched.inner.state.lock().unwrap();
            st.active_gen = Some(1);
            st.live_workers = 2;
        }
        {
            let _stale = WorkerExitGuard {
                inner: Arc::clone(&sched.inner),
                my_gen: 999,
            };
        }
        {
            let st = sched.inner.state.lock().unwrap();
            assert_eq!(st.active_gen, Some(1), "stale WorkerExitGuard must not clear newer active_gen");
            assert_eq!(st.live_workers, 1);
        }
        {
            let _current = WorkerExitGuard {
                inner: Arc::clone(&sched.inner),
                my_gen: 1,
            };
        }
        {
            let st = sched.inner.state.lock().unwrap();
            assert_eq!(st.active_gen, None, "matching WorkerExitGuard must clear active_gen");
            assert_eq!(st.live_workers, 0);
        }
    }

    // 3. Drop shuts down a live TimerScheduler worker even without explicit shutdown().
    {
        let sched = TimerScheduler::default();
        let inner = Arc::clone(&sched.inner);
        sched.schedule(&engine.shared, TimerKey::Respawn, 3600.0, Event::Respawn(1));
        assert_eq!(sched.live_worker_count(), 1);
        drop(sched);
        let deadline = Instant::now() + Duration::from_secs(2);
        while inner.state.lock().unwrap().live_workers > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        let st = inner.state.lock().unwrap();
        assert!(st.closed, "Drop must mark TimerScheduler closed");
        assert_eq!(st.live_workers, 0, "Drop must wake and stop the worker thread");
        assert!(st.entries.is_empty(), "Drop must clear pending entries");
    }

    // 4. Spawn failure clears active_gen so a subsequent schedule can spawn a worker when recovered.
    {
        let sched = TimerScheduler::default();
        sched.set_fail_spawn_for_test(true);
        sched.schedule(&engine.shared, TimerKey::Respawn, 3600.0, Event::Respawn(1));
        {
            let st = sched.inner.state.lock().unwrap();
            assert_eq!(st.active_gen, None, "spawn failure must clear active_gen");
            assert!(st.fallback_active, "spawn failure must activate fallback mode");
            assert_eq!(st.live_workers, 0);
        }
        sched.set_fail_spawn_for_test(false);
        sched.schedule(&engine.shared, TimerKey::Named(Timer::ConnectHook), 3600.0, Event::Respawn(2));
        assert_eq!(sched.live_worker_count(), 1, "subsequent schedule after recovery must spawn worker");
        assert_eq!(sched.pending_count(), 2);

        // 5. cancel_all clears all pending timers while keeping the scheduler open.
        sched.cancel_all(&engine.shared.inbox);
        assert_eq!(sched.pending_count(), 0, "cancel_all must remove all pending entries");

        // 6. deliver_due_fallback must NOT pop entries when fallback_active is false.
        // Use an idle scheduler (no live worker thread) so the assertion is 100% race-free.
        {
            let idle_sched = TimerScheduler::default();
            {
                let mut st = idle_sched.inner.state.lock().unwrap();
                assert!(!st.fallback_active);
                st.entries.push(TimerEntry {
                    key: TimerKey::Once(9999),
                    due: Instant::now() - Duration::from_secs(1),
                    seq: 9999,
                    event: Event::OfflineDeadline(9999),
                });
            }
            let local_inbox = Inbox::default();
            idle_sched.deliver_due_fallback(&local_inbox);
            assert_eq!(
                idle_sched.pending_count(),
                1,
                "deliver_due_fallback must ignore entries while fallback_active is false"
            );
        }

        // 7. shutdown closes scheduler, stops worker, and rejects future schedules while still alive.
        sched.shutdown();
        let deadline = Instant::now() + Duration::from_secs(2);
        while sched.live_worker_count() > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(sched.live_worker_count(), 0, "shutdown must stop worker before Drop");
        assert_eq!(sched.pending_count(), 0, "shutdown must clear entries");
        assert!(sched.inner.state.lock().unwrap().closed);
        sched.schedule(&engine.shared, TimerKey::Respawn, 3600.0, Event::Respawn(1));
        assert_eq!(sched.pending_count(), 0, "closed scheduler must reject new timers");
        assert_eq!(sched.live_worker_count(), 0, "closed scheduler must not spawn a worker");
    }

    engine.stop(false, false);
}
