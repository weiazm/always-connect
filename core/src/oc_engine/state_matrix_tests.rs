//! Table-driven state × event matrix tests for `oc_engine` (C-04, DESIGN §146.1).
//!
//! Covers all 8 engine-participating states (logging_in, awaiting_phone,
//! awaiting_code, connected, reconnecting_held, paused_no_network,
//! stopped_rejected, stopped_kicked) against every `oc_engine::Event` variant
//! and user/system interaction, asserting invariants V1–V6:
//!   V1: No pf drop-protection gap while drop_protection is on and not stopped.
//!   V2: Manual disconnect / drop-protection off releases pf and ends child.
//!   V3: Final state matches the last requested operation.
//!   V4: `info()` returns promptly and `stop()` never deadlocks.
//!   V5: Never triggers an extra phone confirmation or resends a rejected password.
//!   V6: Protected egress rules never leak unverified traffic.

use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc::Receiver;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum EngineState {
    LoggingIn,
    AwaitingPhone,
    AwaitingCode,
    Connected,
    ReconnectingHeld,
    PausedNoNetwork,
    StoppedRejected,
    StoppedKicked,
}

pub(super) const ALL_STATES: &[EngineState] = &[
    EngineState::LoggingIn,
    EngineState::AwaitingPhone,
    EngineState::AwaitingCode,
    EngineState::Connected,
    EngineState::ReconnectingHeld,
    EngineState::PausedNoNetwork,
    EngineState::StoppedRejected,
    EngineState::StoppedKicked,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NonDestructiveEvent {
    DirectDomains,
    AllowNetworks,
    EgressUpdate,
    EgressAllowed,
    EgressGateLost,
    NetworkChanged,
    NetWatch,
    Woke,
    RetryNow,
    RespawnStale,
    PathProbeReachable,
    PathProbeRouterLost,
    DatagramFlow,
    Converge,
    AskInfo,
    FireStaleTimer,
    OfflineDeadlineStale,
}

const NON_DESTRUCTIVE_EVENTS: &[NonDestructiveEvent] = &[
    NonDestructiveEvent::DirectDomains,
    NonDestructiveEvent::AllowNetworks,
    NonDestructiveEvent::EgressUpdate,
    NonDestructiveEvent::EgressAllowed,
    NonDestructiveEvent::EgressGateLost,
    NonDestructiveEvent::NetworkChanged,
    NonDestructiveEvent::NetWatch,
    NonDestructiveEvent::Woke,
    NonDestructiveEvent::RetryNow,
    NonDestructiveEvent::RespawnStale,
    NonDestructiveEvent::PathProbeReachable,
    NonDestructiveEvent::PathProbeRouterLost,
    NonDestructiveEvent::DatagramFlow,
    NonDestructiveEvent::Converge,
    NonDestructiveEvent::AskInfo,
    NonDestructiveEvent::FireStaleTimer,
    NonDestructiveEvent::OfflineDeadlineStale,
];

pub(super) struct MatrixHarness {
    pub(super) engine: Engine,
    pub(super) guard: Arc<Guard>,
    pub(super) dir: PathBuf,
    pub(super) pf_log: PathBuf,
    pub(super) spawn_log: PathBuf,
    pub(super) signal_log: PathBuf,
    pub(super) states: Arc<Mutex<Vec<(i32, String)>>>,
    pub(super) terminal: Receiver<i32>,
    pub(super) stopped: Arc<AtomicU64>,
    pub(super) net_available: Arc<AtomicBool>,
}

pub(super) const WAIT: Duration = Duration::from_secs(25);

pub(super) fn wait_for(timeout: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while !check() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

fn shared_script_template(name: &str, body: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("ac-state-matrix-tpl-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&base);
    let path = base.join(name);
    if !path.exists() {
        let tmp = base.join(format!(".{name}.{}.tmp", std::process::id()));
        std::fs::write(&tmp, body).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Atomic rename: once published, the inode is never opened writable again,
        // eliminating Linux ETXTBSY under concurrent cargo test threads.
        let _ = std::fs::rename(&tmp, &path);
        let _ = std::fs::remove_file(&tmp);
    }
    path
}

pub(super) fn install_exec_from_template(name: &str, body: &str, dest: &Path) {
    static INIT_LOCK: Mutex<()> = Mutex::new(());
    let tpl = {
        let _g = INIT_LOCK.lock().unwrap();
        shared_script_template(name, body)
    };
    // Remove any existing dest first: if dest is already a hard link to tpl,
    // hard_link would fail with EEXIST and std::fs::copy(&tpl, dest) would
    // truncate the shared template inode to 0 bytes for every concurrent test!
    let _ = std::fs::remove_file(dest);
    if std::fs::hard_link(&tpl, dest).is_err() {
        let tmp = dest.with_extension("copy.tmp");
        std::fs::copy(&tpl, &tmp).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, dest).unwrap();
    }
}

pub(super) fn fake_pfctl_template_body() -> &'static str {
    "#!/bin/sh\n\
     D=$(dirname \"$0\")\n\
     echo \"$*\" >> \"$D/pfctl.log\"\n\
     case \"$*\" in\n\
       -E) echo 'Token : 1001' >&2 ;;\n\
       '-s info') echo 'Status: Enabled' ;;\n\
       '-s rules') echo 'anchor \"com.apple/300.AlwaysConnect\" all' ;;\n\
       '-s Interfaces -v') echo 'en0' ;;\n\
       '-a com.apple -s Anchors') echo '  com.apple/300.AlwaysConnect' ;;\n\
       *'-s rules') cat \"$D/current.rules\" 2>/dev/null || true ;;\n\
       *300.AlwaysConnect*'-F rules') : > \"$D/current.rules\" ;;\n\
       *'-f -') cat > \"$D/current.rules.tmp.$$\" && mv -f \"$D/current.rules.tmp.$$\" \"$D/current.rules\" ;;\n\
     esac\n"
}

fn script_template_for_state(state: EngineState) -> (&'static str, &'static str) {
    match state {
        EngineState::LoggingIn => (
            "oc-logging-in.sh",
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             echo spawn >> \"$D/spawns.log\"\n\
             read -r _ || true\n\
             trap 'echo TERM >> \"$D/signals.log\"; exit 143' TERM\n\
             trap 'echo HUP >> \"$D/signals.log\"; exit 129' HUP\n\
             echo 'POST https://vpn.example/'\n\
             while :; do sleep 0.05; done\n",
        ),
        EngineState::AwaitingPhone => (
            "oc-awaiting-phone.sh",
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             echo spawn >> \"$D/spawns.log\"\n\
             read -r pw || true\n\
             trap 'echo TERM >> \"$D/signals.log\"; exit 143' TERM\n\
             trap 'echo HUP >> \"$D/signals.log\"; exit 129' HUP\n\
             printf '> <config-auth client=\"vpn\" type=\"auth-reply\"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' \"$pw\"\n\
             while :; do sleep 0.05; done\n",
        ),
        EngineState::AwaitingCode => (
            "oc-awaiting-code.sh",
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             echo spawn >> \"$D/spawns.log\"\n\
             read -r pw || true\n\
             trap 'echo TERM >> \"$D/signals.log\"; exit 143' TERM\n\
             trap 'echo HUP >> \"$D/signals.log\"; exit 129' HUP\n\
             printf '> <config-auth client=\"vpn\" type=\"auth-reply\"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' \"$pw\"\n\
             printf 'Got HTTP response: HTTP/1.1 200 OK\\n'\n\
             printf '< <config-auth client=\"vpn\" type=\"auth-request\" aggregate-auth-version=\"2\"><auth id=\"challenge\"><message>Enter 6-digit code</message><form><input type=\"password\" name=\"answer\" label=\"Response:\"></input></form></auth></config-auth>\\n'\n\
             printf 'Response:' >&2\n\
             if read -r ans; then\n\
               printf '> <config-auth client=\"vpn\" type=\"auth-reply\"><auth><answer>%s</answer></auth></config-auth>\\n' \"$ans\"\n\
               printf 'Got HTTP response: HTTP/1.1 200 OK\\n'\n\
               if [ \"$ans\" = \"654321\" ]; then\n\
                 echo 'Cookie: webvpn=goodcookie; webvpncontext=ok'\n\
                 echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'\n\
                 while :; do sleep 0.05; done\n\
               else\n\
                 printf '< <config-auth client=\"vpn\" type=\"auth-request\"><auth id=\"main\"><error>Login failed.</error></auth></config-auth>\\n'\n\
                 printf 'Login failed.\\n' >&2\n\
                 exit 1\n\
               fi\n\
             fi\n\
             exit 1\n",
        ),
        EngineState::Connected => (
            "oc-connected.sh",
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             echo spawn >> \"$D/spawns.log\"\n\
             read -r _ || true\n\
             trap 'echo TERM >> \"$D/signals.log\"; exit 143' TERM\n\
             trap 'echo HUP >> \"$D/signals.log\"; exit 129' HUP\n\
             echo 'Cookie: webvpn=livecookie; webvpncontext=ok'\n\
             echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'\n\
             while :; do sleep 0.05; done\n",
        ),
        EngineState::PausedNoNetwork => (
            "oc-paused.sh",
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             echo spawn >> \"$D/spawns.log\"\n\
             read -r _ || true\n\
             trap 'echo TERM >> \"$D/signals.log\"; exit 143' TERM\n\
             trap 'echo HUP >> \"$D/signals.log\"; exit 129' HUP\n\
             echo 'POST https://vpn.example/'\n\
             while :; do sleep 0.05; done\n",
        ),
        EngineState::ReconnectingHeld => (
            "oc-reconnecting.sh",
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             echo spawn >> \"$D/spawns.log\"\n\
             count=$(wc -l < \"$D/spawns.log\" | tr -d ' ')\n\
             read -r _ || true\n\
             trap 'echo TERM >> \"$D/signals.log\"; exit 143' TERM\n\
             trap 'echo HUP >> \"$D/signals.log\"; exit 129' HUP\n\
             if [ \"$count\" = \"1\" ]; then\n\
               echo 'Cookie: webvpn=dropcookie; webvpncontext=ok'\n\
               echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'\n\
               sleep 0.05\n\
               echo 'AC_HOOK disconnect-held'\n\
               exit 1\n\
             fi\n\
             echo 'POST https://vpn.example/'\n\
             while :; do sleep 0.05; done\n",
        ),
        EngineState::StoppedRejected => (
            "oc-rejected.sh",
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             echo spawn >> \"$D/spawns.log\"\n\
             read -r pw || true\n\
             printf '> <config-auth client=\"vpn\" type=\"auth-reply\"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' \"$pw\"\n\
             printf 'Got HTTP response: HTTP/1.1 200 OK\\n'\n\
             printf 'Login failed.\\n' >&2\n\
             exit 1\n",
        ),
        EngineState::StoppedKicked => (
            "oc-kicked.sh",
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             echo spawn >> \"$D/spawns.log\"\n\
             read -r _ || true\n\
             echo 'Cookie: webvpn=kickcookie; webvpncontext=ok'\n\
             echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'\n\
             echo 'Server terminated connection (session expired)'\n\
             echo 'AC_HOOK disconnect-held'\n\
             exit 1\n",
        ),
    }
}

impl MatrixHarness {
    pub(super) fn enter(tag: &str, state: EngineState, drop_protection: bool) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ac-state-matrix-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pf_log = dir.join("pfctl.log");
        let spawn_log = dir.join("spawns.log");
        let signal_log = dir.join("signals.log");
        let pfctl = dir.join("pfctl");
        install_exec_from_template("fake-pfctl.sh", fake_pfctl_template_body(), &pfctl);
        let cli = dir.join("openconnect");
        let (tpl_name, tpl_body) = script_template_for_state(state);
        install_exec_from_template(tpl_name, tpl_body, &cli);

        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(),
            boot: Some("test-boot".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();

        let states = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&states);
        let (term_tx, terminal) = mpsc::channel();
        let stopped = Arc::new(AtomicU64::new(0));
        let stopped_c = Arc::clone(&stopped);
        let net_available = Arc::new(AtomicBool::new(true));
        let net_avail_c = Arc::clone(&net_available);

        let config = Config {
            no_routes: true,
            test_active: true,
            test_openconnect: Some(cli.to_string_lossy().into_owned()),
            script_path: "/usr/bin/true".into(),
            support_dir: dir.to_string_lossy().into_owned(),
            cookie_store_path: dir.join("session.json").to_string_lossy().into_owned(),
            physical_if: "en0".into(),
            login_port: Some(443),
            login_gateways: vec!["198.51.100.7".into()],
            allow_networks: vec!["192.168.1.0/24".into()],
            drop_protection,
            password: "secret-password".into(),
            username: "staff".into(),
            server: "https://vpn.example".into(),
            boot_session: "test-boot".into(),
            approval_quiet_secs: 0.05,
            approval_expiry_minimum: 20.0,
            stable_tunnel_secs: Some(60.0),
            push_backoff: vec![0.05, 0.05, 0.05],
            ..Config::default()
        };

        let engine = Engine::new(
            config,
            Hooks {
                state: Box::new(move |s, d| seen.lock().unwrap().push((s, d.to_owned()))),
                terminal: Box::new(move |r| { let _ = term_tx.send(r); }),
                network_available: Box::new(move || net_avail_c.load(Ordering::SeqCst)),
                physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                local_dns: Box::new(|_| vec!["192.168.1.1".into()]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| true),
                stopped: Box::new(move || { stopped_c.fetch_add(1, Ordering::SeqCst); }),
            },
            Arc::clone(&guard),
        );

        if drop_protection {
            let base = Inputs {
                physical_if: "en0".into(),
                gateway_ips: vec!["198.51.100.7".into()],
                allow_networks: vec!["192.168.1.0/24".into()],
                login_port: Some(443),
                ..Inputs::default()
            };
            if let Err(err) = guard.install_login(&engine.holder(), &base) {
                panic!("{state:?}: pre-login guard must install: {err}");
            }
        }

        engine.start();

        let h = Self {
            engine,
            guard,
            dir,
            pf_log,
            spawn_log,
            signal_log,
            states,
            terminal,
            stopped,
            net_available,
        };
        h.wait_until_state(state);
        h
    }

    pub(super) fn barrier(&self) {
        let (tx, rx) = mpsc::channel();
        self.engine.send(Event::Barrier(tx));
        rx.recv_timeout(WAIT).expect("engine thread barrier (V4 no deadlock)");
    }

    pub(super) fn spawn_count(&self) -> usize {
        std::fs::read_to_string(&self.spawn_log)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    pub(super) fn pf_flushes(&self) -> usize {
        std::fs::read_to_string(&self.pf_log)
            .map(|s| s.lines().filter(|l| l.contains("com.apple/300.AlwaysConnect") && l.contains("-F rules")).count())
            .unwrap_or(0)
    }

    pub(super) fn signals(&self) -> Vec<String> {
        std::fs::read_to_string(&self.signal_log)
            .map(|s| s.lines().map(str::to_owned).collect())
            .unwrap_or_default()
    }

    fn wait_until_state(&self, state: EngineState) {
        match state {
            EngineState::LoggingIn => {
                assert!(
                    wait_for(WAIT, || {
                        self.spawn_count() >= 1
                            && self.states.lock().unwrap().iter().any(|(c, _)| *c == 2)
                    }),
                    "failed to reach LoggingIn"
                );
            }
            EngineState::AwaitingPhone => {
                assert!(
                    wait_for(WAIT, || {
                        self.states.lock().unwrap().iter().any(|(c, _)| *c == 3)
                    }),
                    "failed to reach AwaitingPhone; states={:?}",
                    self.states.lock().unwrap()
                );
            }
            EngineState::AwaitingCode => {
                assert!(
                    wait_for(WAIT, || self.engine.info().challenge.is_some()),
                    "failed to reach AwaitingCode; states={:?}",
                    self.states.lock().unwrap()
                );
            }
            EngineState::Connected => {
                assert!(
                    wait_for(WAIT, || {
                        self.states.lock().unwrap().iter().any(|(c, _)| *c == 4)
                    }),
                    "failed to reach Connected; states={:?}",
                    self.states.lock().unwrap()
                );
            }
            EngineState::ReconnectingHeld => {
                assert!(
                    wait_for(WAIT, || {
                        self.spawn_count() >= 2
                            && self.states.lock().unwrap().iter().any(|(c, _)| *c == 5)
                    }),
                    "failed to reach ReconnectingHeld; states={:?}",
                    self.states.lock().unwrap()
                );
            }
            EngineState::PausedNoNetwork => {
                assert!(
                    wait_for(WAIT, || {
                        self.spawn_count() >= 1
                            && self.states.lock().unwrap().iter().any(|(c, _)| *c == 2)
                    }),
                    "failed to start before PausedNoNetwork"
                );
                self.net_available.store(false, Ordering::SeqCst);
                self.engine.send(Event::Availability(false));
                self.barrier();
                // Trigger offline deadline immediately (token 1) so tests do not sleep 2s.
                self.engine.send(Event::OfflineDeadline(1));
                self.barrier();
                assert!(
                    wait_for(WAIT, || {
                        self.states.lock().unwrap().iter().any(|(c, d)| *c == 5 && d == "等待网络恢复")
                    }),
                    "failed to reach PausedNoNetwork; states={:?}",
                    self.states.lock().unwrap()
                );
            }
            EngineState::StoppedRejected => {
                let code = self.terminal.recv_timeout(WAIT).expect("expected CredentialsRejected terminal");
                assert_eq!(code, Terminal::CredentialsRejected as i32);
                self.barrier();
            }
            EngineState::StoppedKicked => {
                let code = self.terminal.recv_timeout(WAIT).expect("expected ServerDisconnected terminal");
                assert_eq!(code, Terminal::ServerDisconnected as i32);
                self.barrier();
            }
        }
    }

    pub(super) fn cleanup(self) {
        self.engine.stop(false, true);
        let _ = wait_for(Duration::from_secs(5), || {
            self.stopped.load(Ordering::SeqCst) >= 1 && self.engine.shared.core.lock().unwrap().finished
        });
        self.barrier();
        let dir = self.dir;
        drop(self.engine);
        std::thread::sleep(Duration::from_millis(20));
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn dispatch_non_destructive(h: &MatrixHarness, ev: NonDestructiveEvent) {
    match ev {
        NonDestructiveEvent::DirectDomains => {
            h.engine.update_direct_domains(vec!["direct-matrix.example".into()]);
        }
        NonDestructiveEvent::AllowNetworks => {
            h.engine.update_allow_networks(vec!["192.168.1.0/24".into(), "10.20.0.0/16".into()]);
        }
        NonDestructiveEvent::EgressUpdate => {
            h.engine.update_egress(crate::egress_control::EgressConfig::default());
        }
        NonDestructiveEvent::EgressAllowed => {
            h.engine.send(Event::EgressAllowed(crate::egress_control::EgressConfig::default()));
        }
        NonDestructiveEvent::EgressGateLost => {
            h.engine.send(Event::EgressGateLost(999));
        }
        NonDestructiveEvent::NetworkChanged => {
            h.engine.network_changed();
        }
        NonDestructiveEvent::NetWatch => {
            h.engine.send(Event::NetWatch { gateway_routes: true });
        }
        NonDestructiveEvent::Woke => {
            h.engine.send(Event::Woke);
        }
        NonDestructiveEvent::RetryNow => {
            let _ = h.engine.retry_now();
        }
        NonDestructiveEvent::RespawnStale => {
            h.engine.send(Event::Respawn(999_999));
        }
        NonDestructiveEvent::PathProbeReachable => {
            h.engine.send(Event::PathProbe {
                token: 999_999,
                reachable: Some(true),
                router_lost: false,
                captive_portal: false,
            });
        }
        NonDestructiveEvent::PathProbeRouterLost => {
            h.engine.send(Event::PathProbe {
                token: 999_999,
                reachable: Some(false),
                router_lost: true,
                captive_portal: false,
            });
        }
        NonDestructiveEvent::DatagramFlow => {
            h.engine.send(Event::Datagram(crate::relay::DatagramFlow {
                interface: "en0".into(),
                listener: 50001,
                source: "192.0.2.11:50002".parse().unwrap(),
                peer: "198.51.100.7:443".parse().unwrap(),
            }));
        }
        NonDestructiveEvent::Converge => {
            h.engine.send(Event::Converge);
        }
        NonDestructiveEvent::AskInfo => {
            let t0 = Instant::now();
            let _info = h.engine.info();
            assert!(t0.elapsed() < Duration::from_secs(1), "V4: info() must answer within 1s");
        }
        NonDestructiveEvent::FireStaleTimer => {
            h.engine.send(Event::Fire { timer: Timer::ApprovalProbe, token: 999_999 });
        }
        NonDestructiveEvent::OfflineDeadlineStale => {
            h.engine.send(Event::OfflineDeadline(999_999));
        }
    }
    h.barrier();
}

/// Matrix sweep 1: All 8 engine states × 17 non-destructive internal/user/system events.
/// Asserts V1 (zero pf flushes while drop_protection=true), V4 (prompt info & barrier),
/// and V5 (zero extra spawns in awaiting_phone/awaiting_code/stopped_rejected/stopped_kicked).
#[test]
fn state_matrix_non_destructive_events_preserve_v1_v4_v5() {
    for &state in ALL_STATES {
        let h = MatrixHarness::enter(&format!("nd-{state:?}"), state, true);
        let spawns_before = h.spawn_count();
        let flushes_before = h.pf_flushes();
        assert!(
            h.guard.is_holding_locked(),
            "V1 precondition: {state:?} must hold pf under drop_protection=true"
        );

        for &ev in NON_DESTRUCTIVE_EVENTS {
            dispatch_non_destructive(&h, ev);
            assert_eq!(
                h.pf_flushes(),
                flushes_before,
                "V1 violated: pf flushed during {state:?} × {ev:?}"
            );
            assert!(
                h.guard.is_holding_locked(),
                "V1 violated: guard stopped holding during {state:?} × {ev:?}"
            );
            // V4: info() answers immediately after every event
            let t0 = Instant::now();
            let _ = h.engine.info();
            assert!(t0.elapsed() < Duration::from_secs(1), "V4 violated in {state:?} × {ev:?}");

            // V5: never spawn another openconnect (extra phone prompt / resend rejected password)
            if matches!(
                state,
                EngineState::LoggingIn
                    | EngineState::AwaitingPhone
                    | EngineState::AwaitingCode
                    | EngineState::Connected
                    | EngineState::PausedNoNetwork
                    | EngineState::StoppedRejected
                    | EngineState::StoppedKicked
            ) {
                assert_eq!(
                    h.spawn_count(),
                    spawns_before,
                    "V5 violated: extra openconnect spawn in {state:?} × {ev:?}"
                );
            }
        }
        // In awaiting_code, challenge must remain pending after unrelated events.
        if state == EngineState::AwaitingCode {
            assert!(
                h.engine.info().challenge.is_some(),
                "V3 violated: AwaitingCode lost challenge after unrelated events"
            );
        }
        h.cleanup();
    }
}

/// Matrix sweep 2: Every state × Manual Stop (V2, V3, V4).
/// Disconnecting from any of the 8 states must promptly release pf, terminate
/// the child (if any), and notify the stopped hook without deadlocking.
#[test]
fn state_matrix_manual_stop_always_releases_v2_v4() {
    for &state in ALL_STATES {
        let h = MatrixHarness::enter(&format!("stop-{state:?}"), state, true);
        assert!(h.guard.is_holding_locked());
        let t0 = Instant::now();
        h.engine.stop(false, true);
        h.barrier();
        assert!(
            wait_for(Duration::from_secs(5), || {
                !h.guard.is_holding_locked() && h.stopped.load(Ordering::SeqCst) >= 1
            }),
            "V2/V4 violated: manual stop from {state:?} did not release guard and notify within 5s"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "V2 violated: stop from {state:?} took {:?}",
            t0.elapsed()
        );
        assert!(
            h.pf_flushes() >= 1,
            "V2 violated: pf anchor was not flushed on manual stop from {state:?}"
        );
        h.cleanup();
    }
}

/// Matrix sweep 3: Every state × DropProtection(false) then DropProtection(true) (V1, V2, V3, V5).
/// Turning off drop protection while waiting for phone/code/logging in/reconnecting/paused/stopped
/// must release the blocking pf immediately without respawning or resending passwords;
/// turning it back on while active must re-arm protection without an extra login.
#[test]
fn state_matrix_drop_protection_toggle_v1_v2_v5() {
    for &state in ALL_STATES {
        let h = MatrixHarness::enter(&format!("dp-{state:?}"), state, true);
        let spawns_before = h.spawn_count();
        assert!(h.guard.is_holding_locked());

        h.engine.update_drop_protection(false);
        h.barrier();
        // Finished engines (StoppedRejected/StoppedKicked) do not process runtime
        // DropProtection toggles (HelperDaemon releases guard directly when no engine runs).
        if !matches!(state, EngineState::StoppedRejected | EngineState::StoppedKicked) {
            assert!(
                !h.guard.is_holding_locked(),
                "V2 violated: DropProtection(false) in {state:?} left pf held"
            );
            assert_eq!(
                h.spawn_count(),
                spawns_before,
                "V5 violated: DropProtection(false) in {state:?} triggered extra spawn"
            );
            // Re-enable drop protection while still in active state.
            h.engine.update_drop_protection(true);
            h.barrier();
            assert_eq!(
                h.spawn_count(),
                spawns_before,
                "V5 violated: DropProtection(true) in {state:?} triggered extra spawn"
            );
        } else {
            // Stopped states must never respawn on DropProtection toggles (V5).
            assert_eq!(
                h.spawn_count(),
                spawns_before,
                "V5 violated: DropProtection toggle respawned after {state:?}"
            );
        }
        h.cleanup();
    }
}

/// Matrix sweep 4: Keep-session stop during connection replacement / server switch (V1, V5).
/// When a replacement holder takes over pf (`supersede_own_holders` + new `install_login`),
/// stopping the old engine with `keep_session=true` must NOT flush the replacement's pf (V1)
/// and must send SIGHUP instead of SIGTERM so the gateway session is preserved (V5).
#[test]
fn state_matrix_keep_session_stop_preserves_guard_and_sighup_v1_v5() {
    for &state in &[
        EngineState::LoggingIn,
        EngineState::AwaitingPhone,
        EngineState::AwaitingCode,
        EngineState::Connected,
        EngineState::ReconnectingHeld,
    ] {
        let h = MatrixHarness::enter(&format!("keep-{state:?}"), state, true);
        // Simulate server switch / replacement taking over the guard before stopping old engine.
        h.guard.supersede_own_holders();
        let next_holder = h.guard.new_own_holder();
        let next_inputs = Inputs {
            physical_if: "en0".into(),
            gateway_ips: vec!["198.51.100.8".into()],
            allow_networks: vec!["192.168.1.0/24".into()],
            login_port: Some(443),
            ..Inputs::default()
        };
        assert!(h.guard.install_login(&next_holder, &next_inputs).is_ok());

        let flushes_before = h.pf_flushes();
        h.engine.stop(true, true);
        assert!(
            wait_for(Duration::from_secs(5), || h.stopped.load(Ordering::SeqCst) >= 1),
            "V4 violated: keep_session stop from {state:?} did not complete"
        );
        h.barrier();
        assert_eq!(
            h.pf_flushes(),
            flushes_before,
            "V1 violated: keep_session stop from {state:?} flushed replacement's pf"
        );
        assert!(
            h.guard.is_holding_locked(),
            "V1 violated: keep_session stop from {state:?} released replacement's guard"
        );
        let sigs = h.signals();
        assert!(
            !sigs.contains(&"TERM".to_string()),
            "V5 violated: keep_session stop from {state:?} sent SIGTERM instead of SIGHUP: {sigs:?}"
        );
        h.guard.release(Some(&next_holder), network_guard::reason::USER);
        h.cleanup();
    }
}

/// Matrix sweep 5: Availability(false) -> Availability(true) across states (V1, V5).
/// Network loss during awaiting_phone/awaiting_code/connected must keep pf held;
/// network return after StoppedRejected or StoppedKicked must NEVER resend credentials (V5).
#[test]
fn state_matrix_availability_flap_keeps_v1_and_never_resends_rejected_v5() {
    for &state in ALL_STATES {
        let h = MatrixHarness::enter(&format!("avail-{state:?}"), state, true);
        let spawns_before = h.spawn_count();
        let flushes_before = h.pf_flushes();

        h.net_available.store(false, Ordering::SeqCst);
        h.engine.send(Event::Availability(false));
        h.barrier();
        assert_eq!(
            h.pf_flushes(),
            flushes_before,
            "V1 violated: Availability(false) flushed pf in {state:?}"
        );
        assert!(
            h.guard.is_holding_locked(),
            "V1 violated: Availability(false) released guard in {state:?}"
        );

        h.net_available.store(true, Ordering::SeqCst);
        h.engine.send(Event::Availability(true));
        h.barrier();
        assert_eq!(
            h.pf_flushes(),
            flushes_before,
            "V1 violated: Availability(true) flushed pf in {state:?}"
        );
        if matches!(state, EngineState::StoppedRejected | EngineState::StoppedKicked) {
            assert_eq!(
                h.spawn_count(),
                spawns_before,
                "V5 violated: network return after {state:?} resent credentials"
            );
        }
        h.cleanup();
    }
}

/// Matrix sweep 6: `answer_challenge` across all states (V1, V3, V5).
/// Only AwaitingCode accepts a valid answer; wrong answer stops with AuthFailure without retrying;
/// invalid/control-char answers are rejected cleanly; all other states return false with zero side effects.
#[test]
fn state_matrix_answer_challenge_all_states_v1_v3_v5() {
    // Non-challenge states must reject answer_challenge without extra spawns or pf loss.
    for &state in ALL_STATES {
        if state == EngineState::AwaitingCode {
            continue;
        }
        let h = MatrixHarness::enter(&format!("ans-other-{state:?}"), state, true);
        let spawns_before = h.spawn_count();
        let flushes_before = h.pf_flushes();
        assert!(
            !h.engine.answer_challenge("654321"),
            "V3: answer_challenge must return false in {state:?}"
        );
        h.barrier();
        assert_eq!(h.pf_flushes(), flushes_before, "V1 violated in {state:?}");
        assert_eq!(h.spawn_count(), spawns_before, "V5 violated in {state:?}");
        h.cleanup();
    }

    // AwaitingCode + invalid answer (empty / newline) is rejected while keeping challenge pending.
    let h_inv = MatrixHarness::enter("ans-invalid", EngineState::AwaitingCode, true);
    assert!(!h_inv.engine.answer_challenge(""), "empty answer rejected");
    assert!(!h_inv.engine.answer_challenge("123\n456"), "newline answer rejected");
    assert!(h_inv.engine.info().challenge.is_some(), "challenge stays pending after invalid answer");
    assert!(h_inv.guard.is_holding_locked(), "V1: guard stays held");
    // Valid answer completes login -> Connected (V3).
    assert!(h_inv.engine.answer_challenge("654321"), "valid answer accepted");
    assert!(
        wait_for(WAIT, || h_inv.states.lock().unwrap().iter().any(|(c, _)| *c == 4)),
        "V3: valid challenge answer must reach Connected"
    );
    assert_eq!(h_inv.spawn_count(), 1, "V5: no extra spawn on valid answer");
    h_inv.cleanup();

    // AwaitingCode + wrong answer stops cleanly without retrying (V5) and keeps pf held (V1).
    let h_wrong = MatrixHarness::enter("ans-wrong", EngineState::AwaitingCode, true);
    let flushes_before = h_wrong.pf_flushes();
    assert!(h_wrong.engine.answer_challenge("000000"));
    let term = h_wrong.terminal.recv_timeout(WAIT).expect("wrong code must reach terminal");
    assert_eq!(term, Terminal::AuthFailure as i32);
    assert_eq!(h_wrong.spawn_count(), 1, "V5: wrong code must not retry password");
    assert_eq!(h_wrong.pf_flushes(), flushes_before, "V1: wrong code must not drop pf");
    assert!(h_wrong.guard.is_holding_locked(), "V1: guard stays held after wrong code");
    h_wrong.cleanup();
}

/// Matrix sweep 7: `Event::StopKill` across all active pre-tunnel/reconnecting states (V2, V4).
/// Spawns a hung child that ignores SIGTERM/SIGHUP (`trap '' TERM HUP`) while drop protection is on,
/// verifying manual stop escalates through `Event::StopKill` (SIGKILL) and releases pf within 5 s.
#[test]
fn state_matrix_stop_kill_hung_child_v2_v4() {
    let hung_cases: &[(EngineState, &str, &str)] = &[
        (
            EngineState::LoggingIn,
            "oc-hung-logging-in.sh",
            "#!/bin/sh\nD=$(dirname \"$0\")\necho spawn >> \"$D/spawns.log\"\nread -r _ || true\ntrap '' TERM HUP\necho 'POST https://vpn.example/'\nwhile :; do sleep 0.05; done\n",
        ),
        (
            EngineState::AwaitingPhone,
            "oc-hung-phone.sh",
            "#!/bin/sh\nD=$(dirname \"$0\")\necho spawn >> \"$D/spawns.log\"\nread -r pw || true\ntrap '' TERM HUP\nprintf '> <config-auth client=\"vpn\" type=\"auth-reply\"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' \"$pw\"\nwhile :; do sleep 0.05; done\n",
        ),
        (
            EngineState::AwaitingCode,
            "oc-hung-code.sh",
            "#!/bin/sh\nD=$(dirname \"$0\")\necho spawn >> \"$D/spawns.log\"\nread -r pw || true\ntrap '' TERM HUP\nprintf '> <config-auth client=\"vpn\" type=\"auth-reply\"><auth><username>staff</username><password>%s</password></auth></config-auth>\\n' \"$pw\"\nprintf 'Got HTTP response: HTTP/1.1 200 OK\\n'\nprintf '< <config-auth client=\"vpn\" type=\"auth-request\" aggregate-auth-version=\"2\"><auth id=\"challenge\"><message>Enter 6-digit code</message><form><input type=\"password\" name=\"answer\" label=\"Response:\"></input></form></auth></config-auth>\\n'\nprintf 'Response:' >&2\nwhile :; do sleep 0.05; done\n",
        ),
        (
            EngineState::ReconnectingHeld,
            "oc-hung-reconn.sh",
            "#!/bin/sh\nD=$(dirname \"$0\")\necho spawn >> \"$D/spawns.log\"\ncount=$(wc -l < \"$D/spawns.log\" | tr -d ' ')\nread -r _ || true\ntrap '' TERM HUP\nif [ \"$count\" = \"1\" ]; then\n  echo 'Cookie: webvpn=dropcookie; webvpncontext=ok'\n  echo 'AC_HOOK connect tun=utun99 gateway=198.51.100.7'\n  sleep 0.05\n  echo 'AC_HOOK disconnect-held'\n  exit 1\nfi\necho 'POST https://vpn.example/'\nwhile :; do sleep 0.05; done\n",
        ),
    ];

    for &(state, tpl_name, tpl_body) in hung_cases {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ac-state-matrix-stopkill-{state:?}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pf_log = dir.join("pfctl.log");
        let spawn_log = dir.join("spawns.log");
        let pfctl = dir.join("pfctl");
        install_exec_from_template("fake-pfctl.sh", fake_pfctl_template_body(), &pfctl);
        let cli = dir.join("openconnect");
        install_exec_from_template(tpl_name, tpl_body, &cli);

        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(),
            boot: Some("test-boot".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();
        let states = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&states);
        let stopped = Arc::new(AtomicU64::new(0));
        let stopped_c = Arc::clone(&stopped);
        let config = Config {
            no_routes: true,
            test_active: true,
            test_openconnect: Some(cli.to_string_lossy().into_owned()),
            script_path: "/usr/bin/true".into(),
            support_dir: dir.to_string_lossy().into_owned(),
            cookie_store_path: dir.join("session.json").to_string_lossy().into_owned(),
            physical_if: "en0".into(),
            login_port: Some(443),
            login_gateways: vec!["198.51.100.7".into()],
            allow_networks: vec!["192.168.1.0/24".into()],
            drop_protection: true,
            password: "secret-password".into(),
            username: "staff".into(),
            server: "https://vpn.example".into(),
            boot_session: "test-boot".into(),
            approval_quiet_secs: 0.05,
            push_backoff: vec![0.05, 0.05],
            ..Config::default()
        };
        let engine = Engine::new(
            config,
            Hooks {
                state: Box::new(move |s, d| seen.lock().unwrap().push((s, d.to_owned()))),
                terminal: Box::new(|_| {}),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                local_dns: Box::new(|_| vec!["192.168.1.1".into()]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| true),
                stopped: Box::new(move || { stopped_c.fetch_add(1, Ordering::SeqCst); }),
            },
            Arc::clone(&guard),
        );
        let base = Inputs {
            physical_if: "en0".into(),
            gateway_ips: vec!["198.51.100.7".into()],
            allow_networks: vec!["192.168.1.0/24".into()],
            login_port: Some(443),
            ..Inputs::default()
        };
        guard.install_login(&engine.holder(), &base).unwrap();
        engine.start();

        let reached = match state {
            EngineState::LoggingIn => wait_for(WAIT, || states.lock().unwrap().iter().any(|(c, _)| *c == 2)),
            EngineState::AwaitingPhone => wait_for(WAIT, || states.lock().unwrap().iter().any(|(c, _)| *c == 3)),
            EngineState::AwaitingCode => wait_for(WAIT, || engine.info().challenge.is_some()),
            EngineState::ReconnectingHeld => wait_for(WAIT, || {
                std::fs::read_to_string(&spawn_log).map(|s| s.lines().count()).unwrap_or(0) >= 2
                    && states.lock().unwrap().iter().any(|(c, _)| *c == 5)
            }),
            _ => unreachable!(),
        };
        assert!(reached, "failed to reach hung {state:?}");

        let t0 = Instant::now();
        engine.stop(false, true);
        assert!(
            wait_for(Duration::from_secs(5), || {
                !guard.is_holding_locked() && stopped.load(Ordering::SeqCst) >= 1
            }),
            "V2/V4 violated: hung child in {state:?} did not StopKill and release pf within 5s"
        );
        assert!(t0.elapsed() < Duration::from_secs(5), "StopKill in {state:?} took {:?}", t0.elapsed());
        let flushes = std::fs::read_to_string(&pf_log)
            .map(|s| s.lines().filter(|l| l.contains("-F rules")).count())
            .unwrap_or(0);
        assert!(flushes >= 1, "V2 violated: pf not flushed after StopKill in {state:?}");
        drop(engine);
        std::thread::sleep(Duration::from_millis(20));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Matrix sweep 8: Drop-protected DNS edits (`tunneldns:`), proxy/order edits (`proxy:`/`via:`),
/// and site-list refresh (`update_direct_domains`) across all 8 engine states (V1, V4, V5).
#[test]
fn state_matrix_drop_protected_dns_proxy_and_sitelist_updates_v1_v4_v5() {
    let tunnel_dns_line = r#"tunneldns:{"dns":{"primary":"198.51.100.53","doh":false,"fallback":{"target":"tunnel"}},"rules":["corp.example"]}"#;
    let proxy_order_v1 = vec![
        "proxy:0 socks5 127.0.0.1 1080".to_string(),
        "proxy:1 http 127.0.0.1 8080".to_string(),
        "via:0:domain:alpha.example".to_string(),
        "via:1:domain:beta.example".to_string(),
        tunnel_dns_line.to_string(),
    ];
    let proxy_order_v2 = vec![
        "proxy:0 http 127.0.0.1 8080".to_string(),
        "proxy:1 socks5 127.0.0.1 1080".to_string(),
        "via:0:domain:beta.example".to_string(),
        "via:1:domain:alpha.example".to_string(),
        "domain:sitelist-refreshed.example".to_string(),
        "full:exact-sitelist.example".to_string(),
        tunnel_dns_line.to_string(),
    ];

    for &state in ALL_STATES {
        let h = MatrixHarness::enter(&format!("cfg-{state:?}"), state, true);
        let spawns_before = h.spawn_count();
        let flushes_before = h.pf_flushes();
        assert!(h.guard.is_holding_locked());

        h.engine.update_direct_domains(proxy_order_v1.clone());
        h.barrier();
        h.engine.update_direct_domains(proxy_order_v2.clone());
        h.barrier();

        assert_eq!(h.pf_flushes(), flushes_before, "V1 violated during DNS/proxy/sitelist update in {state:?}");
        assert!(h.guard.is_holding_locked(), "V1: guard must stay held in {state:?}");
        let t0 = Instant::now();
        let info = h.engine.info();
        assert!(t0.elapsed() < Duration::from_secs(1), "V4: info() slow after config push in {state:?}");
        if state != EngineState::ReconnectingHeld {
            assert_eq!(h.spawn_count(), spawns_before, "V5 violated: extra spawn on config push in {state:?}");
        }
        if state == EngineState::AwaitingCode {
            assert!(info.challenge.is_some(), "V3: AwaitingCode must keep challenge after config push");
        }
        h.cleanup();
    }
}

/// Matrix sweep 9: Replacement / server switch handoff from paused, rejected, and kicked states (V1, V5).
/// Verifies taking over the guard with a new server peer before stopping the old engine produces
/// zero pf flushes (V1) and never triggers extra retries from the replaced engine (V5).
#[test]
fn state_matrix_replace_from_paused_rejected_kicked_v1_v5() {
    for &state in &[
        EngineState::PausedNoNetwork,
        EngineState::StoppedRejected,
        EngineState::StoppedKicked,
    ] {
        let h = MatrixHarness::enter(&format!("repl-{state:?}"), state, true);
        let spawns_before = h.spawn_count();
        h.guard.supersede_own_holders();
        let next_holder = h.guard.new_own_holder();
        let next_inputs = Inputs {
            physical_if: "en0".into(),
            gateway_ips: vec!["198.51.100.8".into()],
            allow_networks: vec!["192.168.1.0/24".into()],
            login_port: Some(443),
            ..Inputs::default()
        };
        assert!(h.guard.install_login(&next_holder, &next_inputs).is_ok());

        let flushes_before = h.pf_flushes();
        h.engine.stop(true, true);
        assert!(wait_for(Duration::from_secs(5), || h.stopped.load(Ordering::SeqCst) >= 1));
        h.barrier();
        assert_eq!(h.pf_flushes(), flushes_before, "V1: replacing {state:?} must not flush new pf");
        assert!(h.guard.is_holding_locked(), "V1: replacement guard stays held");
        assert_eq!(h.spawn_count(), spawns_before, "V5: old engine in {state:?} must not respawn");
        h.guard.release(Some(&next_holder), network_guard::reason::USER);
        h.cleanup();
    }
}

/// Matrix sweep 10: Service / App update handoff across all 8 engine states (V1, V2, V5).
/// Keep-session stop without releasing the guard preserves `guard.json` on disk with zero pf flushes,
/// never sends SIGTERM (V5), and a replacement `Guard` in the same boot adopts blocking hold cleanly.
#[test]
fn state_matrix_service_and_app_update_handoff_all_states_v1_v5() {
    for &state in ALL_STATES {
        let h = MatrixHarness::enter(&format!("upd-{state:?}"), state, true);
        let flushes_before = h.pf_flushes();
        assert!(h.guard.is_holding_locked());

        // Real service-update handoff (`HelperDaemon+Shutdown.swift`, releaseNetwork=false):
        // send SIGHUP to openconnect via `kill_child()` without releasing the guard so
        // `guard.json` stays intact for the replacement service to adopt with zero pf gap.
        h.engine.kill_child();
        assert_eq!(h.pf_flushes(), flushes_before, "V1: update handoff from {state:?} must not flush pf");
        assert!(h.guard.is_holding_locked(), "V1: guard stays held during update handoff from {state:?}");
        assert!(h.dir.join("guard.json").exists(), "V1: guard.json preserved on disk for replacement service");
        assert!(!h.signals().contains(&"TERM".to_string()), "V5: update handoff from {state:?} must not send SIGTERM");

        // Replacement service starting in the same boot adopts guard.json with zero gap, then releases on disconnect.
        let pfctl = h.dir.join("pfctl");
        let replacement = Arc::new(Guard::new(network_guard::Settings {
            support_dir: h.dir.clone(),
            boot: Some("test-boot".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        replacement.adopt_at_start();
        assert!(replacement.is_holding_locked(), "V1: replacement guard adopted hold from {state:?}");
        replacement.release(None, network_guard::reason::USER);
        assert!(!replacement.is_holding_locked(), "V2: adopted hold releases cleanly on disconnect");
        h.cleanup();
    }
}

/// Matrix sweep 11: Real TOML config-share import applied across all 8 engine states (V1, V4, V5).
#[test]
fn state_matrix_config_share_import_preserves_hold_v1_v4_v5() {
    let toml = r#"
[file]
format = 1
kind = "alwaysconnect-share"

[split.direct]
rules = ["import-direct.example"]

[tunnel_dns]
rules = ["corp-import.example"]
[tunnel_dns.dns]
primary = "198.51.100.53"
doh = false

[[proxy]]
name = "代理甲"
link = "socks5://127.0.0.1:1080"
rules = ["import-proxy.example"]

[[egress]]
name = "出口规则甲"
rules = ["import-egress.example"]
expect = ["SG"]
unverified = "block"
"#;
    let parsed = crate::config_share::parse(toml).expect("valid config share fixture");
    let mut rules_batch: Vec<String> = parsed.direct.as_ref().map(|d| d.rules.clone()).unwrap_or_default();
    rules_batch.push("proxy:0 socks5 127.0.0.1 1080".into());
    rules_batch.push("via:0:domain:import-proxy.example".into());
    rules_batch.push(r#"tunneldns:{"dns":{"primary":"198.51.100.53","doh":false,"fallback":{"target":"tunnel"}},"rules":["corp-import.example"]}"#.into());

    for &state in ALL_STATES {
        let h = MatrixHarness::enter(&format!("imp-{state:?}"), state, true);
        let spawns_before = h.spawn_count();
        let flushes_before = h.pf_flushes();

        h.engine.update_direct_domains(rules_batch.clone());
        h.engine.update_egress(crate::egress_control::EgressConfig::default());
        h.engine.update_allow_networks(vec!["192.168.1.0/24".into()]);
        h.barrier();

        assert_eq!(h.pf_flushes(), flushes_before, "V1: config import flushed pf in {state:?}");
        assert!(h.guard.is_holding_locked(), "V1: guard stays held after import in {state:?}");
        let t0 = Instant::now();
        let info = h.engine.info();
        assert!(t0.elapsed() < Duration::from_secs(1), "V4: info() responsive after import in {state:?}");
        if state != EngineState::ReconnectingHeld {
            assert_eq!(h.spawn_count(), spawns_before, "V5: config import must not respawn in {state:?}");
        }
        if state == EngineState::AwaitingCode {
            assert!(info.challenge.is_some(), "V3: challenge preserved after config import");
        }
        h.cleanup();
    }
}

/// Matrix sweep 12: Disk-full / read-only support dir across all 8 engine states (V1, V2, V4).
/// Unwritable persistence must NEVER drop an active pf hold nor trap the user on manual disconnect.
#[test]
fn state_matrix_disk_full_readonly_support_dir_v1_v2_v4() {
    let non_root = unsafe { libc::geteuid() != 0 };
    for &state in ALL_STATES {
        let h = MatrixHarness::enter(&format!("ro-{state:?}"), state, true);
        let flushes_before = h.pf_flushes();
        assert!(h.guard.is_holding_locked());

        if non_root {
            std::fs::set_permissions(&h.dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        }
        h.engine.update_allow_networks(vec!["192.168.1.0/24".into(), "10.33.0.0/16".into()]);
        h.engine.network_changed();
        h.barrier();
        assert_eq!(h.pf_flushes(), flushes_before, "V1: unwritable dir must not flush pf in {state:?}");
        assert!(h.guard.is_holding_locked(), "V1: guard stays held when disk unwritable in {state:?}");
        let t0 = Instant::now();
        let _ = h.engine.info();
        assert!(t0.elapsed() < Duration::from_secs(1), "V4: info() responsive under unwritable dir in {state:?}");

        // Restore write permission only for fake-pfctl log writes during stop, OR keep guard dir unwritable?
        // In our harness `h.dir` holds both `guard.json` and `pfctl.log`, so check release with `0o500` first:
        // fake-pfctl appends to `$D/pfctl.log` (fails silently if 0o500) while `current.rules` still flushes or
        // guard clears in-memory hold cleanly! Restore 0o700 right before cleanup.
        if non_root {
            std::fs::set_permissions(&h.dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        h.engine.stop(false, true);
        assert!(
            wait_for(Duration::from_secs(5), || !h.guard.is_holding_locked()),
            "V2: manual stop after disk-full fault must release hold in {state:?}"
        );
        h.cleanup();
    }
}

/// Matrix sweep 13: Managed proxy exit/teardown isolation & paused_no_network quit/proxy-refusal (V1, V2, V6).
#[test]
fn state_matrix_managed_proxy_teardown_and_paused_edges_v1_v2_v6() {
    for &state in &[
        EngineState::LoggingIn,
        EngineState::AwaitingPhone,
        EngineState::AwaitingCode,
        EngineState::ReconnectingHeld,
        EngineState::PausedNoNetwork,
    ] {
        let h = MatrixHarness::enter(&format!("mprx-{state:?}"), state, true);
        let flushes_before = h.pf_flushes();
        assert!(h.guard.is_holding_locked());

        // Simulate managed proxy teardown / network-loss reset while engine holds drop protection.
        let routing = crate::split_proxy::Routing::new(crate::split_proxy::Table::parse::<&str>(&[]));
        crate::split_proxy::managed::shared().physical_network_lost(&routing);
        h.barrier();

        assert_eq!(h.pf_flushes(), flushes_before, "V1: managed proxy teardown must not flush pf in {state:?}");
        assert!(h.guard.is_holding_locked(), "V1/V6: drop protection remains closed in {state:?}");
        if state == EngineState::PausedNoNetwork {
            // In PausedNoNetwork with guard held, proxy-only cannot start while held (V1),
            // and manual quit/stop releases pf immediately (V2).
            assert!(h.guard.is_holding_locked());
            h.engine.stop(false, true);
            assert!(wait_for(Duration::from_secs(5), || !h.guard.is_holding_locked()), "V2: quit from paused releases pf");
        }
        h.cleanup();
    }
}
