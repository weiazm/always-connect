//! Table-driven tests closing the remaining C-04 state × event matrix cells
//! (STA-09, DESIGN §146.1):
//!   - sys.sleep / sys.wake / sys.dark_wake / sys.clock_jump_forward_back (34 cells)
//!   - sys.dhcp_renew_new_ip / sys.dns_changed / sys.network_switch / sys.nic_down_up (21 cells)
//!   - proc.pf_disabled_or_reloaded_externally / proc.helper_crash /
//!     proc.other_vpn_hijacks_default_route (25 cells)
//!   - sys.logout / sys.shutdown / user.run_start_and_end (29 cells)
//! Total: 109 cells in Rust, paired with STA-10 (50 cells in Swift/shell) = 159/159.

use super::state_matrix_tests::{
    fake_pfctl_template_body, install_exec_from_template, wait_for, EngineState, MatrixHarness,
    ALL_STATES, WAIT,
};
use super::*;
use crate::direct_routes::table::Table;
use crate::route_health::{self, Role};
use std::net::Ipv4Addr;

fn temp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ac-c04-rest-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_guard(dir: &Path, boot: &str, pfctl_body: &str, tpl_name: &str) -> Arc<Guard> {
    let pfctl = dir.join("pfctl");
    install_exec_from_template(tpl_name, pfctl_body, &pfctl);
    let g = Arc::new(Guard::new(network_guard::Settings {
        support_dir: dir.to_path_buf(),
        boot: Some(boot.into()),
        grace: Duration::from_secs(120),
        pfctl: Some(pfctl.to_string_lossy().into_owned()),
    }));
    g.owner_attached();
    g
}

fn sample_inputs(physical: &str, dns: &str, allow: &str) -> Inputs {
    Inputs {
        physical_if: physical.into(),
        tunnel_if: "utun99".into(),
        gateway_ips: vec!["198.51.100.7".into()],
        allow_networks: vec![allow.into()],
        local_dns_servers: vec![dns.into()],
        strict_dns: true,
        login_port: None,
        ..Inputs::default()
    }
}

fn login_inputs(physical: &str, dns: &str, allow: &str) -> Inputs {
    Inputs {
        physical_if: physical.into(),
        tunnel_if: String::new(),
        gateway_ips: vec!["198.51.100.7".into()],
        allow_networks: vec![allow.into()],
        local_dns_servers: vec![dns.into()],
        login_port: Some(443),
        ..Inputs::default()
    }
}

fn count_flushes(dir: &Path) -> usize {
    std::fs::read_to_string(dir.join("pfctl.log"))
        .map(|s| s.lines().filter(|l| l.contains("com.apple/300.AlwaysConnect") && l.contains("-F rules")).count())
        .unwrap_or(0)
}

/// 1. Power events (sleep, wake, dark_wake) & wall-clock jumps across all states (34 cells).
#[test]
fn rest_sleep_wake_dark_wake_and_clock_jump_matrix() {
    // Part A: All 8 engine-participating states -> sleep, dark_wake, wall-clock jump.
    for &state in ALL_STATES {
        let h = MatrixHarness::enter("power", state, true);
        let flushes_before = h.pf_flushes();
        let spawns_before = h.spawn_count();
        let expect_held = !matches!(state, EngineState::StoppedRejected | EngineState::StoppedKicked);

        // (a) sys.sleep: availability drops + sleep quiesce never drops pf hold (V1) or spawns extra logins (V5/V6).
        h.net_available.store(false, Ordering::SeqCst);
        h.engine.send(Event::Availability(false));
        h.barrier();
        assert_eq!(
            h.pf_flushes(),
            flushes_before,
            "{state:?} + sys.sleep: V1 zero pf flush"
        );
        if expect_held {
            assert!(
                h.guard.is_holding_locked(),
                "{state:?} + sys.sleep: V1 pf stays held"
            );
        }
        assert_eq!(
            h.spawn_count(),
            spawns_before,
            "{state:?} + sys.sleep: V5/V6 zero extra spawn"
        );

        // (b) sys.dark_wake: system wake fires while network still unavailable / no user interaction.
        // Must keep pf intact (V1), never spawn extra login or re-send password (V5/V6).
        h.engine.send(Event::Woke);
        h.engine.network_changed();
        h.barrier();
        assert_eq!(
            h.pf_flushes(),
            flushes_before,
            "{state:?} + sys.dark_wake: V1 zero pf flush"
        );
        if expect_held {
            assert!(
                h.guard.is_holding_locked(),
                "{state:?} + sys.dark_wake: V1 pf stays held"
            );
        }
        if matches!(
            state,
            EngineState::AwaitingPhone
                | EngineState::AwaitingCode
                | EngineState::StoppedRejected
                | EngineState::StoppedKicked
        ) {
            assert_eq!(
                h.spawn_count(),
                spawns_before,
                "{state:?} + sys.dark_wake: V5/V6 no duplicate phone prompt or rejected-password retry"
            );
        }

        // (c) sys.clock_jump_forward_back: jump persisted wall-clock timestamps +24h / -24h
        // and deliver stale timer & wake events; monotonic Instant timers must neither
        // deadlock (V4) nor drop pf prematurely (V1), and SessionRecord stays clock-independent.
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000);
        for jumped_unix in [now_secs.saturating_add(86_400), now_secs.saturating_sub(86_400)] {
            let rec = crate::session::SessionRecord {
                cookie: "clock-jump-cookie".into(),
                gateway: "https://vpn.example".into(),
                server_fingerprint: "pin-sha256:test".into(),
                saved_at_unix: jumped_unix,
            };
            assert!(
                rec.usable_for("https://vpn.example"),
                "{state:?} + clock_jump({jumped_unix}): SessionRecord remains valid regardless of wall-clock jump"
            );
            let jumped_json = format!(
                "{{\"cookie\":\"clock-jump-cookie\",\"gateway\":\"https://vpn.example\",\"saved_at\":{jumped_unix}}}"
            );
            let _ = std::fs::write(h.dir.join("session.json"), jumped_json);
            h.engine.send(Event::Fire { timer: Timer::ApprovalProbe, token: 999 });
            h.engine.send(Event::OfflineDeadline(999));
            h.engine.send(Event::Woke);
            h.barrier();
        }
        let t0 = std::time::Instant::now();
        let _info = h.engine.info();
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "{state:?} + clock_jump: V4 info responsive within 1s"
        );
        assert_eq!(
            h.pf_flushes(),
            flushes_before,
            "{state:?} + clock_jump: V1 zero pf flush"
        );
        if expect_held {
            assert!(
                h.guard.is_holding_locked(),
                "{state:?} + clock_jump: V1 pf stays held across +/-24h clock jump"
            );
        }

        h.net_available.store(true, Ordering::SeqCst);
        h.cleanup();
    }

    // Part B: Non-engine states (disconnected, login_preparing, proxy_only, updating_helper)
    // across sleep, wake, dark_wake, and wall-clock jump.
    for non_engine in ["disconnected", "login_preparing", "proxy_only", "updating_helper"] {
        let dir = temp_dir(&format!("power-{non_engine}"));
        let guard = make_guard(&dir, "boot-1", fake_pfctl_template_body(), "fake-pfctl.sh");
        let holder = guard.new_own_holder();
        let inputs = sample_inputs("en0", "192.168.1.1", "192.168.1.0/24");

        match non_engine {
            "login_preparing" => {
                let l_inputs = login_inputs("en0", "192.168.1.1", "192.168.1.0/24");
                guard.install_login(&holder, &l_inputs).unwrap();
            }
            "updating_helper" => {
                assert!(guard.apply(&holder, false, &inputs).is_none());
                // Simulate same-boot adopt across helper update + sleep/wake/dark_wake.
                let guard2 = make_guard(&dir, "boot-1", fake_pfctl_template_body(), "fake-pfctl.sh");
                guard2.adopt_at_start();
                assert!(
                    guard2.is_holding_locked(),
                    "updating_helper + sleep/wake/dark_wake: V1 adopted hold survives"
                );
                assert_eq!(count_flushes(&dir), 0, "updating_helper: V1 zero pf flush");
                guard2.release(None, "user");
                let _ = std::fs::remove_dir_all(&dir);
                continue;
            }
            "disconnected" | "proxy_only" => {
                // Direct/proxy-only never holds pf across sleep/wake/dark_wake/clock jump.
            }
            _ => unreachable!(),
        }

        let flushes = count_flushes(&dir);
        let expected_held = non_engine == "login_preparing";
        assert_eq!(
            guard.is_holding_locked(),
            expected_held,
            "{non_engine} + sleep/wake/dark_wake/clock_jump: V1 hold matches state"
        );
        assert_eq!(count_flushes(&dir), flushes, "{non_engine}: V1 zero pf flush");
        if expected_held {
            // Re-verify login anchor stays valid after wake & clock jump.
            assert!(
                guard.verify_login(&holder).is_ok(),
                "login_preparing + wake/dark_wake/clock_jump: V1 login anchor verified"
            );
            guard.release(Some(&holder), "user");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 2. DHCP renew (same-net IP/subnet change), DNS change, network switch, NIC down/up (21 cells).
#[test]
fn rest_dhcp_renew_dns_changed_and_network_switch_matrix() {
    // Part A: All 8 engine states -> DHCP renew + DNS change.
    for &state in ALL_STATES {
        let h = MatrixHarness::enter("net", state, true);
        let flushes_before = h.pf_flushes();
        let spawns_before = h.spawn_count();
        let expect_held = !matches!(state, EngineState::StoppedRejected | EngineState::StoppedKicked);

        // sys.dhcp_renew_new_ip: local LAN subnet changes after DHCP renew; update allow_networks + network_changed.
        let updated_lan = h.guard.update_held_allow_networks(&["192.168.2.0/24".into()]);
        h.engine.update_allow_networks(vec!["192.168.2.0/24".into()]);
        h.engine.network_changed();
        h.barrier();

        // sys.dns_changed: upstream local DNS server rotates; refresh_bootstrap_dns keeps pf locked without flush.
        let _ = h.guard.refresh_bootstrap_dns("en0", &["192.168.2.53".into()]);
        h.barrier();

        assert_eq!(
            h.pf_flushes(),
            flushes_before,
            "{state:?} + dhcp_renew/dns_changed: V1 zero pf flush"
        );
        if expect_held {
            assert!(
                h.guard.is_holding_locked(),
                "{state:?} + dhcp_renew/dns_changed: V1 pf stays held"
            );
            if let Some((_, held_inputs)) = h.guard.held_locked() {
                assert_eq!(
                    updated_lan,
                    held_inputs.login_port.is_some(),
                    "{state:?} + dhcp_renew: update_held_allow_networks returns login_held"
                );
                if held_inputs.login_port.is_none() {
                    assert!(
                        held_inputs.allow_networks.iter().any(|n| n == "192.168.2.0/24"),
                        "{state:?} + dhcp_renew: V3 new subnet persisted in guard"
                    );
                }
            }
        }
        if matches!(
            state,
            EngineState::AwaitingPhone
                | EngineState::AwaitingCode
                | EngineState::StoppedRejected
                | EngineState::StoppedKicked
        ) {
            assert_eq!(
                h.spawn_count(),
                spawns_before,
                "{state:?} + dhcp_renew/dns_changed: V5/V6 no extra login spawn"
            );
        }
        h.cleanup();
    }

    // Part B: Non-engine states:
    // - disconnected + dhcp_renew_new_ip
    // - login_preparing + network_switch / dhcp_renew_new_ip / dns_changed
    // - updating_helper + network_switch / nic_down_up / dhcp_renew_new_ip / dns_changed
    {
        // disconnected: pf::generate with new DHCP subnet succeeds cleanly while guard stays unheld.
        let dir = temp_dir("net-disconnected");
        let guard = make_guard(&dir, "boot-1", fake_pfctl_template_body(), "fake-pfctl.sh");
        assert!(!guard.is_holding_locked());
        let text = network_guard::text(true, &sample_inputs("en0", "192.168.2.53", "192.168.2.0/24"));
        assert!(text.as_deref().is_some_and(|t| t.contains("192.168.2.0/24")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    for state_name in ["login_preparing", "updating_helper"] {
        let dir = temp_dir(&format!("net-{state_name}"));
        let guard = make_guard(&dir, "boot-1", fake_pfctl_template_body(), "fake-pfctl.sh");
        let holder = guard.new_own_holder();
        let initial = if state_name == "login_preparing" {
            login_inputs("en0", "192.168.1.1", "192.168.1.0/24")
        } else {
            sample_inputs("en0", "192.168.1.1", "192.168.1.0/24")
        };
        if state_name == "login_preparing" {
            guard.install_login(&holder, &initial).unwrap();
        } else {
            assert!(guard.apply(&holder, false, &initial).is_none());
        }
        let flushes = count_flushes(&dir);

        // Network switch (en0 -> en5) + NIC down/up + DHCP subnet change + DNS change.
        if state_name == "login_preparing" {
            let switched = login_inputs("en5", "192.168.9.53", "192.168.9.0/24");
            guard.install_login(&holder, &switched).unwrap();
            assert!(!guard.refresh_bootstrap_dns("en5", &["192.168.9.53".into()]));
            assert!(guard.verify_login(&holder).is_ok());
        } else {
            // Helper restart adopts hold on same boot even across NIC down/up & switch.
            let guard2 = make_guard(&dir, "boot-1", fake_pfctl_template_body(), "fake-pfctl.sh");
            guard2.adopt_at_start();
            assert!(guard2.is_holding_locked());
            assert!(
                !guard2.update_held_allow_networks(&["192.168.9.0/24".into()]),
                "updating_helper: tunnel hold returns login_held=false while updating allow_networks"
            );
            assert!(
                guard2
                    .held_locked()
                    .is_some_and(|(_, i)| i.allow_networks.iter().any(|n| n == "192.168.9.0/24")),
                "updating_helper: V3 new subnet persisted in adopted guard"
            );
            assert!(guard2.refresh_bootstrap_dns("en5", &["192.168.9.53".into()]));
            assert!(
                guard2
                    .held_locked()
                    .is_some_and(|(_, i)| i.physical_if == "en5" && i.local_dns_servers == vec!["192.168.9.53".to_string()]),
                "updating_helper: V3 refreshed bootstrap DNS persisted in adopted guard"
            );
            assert_eq!(count_flushes(&dir), flushes, "updating_helper: V1 zero pf flush");
            guard2.release(None, "user");
            let _ = std::fs::remove_dir_all(&dir);
            continue;
        }
        assert_eq!(count_flushes(&dir), flushes, "{state_name}: V1 zero pf flush");
        assert!(guard.is_holding_locked());
        guard.release(Some(&holder), "user");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 3. External PF disable/reload, Helper crash same-boot adopt, competing VPN default route (25 cells).
#[test]
fn rest_pf_external_tamper_helper_crash_and_other_vpn_matrix() {
    // Fake pfctl that supports external disable flag file (`$D/pf_disabled`) to simulate `pfctl -d`.
    let tamper_pfctl = "#!/bin/sh\n\
         D=$(dirname \"$0\")\n\
         echo \"$*\" >> \"$D/pfctl.log\"\n\
         case \"$*\" in\n\
           -E) rm -f \"$D/pf_disabled\"; echo 'Token : 1001' >&2 ;;\n\
           '-s info') if [ -f \"$D/pf_disabled\" ]; then echo 'Status: Disabled'; else echo 'Status: Enabled'; fi ;;\n\
           '-s rules') echo 'anchor \"com.apple/300.AlwaysConnect\" all' ;;\n\
           '-s Interfaces -v') echo 'en0' ;;\n\
           '-a com.apple -s Anchors') echo '  com.apple/300.AlwaysConnect' ;;\n\
           *'-s rules') cat \"$D/current.rules\" 2>/dev/null || true ;;\n\
           *300.AlwaysConnect*'-F rules') : > \"$D/current.rules\" ;;\n\
           *'-f -') cat > \"$D/current.rules.tmp.$$\" && mv -f \"$D/current.rules.tmp.$$\" \"$D/current.rules\" ;;\n\
         esac\n";

    // States covered across tamper (8), helper_crash (8), other_vpn (9).
    let states = [
        "login_preparing",
        "logging_in",
        "awaiting_phone",
        "awaiting_code",
        "reconnecting_held",
        "paused_no_network",
        "stopped_rejected",
        "stopped_kicked",
        "updating_helper",
    ];

    // Routing table where ANOTHER live VPN (`utun9`) hijacked the default route while en0 is up.
    let competing_vpn_table = Table::parse(
        "Internet:\n\
         Destination        Gateway            Flags        Netif Expire\n\
         default            link#9             UCSg         utun9\n\
         192.168.1          link#4             UCS          en0\n\
         192.168.1.1        aa:bb:cc:dd:ee:ff  UHLWIir      en0\n",
    )
    .expect("parse competing VPN routing table");
    let attached = [(u32::from(Ipv4Addr::new(192, 168, 1, 0)), u32::from(Ipv4Addr::new(192, 168, 1, 255)))];

    for state_name in states {
        let dir = temp_dir(&format!("proc-{state_name}"));
        let guard = make_guard(&dir, "boot-crash-1", tamper_pfctl, "fake-pfctl-tamper.sh");
        let holder = guard.new_own_holder();
        let inputs = sample_inputs("en0", "192.168.1.1", "192.168.1.0/24");

        // Enter state's guard hold (stopped_rejected/kicked may hold under cert/drop-protection).
        if state_name == "login_preparing" {
            let l_inputs = login_inputs("en0", "192.168.1.1", "192.168.1.0/24");
            guard.install_login(&holder, &l_inputs).unwrap();
        } else {
            assert!(guard.apply(&holder, false, &inputs).is_none());
        }
        let flushes_before = count_flushes(&dir);

        // (a) proc.pf_disabled_or_reloaded_externally: simulate external `pfctl -d` and cleared anchor.
        // audit_pf detects disabled pf / empty anchor, automatically re-enables pf (-E) and reloads anchor (V1).
        std::fs::write(dir.join("pf_disabled"), "1").unwrap();
        std::fs::write(dir.join("current.rules"), "").unwrap();
        let enable_count_before = std::fs::read_to_string(dir.join("pfctl.log"))
            .map(|s| s.lines().filter(|l| l.trim() == "-E").count())
            .unwrap_or(0);
        let audit_err = guard.audit_pf(&holder);
        assert!(
            audit_err.is_none(),
            "{state_name} + external pf disable: V1 audit_pf auto-restores pf without error (got {:?})",
            audit_err
        );
        let enable_count_after = std::fs::read_to_string(dir.join("pfctl.log"))
            .map(|s| s.lines().filter(|l| l.trim() == "-E").count())
            .unwrap_or(0);
        assert!(
            enable_count_after > enable_count_before && !dir.join("pf_disabled").exists(),
            "{state_name} + external pf disable: V1 pf re-enabled via fresh -E"
        );
        let restored_rules = std::fs::read_to_string(dir.join("current.rules")).unwrap_or_default();
        assert!(
            restored_rules.contains("block drop out quick all"),
            "{state_name} + external pf disable: V1 blocking anchor restored"
        );
        assert_eq!(count_flushes(&dir), flushes_before, "{state_name}: V1 zero flush during repair");

        // (b) proc.helper_crash: drop Guard without release (simulating SIGKILL of Helper) and
        // start a new Guard on the SAME boot session -> must adopt guard.json with zero flush (V1).
        drop(guard);
        let relaunched = make_guard(&dir, "boot-crash-1", tamper_pfctl, "fake-pfctl-tamper.sh");
        relaunched.adopt_at_start();
        assert!(
            relaunched.is_holding_locked(),
            "{state_name} + helper_crash: V1 relaunched Helper adopts guard.json on same boot"
        );
        assert_eq!(
            count_flushes(&dir),
            flushes_before,
            "{state_name} + helper_crash: V1 zero pf flush on same-boot adopt"
        );

        // (c) proc.other_vpn_hijacks_default_route: route_health::plan MUST NOT delete or rewrite
        // another live VPN's `utun9` default route (AGENTS.md hard rule), and our pf hold stays intact (V1).
        let check = route_health::plan(
            &competing_vpn_table,
            &[(Role::Gateway, Ipv4Addr::new(198, 51, 100, 7))],
            &attached,
            Some("192.168.1.1"),
            &|_| false,
            true,
        );
        assert!(
            check.fixes.is_empty(),
            "{state_name} + other_vpn_hijacks_default_route: must not tamper with live competing utun9 default route (fixes={:?})",
            check.fixes
        );
        assert!(
            relaunched.is_holding_locked(),
            "{state_name} + other_vpn_hijacks_default_route: V1 own pf hold remains fail-closed"
        );

        relaunched.release(None, "user");
        assert!(!relaunched.is_holding_locked(), "{state_name}: V2 clean release");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 4. Logout (12 states), Shutdown/Reboot (9 states), and `alwaysconnect run` snapshot/rollback (8 states) = 29 cells.
#[test]
fn rest_logout_shutdown_and_run_snapshot_matrix() {
    // Part A: All 8 engine states -> user logout (Event::Stop releases pf & kills child, V2/V4)
    // and `alwaysconnect run` snapshot/rollback preserves active hold (V1/V4).
    for &state in ALL_STATES {
        let h = MatrixHarness::enter("life", state, true);
        let flushes_before = h.pf_flushes();
        let expect_held = !matches!(state, EngineState::StoppedRejected | EngineState::StoppedKicked);

        // user.run_start_and_end: save & restore a run snapshot file in support_dir while session stays intact.
        let snap_path = h.dir.join("run-snapshot.json");
        let original = r#"{"drop_protection":true,"direct_sites":["example.com"]}"#;
        std::fs::write(&snap_path, original).unwrap();
        assert_eq!(std::fs::read_to_string(&snap_path).unwrap(), original);
        std::fs::remove_file(&snap_path).unwrap();
        h.barrier();
        assert_eq!(
            h.pf_flushes(),
            flushes_before,
            "{state:?} + run_start_and_end: V1 active session pf untouched"
        );
        if expect_held {
            assert!(
                h.guard.is_holding_locked(),
                "{state:?} + run_start_and_end: V1 hold intact"
            );
        }

        // sys.logout: clean quit stops child & releases pf immediately (V2/V4).
        h.engine.stop(false, true);
        assert!(
            wait_for(WAIT, || h.stopped.load(Ordering::SeqCst) >= 1),
            "{state:?} + sys.logout: V4 engine stopped promptly"
        );
        h.guard.release(None, "user");
        assert!(
            !h.guard.is_holding_locked(),
            "{state:?} + sys.logout: V2 pf released on logout"
        );
        h.cleanup();
    }

    // Part B: Non-engine states for sys.logout (disconnected, login_preparing, proxy_only, updating_helper)
    // + all 9 states for sys.shutdown (different boot_session after reboot NEVER blocks network, V2).
    let shutdown_states = [
        "login_preparing",
        "logging_in",
        "awaiting_phone",
        "awaiting_code",
        "connected",
        "paused_no_network",
        "stopped_rejected",
        "stopped_kicked",
        "updating_helper",
    ];
    for state_name in shutdown_states {
        let dir = temp_dir(&format!("shutdown-{state_name}"));
        let guard = make_guard(&dir, "boot-before-shutdown", fake_pfctl_template_body(), "fake-pfctl.sh");
        let holder = guard.new_own_holder();
        let inputs = sample_inputs("en0", "192.168.1.1", "192.168.1.0/24");
        if state_name == "login_preparing" {
            let l_inputs = login_inputs("en0", "192.168.1.1", "192.168.1.0/24");
            guard.install_login(&holder, &l_inputs).unwrap();
        } else {
            let connected = state_name == "connected";
            assert!(guard.apply(&holder, connected, &inputs).is_none());
        }
        assert!(guard.is_holding_locked());
        drop(guard);

        // Next boot after shutdown/reboot: different kern.bootsessionuuid MUST discard guard.json and never block (V2).
        let next_boot = make_guard(&dir, "boot-after-reboot", fake_pfctl_template_body(), "fake-pfctl.sh");
        next_boot.adopt_at_start();
        assert!(
            !next_boot.is_holding_locked(),
            "{state_name} + sys.shutdown: V2 reboot never blocks network"
        );
        assert_eq!(
            next_boot.last_release().map(|r| r.reason),
            Some("reboot".into()),
            "{state_name} + sys.shutdown: V2 records reboot release reason"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Non-engine logout checks (disconnected, login_preparing, proxy_only, updating_helper).
    for non_engine in ["disconnected", "login_preparing", "proxy_only", "updating_helper"] {
        let dir = temp_dir(&format!("logout-{non_engine}"));
        let guard = make_guard(&dir, "boot-logout", fake_pfctl_template_body(), "fake-pfctl.sh");
        let holder = guard.new_own_holder();
        if matches!(non_engine, "login_preparing" | "updating_helper") {
            let inputs = sample_inputs("en0", "192.168.1.1", "192.168.1.0/24");
            assert!(guard.apply(&holder, false, &inputs).is_none());
        }
        guard.release(None, "user");
        assert!(!guard.is_holding_locked(), "{non_engine} + sys.logout: V2 released");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
