use super::*;
use std::process::Command;

    #[test]
    fn self_check_keeps_its_results_when_dns_adds_a_direct_route() {
        let (engine, support) = split_engine("check-direct-route");
        let result = engine.run_network_check_with(|expected| {
            assert!(expected.routes.is_empty());
            assert!(dns_event(&engine, expected.epoch, "direct.example", true));
            assert_eq!(engine.check_expected().unwrap().0.routes, ["203.0.113.9"]);
            vec![crate::network_check::Item::new("connection.tunnel", "fixture", true, "sampled pass")]
        });
        let rows: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(rows[0]["passed"], true);
        assert_eq!(rows[0]["detail"], "sampled pass");
        engine.stop(false, false);
        assert!(!dns_event(&engine, 0, "old.example", true));
        drop(engine);
        std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn self_check_cannot_report_a_green_snapshot_across_a_rule_or_network_change() {
        let (engine, support) = split_engine("check-generation");
        let result = engine.run_network_check_with(|_| {
            engine.update_direct_domains(vec!["new.example".into()]);
            // A queue barrier: update above is applied before this stale reply.
            assert!(!dns_event(&engine, 0, "old.example", true));
            vec![crate::network_check::Item::new("connection.tunnel", "fixture", true, "old pass")]
        });
        let rows: serde_json::Value = serde_json::from_str(&result).unwrap();
        assert_eq!(rows[0]["passed"], false);
        assert!(rows[0]["detail"].as_str().unwrap().contains("已变化"));
        engine.stop(false, false); assert!(!dns_event(&engine, 0, "old.example", true));
        drop(engine); std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn authenticated_datagram_matches_both_the_live_relay_and_the_cli_before_pf_changes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ac-datagram-stage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let pfctl = dir.join("pfctl");
        std::fs::write(&pfctl, "#!/bin/sh\ncase \"$*\" in\n  -E) echo 'Token : 123' >&2 ;;\n  '-s info') echo 'Status: Enabled' ;;\n  *'-s rules') echo 'block drop out quick all' ;;\n  *'-f -') cat >/dev/null ;;\nesac\n").unwrap();
        std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard = Arc::new(Guard::new(network_guard::Settings { support_dir: dir.clone(),
            boot: Some("test".into()), grace: Duration::from_secs(120), pfctl: Some(pfctl.to_string_lossy().into()) }));
        guard.owner_attached();
        let peer = "198.51.100.7";
        let config = Config { no_routes: true, test_active: true, drop_protection: true,
            login_port: Some(443), login_gateways: vec![peer.into()], physical_if: "en99".into(),
            relay: Some(RelayConfig { gateway_ip: peer.into(), arguments: vec![] }), ..Config::default() };
        let engine = Engine::new(config, Hooks { state: Box::new(|_,_| {}), terminal: Box::new(|_| {}),
            network_available: Box::new(|| true), physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]), system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| {}) }, guard.clone());
        let base = Inputs { physical_if: "en99".into(), gateway_ips: vec![peer.into()], login_port: Some(443),
            ..Inputs::default() };
        guard.install_login(&engine.holder(), &base).unwrap();
        let flow = crate::relay::DatagramFlow { interface: "en99".into(), listener: 50001,
            source: "192.0.2.11:50002".parse().unwrap(), peer: "198.51.100.7:443".parse().unwrap() };
        let rules = || network_guard::text(false, &guard.held_locked().unwrap().1).unwrap();
        let original = rules();
        let mut sleeper = crate::child_io::spawn(Command::new("/bin/sleep").arg("5")).unwrap();
        {
            let mut c = engine.shared.core.lock().unwrap();
            c.child = Some(Child { pid: sleeper.id() as i32, generation: c.generation, alive: Arc::new(AtomicBool::new(true)) });
            c.datagram = Some(flow.clone());
            for line in ["> CONNECT /CSCOSSLC/tunnel HTTP/1.1", "Got CONNECT response: HTTP/1.1 200 OK",
                         "X-DTLS-Port: 50001"] {
                engine.shared.handle_line(&mut c, line, true);
                engine.shared.prepare_datagram(&mut c);
                assert_eq!(rules(), original);
            }
            c.datagram.as_mut().unwrap().listener = 50003;
            engine.shared.handle_line(&mut c, "CSTP connected. DPD 30, Keepalive 20", true);
            assert_eq!(rules(), original);
            for field in ["interface", "peer", "port", "source"] {
                let mut wrong = flow.clone();
                match field {
                    "interface" => wrong.interface = "en98".into(),
                    "peer" => wrong.peer.set_ip("198.51.100.8".parse().unwrap()),
                    "port" => wrong.peer.set_port(444),
                    _ => wrong.source.set_port(53),
                }
                c.datagram = Some(wrong);
                engine.shared.prepare_datagram(&mut c);
                assert_eq!(rules(), original);
            }
            c.datagram = Some(flow.clone());
            engine.shared.prepare_datagram(&mut c);
            let extra = "pass out quick on en99 inet proto udp from 192.0.2.11 port 50002 to 198.51.100.7 port 443 no state\n";
            assert!(rules().contains(extra));
            assert_eq!(rules().replace(extra, ""), original);
            let wire = serde_json::to_vec(&guard.held_locked().unwrap().1).unwrap();
            assert!(serde_json::from_slice::<Inputs>(&wire).unwrap().negotiated_flow.is_none());

            let mut previous = flow.clone();
            previous.listener = 50003;
            assert!(guard.expire_login_flow(&engine.holder(), &previous));
            assert!(rules().contains(extra));
            assert!(guard.expire_login_flow(&engine.holder(), &flow));
            assert_eq!(rules(), original);
            engine.shared.prepare_datagram(&mut c);
            assert_eq!(rules(), original, "expired proof cannot rearm the rule");
            engine.shared.retire_datagram(&mut c);
            assert_eq!(rules(), original);
            c.child.take();
        }
        let _ = sleeper.kill();
        let _ = sleeper.wait();
        guard.release(Some(&engine.holder()), network_guard::reason::USER);
        drop(engine);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn offline_pauses_respawn_without_releasing_the_held_guard() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "ac-offline-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let pfctl = dir.join("fake-pfctl");
        std::fs::write(
            &pfctl,
            "#!/bin/sh\ncase \"$*\" in\n  -E) echo 'Token : 123' >&2 ;;\n  '-s info') echo 'Status: Enabled' ;;\n  *'-s rules') echo 'block drop out quick all' ;;\n  *'-f -') cat >/dev/null ;;\nesac\n",
        )
        .unwrap();
        std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(),
            boot: Some("test".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into()),
        }));
        guard.owner_attached();
        let engine = Engine::new(
            Config {
                no_routes: true,
                physical_if: "en0".into(),
                drop_protection: true,
                allow_direct_egress_when_connected: true,
                test_active: true,
                support_dir: dir.to_string_lossy().into(),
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
                stopped: Box::new(|| {}),
            },
            guard.clone(),
        );
        let inputs = Inputs {
            tunnel_if: "utun99".into(),
            gateway_ips: vec!["198.51.100.7".into()],
            physical_if: "en0".into(),
            ..Inputs::default()
        };
        assert!(guard.apply(&engine.holder(), true, &inputs).is_none());
        {
            let mut core = engine.shared.core.lock().unwrap();
            core.last_pf = Some((inputs.tunnel_if.clone(), inputs.gateway_ips.clone()));
            core.last_allow_direct_egress = true;
            core.network.start();
            core.network.observe(false);
            engine.shared.network_event(&mut core, Some(1), false);
            engine.shared.spawn_next(&mut core);
            assert_eq!(core.attempts, 0, "offline queued respawns must not spawn");
            assert!(!core.stop_requested, "offline is not a manual release");
            assert_eq!(guard.held_locked().unwrap().1, inputs);
            assert!(!dir.join("last-release.json").exists());
            let record: network_guard::Record =
                serde_json::from_slice(&std::fs::read(dir.join("guard.json")).unwrap()).unwrap();
            assert!(
                !record.connected,
                "offline must replace connected-mode physical egress with blocking"
            );
            assert!(!core.last_allow_direct_egress);
            core.network.stop();
            assert!(
                core.network.observe(true).is_empty(),
                "manual stop prevents restoration from starting"
            );
            core.finished = true;
        }
        // No processes, routes or real pfctl are used by this fixture.
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn retry_now_only_shortens_a_scheduled_wait_and_retires_its_timer() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ac-retry-now-{}-{}", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        std::fs::create_dir(&dir).unwrap();
        let pfctl = dir.join("fake-pfctl");
        std::fs::write(&pfctl, "#!/bin/sh\ncase \"$*\" in\n  -E) echo 'Token : 123' >&2 ;;\n  '-s info') echo 'Status: Enabled' ;;\n  *'-s rules') echo 'block drop out quick all' ;;\n  *'-f -') cat >/dev/null ;;\nesac\n").unwrap();
        std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(), boot: Some("test".into()), grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into()),
        }));
        let engine = Engine::new(
            Config { no_routes: true, test_active: true, support_dir: dir.to_string_lossy().into(), ..Config::default() },
            Hooks {
                state: Box::new(|_, _| {}), terminal: Box::new(|_| {}), network_available: Box::new(|| true),
                physical_network: Box::new(|_| None), local_dns: Box::new(|_| vec![]), system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| false),
                stopped: Box::new(|| {}),
            },
            guard,
        );
        {
            let mut core = engine.shared.core.lock().unwrap();
            assert!(!core.retry_now_allowed(), "nothing scheduled: nothing to bring forward");
            engine.shared.respawn_after(&mut core, 3600.0);
            assert!(core.retry_now_allowed(), "a scheduled retry may be brought forward");
            assert_eq!(core.respawn_epoch, 0, "scheduling keeps the epoch");
            core.stop_requested = true;
            assert!(!core.retry_now_allowed(), "never after a manual stop");
            core.stop_requested = false;
            core.finished = true;
            assert!(!core.retry_now_allowed(), "never after the session ended");
        }
        assert!(!engine.retry_now(), "the public entry refuses outside a wait");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn root_requires_a_fresh_signature_check_before_selecting_openconnect() {
        let config = Config::default();
        assert_eq!(Shared::executable(&config, true, || true).as_deref(), Some(BUNDLED_OPENCONNECT));
        // A reconnect must refuse the same path if its component no longer verifies.
        assert_eq!(Shared::executable(&config, true, || false), None);
        assert!(!bundled_is_trusted("/usr/bin/true"));
        assert!(!bundled_is_trusted("relative/bin/openconnect"));
        let custom = Config { openconnect_path: Some("/usr/bin/true".into()), ..config };
        assert_eq!(Shared::executable(&custom, true, || panic!("must refuse an override before verification")), None);
        assert_eq!(Shared::executable(&custom, false, || panic!("unprivileged override")), custom.openconnect_path);
    }

    #[test]
    fn unprivileged_default_can_use_system_openconnect_without_a_verifier() {
        assert!(Shared::executable(&Config::default(), false, || panic!("unprivileged fallback")).is_some());
    }

    #[test]
    fn redaction_masks_and_terminates() {
        assert_eq!(redact("Set-Cookie: webvpn=abc; path=/"), "Set-Cookie: webvpn=***; path=/");
        assert_eq!(redact("Cookie: webvpncontext=xyz webvpn=q"), "Cookie: webvpncontext=*** webvpn=***");
        assert_eq!(redact("> <auth><password>hunter2</password></auth>"), "> <auth><password>***</password></auth>");
        assert_eq!(redact("webvpn="), "webvpn=***");
        let fixture = "fixture-password-only";
        let trace = format!("webvpn={fixture}; webvpncontext={fixture} <password>{fixture}</password> <password>{fixture}</password>");
        assert_eq!(redact(&trace), "webvpn=***; webvpncontext=*** <password>***</password> <password>***</password>");
        assert_eq!(capture_cookie("Cookie: webvpn=ABC123; webvpnc=x").as_deref(), Some("ABC123"));
        assert_eq!(capture_cookie("Set-Cookie: webvpn=<elided>"), None);
        assert_eq!(capture_cookie("Cookie: webvpncontext=zz"), None);
        assert_eq!(shell_quoted("/a b/it's"), "'/a b/it'\\''s'");
    }
    fn recovery_guard(name: &str) -> (std::path::PathBuf, Arc<Guard>, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let support=std::env::temp_dir().join(format!("ac-r3-{name}-{}",std::process::id()));
        std::fs::create_dir_all(&support).unwrap();
        let tool=support.join("pfctl-stub");
        std::fs::write(&tool,"#!/bin/sh\ncase \"$*\" in\n  -E) echo 'Token : 99' >&2 ;;\n  '-s info') echo 'Status: Enabled' ;;\n  *'-s rules') echo 'block drop out quick all' ;;\n  *'-f -') [ ! -f \"$0.fail\" ] || exit 1; cat >/dev/null ;;\nesac\nexit 0\n").unwrap();
        std::fs::set_permissions(&tool,std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard=Arc::new(Guard::new(network_guard::Settings {support_dir:support.clone(),boot:Some("B1".into()),grace:Duration::from_secs(120),pfctl:Some(tool.to_string_lossy().into())}));
        guard.owner_attached();(support,guard,tool)
    }
    fn recovery_engine(support: &Path,guard: Arc<Guard>)->Engine {
        Engine::new(Config {no_routes:true,test_active:true,support_dir:support.to_string_lossy().into(),boot_session:"B1".into(),script_path:"/usr/bin/true".into(),physical_if:"en0".into(),drop_protection:true,direct_domains:Some(vec![]),..Config::default()},Hooks {
            state:Box::new(|_,_|{}),terminal:Box::new(|_|{}),network_available: Box::new(|| true), physical_network:Box::new(|_|Some(("192.168.1.1".into(),"en0".into()))),local_dns:Box::new(|_|vec![]),system_roots:Box::new(||None), verify_bundled_code: Box::new(|_| false),stopped:Box::new(||{}),
        },guard)
    }
    #[test]
    fn rejection_after_connected_pushes_failure_and_requires_new_tunnel_for_the_current_incident() {
        let reports = Arc::new(Mutex::new(Vec::new()));
        let pushed = reports.clone();
        let (engine, support) = split_engine_with_hooks("rejected-connected", Hooks {
            state: Box::new(move |code, detail| pushed.lock().unwrap().push((code, detail.to_owned()))),
            terminal: Box::new(|_| ()), network_available: Box::new(|| true),
            physical_network: Box::new(|_| None), local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None), verify_bundled_code: Box::new(|_| false), stopped: Box::new(|| ()),
        });
        let mut child = crate::child_io::spawn(Command::new("/bin/sleep").arg("10")).unwrap();
        {
            let mut c = engine.shared.core.lock().unwrap();
            c.config.drop_protection = false;
            c.child = Some(Child { pid: child.id() as i32, generation: c.generation, alive: Arc::new(AtomicBool::new(true)) });
            c.driver.start();
            c.driver.on_authenticated();
            engine.shared.handle_hook(&mut c, "connect tun=utun5 gateway=192.0.2.10");
        }
        assert!(engine.verified_tunnel(0));
        assert!(!engine.record_gateway_rejection(11), "protection is off");
        assert_eq!(reports.lock().unwrap().last().unwrap(), &(state_code(SessionStatus::Reconnecting), "Cisco 网关证书校验失败".into()));
        assert!(!engine.verified_tunnel(11));
        engine.record_gateway_rejection(12);
        {
            let mut c = engine.shared.core.lock().unwrap();
            engine.shared.handle_hook(&mut c, "reconnect tun=utun5 dns=192.0.2.53");
        }
        assert!(engine.verified_tunnel(12));
        assert!(!engine.verified_tunnel(11));
        engine.shared.core.lock().unwrap().child = None;
        child.kill().unwrap();
        child.wait().unwrap();
        drop(engine);
        let _ = std::fs::remove_dir_all(support);
    }

    const STRICT_PF_FIXTURE: &str = r#"#!/bin/sh
d=$(dirname "$0")
case "$*" in
    -E) echo 'Token : 99' >&2 ;;
    "-s info") if [ -f "$d/disabled" ]; then echo 'Status: Disabled'; else echo 'Status: Enabled'; fi ;;
    "-s rules") echo 'anchor "com.apple/300.AlwaysConnect" all' ;;
    "-vv -s states") cat "$d/states" ;;
    "-a com.apple/300.AlwaysConnect -o none -f -") cat > "$d/anchor" ;;
    "-a com.apple/300.AlwaysConnect -s rules") cat "$d/anchor" ;;
esac
"#;

    #[test]
    fn a_drop_keeps_open_what_the_gateway_left_out_of_the_vpn() {
        let (support, guard, pfctl) = recovery_guard("gateway-networks");
        std::fs::write(&pfctl, STRICT_PF_FIXTURE).unwrap();
        std::fs::write(support.join("states"), "").unwrap();
        let engine = recovery_engine(&support, guard.clone());
        let mut c = engine.shared.core.lock().unwrap();
        c.config.login_port = Some(443);
        c.config.login_gateways = vec!["192.0.2.23".into()];
        for hook in ["connect tun=utun5 gateway=192.0.2.23 lanex=172.31.240.0/20", "attempt-reconnect"] {
            engine.shared.handle_hook(&mut c, hook);
            assert!(c.pf_error.is_none() && guard.is_blocking_own_snapshot());
            assert!(guard.expected_rules_snapshot().unwrap().contains("to 172.31.240.0/20 no state"), "{hook}");
        }
        assert!(guard.held_record_snapshot().unwrap().inputs.tunnel_if.is_empty(), "the login set is in force");
        drop(c);
        drop(engine);
        let _ = std::fs::remove_dir_all(support);
    }

    #[test]
    fn reconnect_checkup_reads_the_current_hold_until_the_tunnel_recovers() {
        use crate::network_check::{self, Output};
        let (support, guard, pfctl) = recovery_guard("check-reconnect-hold");
        std::fs::write(&pfctl, STRICT_PF_FIXTURE).unwrap();
        std::fs::write(support.join("states"), "").unwrap();
        let engine = recovery_engine(&support, guard.clone());
        {
            let mut c = engine.shared.core.lock().unwrap();
            c.config.login_port = Some(443);
            c.config.login_gateways = vec!["192.0.2.23".into()];
            c.driver.state = SessionStatus::Authenticating;
            c.forwarder = Some(Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), 53,
                Duration::from_millis(50), vec![], Upstreams { tunnel: vec![], local: vec![], physical_if: None, tunnel_if: None }, None));
            engine.shared.handle_hook(&mut c, "connect tun=utun5 gateway=192.0.2.23 dns=192.0.2.53");
            assert_eq!(c.driver.state, SessionStatus::Connected);
            engine.shared.handle_hook(&mut c, "attempt-reconnect");
            assert!(c.forwarder.is_some() && c.pf_error.is_none());
        }
        assert!(guard.is_blocking_own_snapshot());
        let check = |altered: bool| engine.run_network_check_with(|expected| {
            assert!(expected.tunnel.is_none() && !expected.split);
            assert_eq!(expected.rules, guard.expected_rules_snapshot());
            network_check::run_with(expected, |program, args| {
                assert_eq!(program, "/sbin/pfctl");
                if altered && args == ["-a", crate::pf::ANCHOR, "-s", "rules"] {
                    return Output { ok: true, text: "block drop out quick all\n".into() };
                }
                let output = crate::child_io::output(Command::new(&pfctl).args(args)).unwrap();
                Output { ok: output.status.success(), text: String::from_utf8(output.stdout).unwrap() }
            })
        });
        let rows: serde_json::Value = serde_json::from_str(&check(false)).unwrap();
        for id in ["protection.rules", "protection.pf", "protection.anchor", "protection.ipv6", "protection.states"] {
            assert!(rows.as_array().unwrap().iter().any(|row| row["id"] == id && row["passed"] == true), "{id}: {rows}");
        }
        let rows: serde_json::Value = serde_json::from_str(&check(true)).unwrap();
        assert!(rows.as_array().unwrap().iter().any(|row| row["id"] == "protection.rules" && row["passed"] == false));

        let rows = engine.run_network_check_with(|_| {
            let record = guard.held_record_snapshot().unwrap();
            let mut inputs = record.inputs;
            inputs.allow_networks.push("198.51.100.0/24".into());
            assert!(guard.apply(&record.holder, false, &inputs).is_none());
            vec![network_check::Item::new("protection.rules", "fixture", true, "old rules")]
        });
        assert!(rows.contains("已变化") && !rows.contains("old rules"));

        let rows = engine.run_network_check_with(|_| {
            let mut c = engine.shared.core.lock().unwrap();
            engine.shared.update_drop_protection(&mut c, false);
            assert!(!guard.is_blocking_own_snapshot());
            let last = engine.shared.last_report.lock().unwrap();
            assert_eq!(last.as_ref().map(|(code, _, holding)| (*code, *holding)), Some((5, false)));
            vec![network_check::Item::new("protection.rules", "fixture", true, "old pass")]
        });
        assert!(rows.contains("已变化") && !rows.contains("old pass"));
        let mut c = engine.shared.core.lock().unwrap();
        engine.shared.update_drop_protection(&mut c, true);
        assert!(guard.is_blocking_own_snapshot());
        engine.shared.handle_hook(&mut c, "reconnect tun=utun5 dns=192.0.2.53");
        drop(c);
        assert_eq!(engine.check_expected().unwrap().0.tunnel.as_deref(), Some("utun5"));
        assert_eq!(guard.held_record_snapshot().unwrap().inputs.tunnel_if, "utun5");
        assert!(guard.expected_rules_snapshot().unwrap().contains("pass out quick on utun5 all"));
        assert_eq!(engine.shared.last_report.lock().unwrap().as_ref().map(|(code, _, held)| (*code, *held)), Some((4, false)));
        let rows = engine.run_network_check_with(|expected| network_check::run_with(expected, |program, args| {
            if program != "/sbin/pfctl" { return Output::default(); }
            let output = crate::child_io::output(Command::new(&pfctl).args(args)).unwrap();
            Output { ok: output.status.success(), text: String::from_utf8(output.stdout).unwrap() }
        }));
        let rows: serde_json::Value = serde_json::from_str(&rows).unwrap();
        assert!(rows.as_array().unwrap().iter().any(|row| row["id"] == "protection.rules" && row["passed"] == true));
        engine.stop(false, false);
        let (sent, done) = mpsc::channel();
        engine.send(Event::Barrier(sent));
        done.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!guard.is_holding_locked());
        assert!(engine.check_expected().unwrap().0.rules.is_none());
        drop(engine);
        std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn protected_login_checks_loaded_rules_before_the_child_and_holds_after_failure() {
        use std::os::unix::fs::PermissionsExt;
        let (support, guard, pfctl) = recovery_guard("strict-cold");
        std::fs::write(&pfctl, STRICT_PF_FIXTURE).unwrap();
        // Unconfirmed rules stop the login; an unfamiliar old state that
        // cannot be cleared no longer does (§94.2).
        std::fs::write(support.join("disabled"), "").unwrap();
        std::fs::write(support.join("states"), "all tcp existing").unwrap();
        let fake = support.join("openconnect");
        std::fs::write(&fake, r#"#!/bin/sh
d=$(dirname "$0")
cp "$d/anchor" "$d/at-login"
printf '%s\n' "$@" > "$d/login-args.next"
mv "$d/login-args.next" "$d/login-args"
exit 1
"#).unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o700)).unwrap();
        let engine = recovery_engine(&support, guard.clone());
        {
            let mut c = engine.shared.core.lock().unwrap();
            c.config.login_host = "gateway.example".into();
            c.config.login_port = Some(8443);
            c.config.login_gateways = vec!["192.0.2.23".into()];
            c.config.openconnect_path = Some(fake.to_string_lossy().into_owned());
            c.config.direct_domains = None;
            engine.shared.spawn_next(&mut c);
            assert!(c.child.is_none() && c.pf_error.is_some());
            assert!(guard.is_holding_locked() && !support.join("at-login").exists());
            std::fs::remove_file(support.join("disabled")).unwrap();
            c.config.max_attempts = Some(1);
            engine.shared.spawn_next(&mut c);
            assert!(c.child.is_some(), "confirmed rules permit login even with an old state left");
            assert_eq!(guard.old_state_notice().as_deref(), Some(crate::network_guard::OLD_STATE_NOTICE));
        }
        for _ in 0..100 {
            if support.join("login-args").is_file() { break; }
            std::thread::sleep(Duration::from_millis(10));
        }
        let anchor = std::fs::read_to_string(support.join("at-login")).unwrap();
        assert!(anchor.ends_with("block drop out quick all\n"));
        assert!(!anchor.contains("utun"));
        assert!(anchor.contains("to 192.0.2.23 port 8443 no state"));
        assert!(std::fs::read_to_string(support.join("login-args")).unwrap().contains("--resolve=gateway.example:192.0.2.23"));
        assert!(engine.record_gateway_rejection(7));
        assert!(!engine.verified_tunnel(7));
        assert_eq!(guard.expected_rules_snapshot().unwrap(), anchor);
        engine.stop(false, false);
        for _ in 0..150 {
            if !guard.is_holding_locked() { break; }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!guard.is_holding_locked());
        std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn login_waits_when_reinstalling_an_existing_guard_fails() {
        let (support, guard, tool) = recovery_guard("protect-retry");
        let engine = recovery_engine(&support, guard.clone());
        {
            let mut c = engine.shared.core.lock().unwrap();
            let inputs = Inputs { tunnel_if: "utun5".into(), gateway_ips: vec!["192.0.2.20".into()],
                physical_if: "en0".into(), ..Inputs::default() };
            assert!(guard.apply("previous", false, &inputs).is_none());
            std::fs::write(tool.with_extension("fail"), "").unwrap();
            engine.shared.take_over_held_set(&mut c);
            assert!(c.pf_needs_load);
            engine.shared.spawn_next(&mut c);
            assert!(c.child.is_none() && c.pf_needs_load && c.pf_error.is_some());
            assert_eq!(c.attempts, 0);
            assert!(guard.held_locked().is_some());

            std::fs::remove_file(tool.with_extension("fail")).unwrap();
            // A zero test attempt limit lets us observe recovery without a child.
            c.config.max_attempts = Some(0);
            engine.shared.spawn_next(&mut c);
            assert!(!c.pf_needs_load && c.finished);
            assert_eq!(guard.holder_locked().as_deref(), Some(engine.shared.holder.as_str()));
            c.stop_requested = true;
        }
        std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn bounded_runner_stops_at_its_limit_with_the_guard_still_held() {
        let (support, guard, tool) = recovery_guard("bounded-protection");
        let engine = recovery_engine(&support, guard.clone());
        {
            let mut c = engine.shared.core.lock().unwrap();
            let inputs = Inputs { tunnel_if: "utun5".into(), gateway_ips: vec!["192.0.2.9".into()],
                physical_if: "en0".into(), ..Inputs::default() };
            assert!(guard.apply("previous", false, &inputs).is_none());
            std::fs::write(tool.with_extension("fail"), "").unwrap();
            c.config.max_attempts = Some(1);
            engine.shared.take_over_held_set(&mut c);
            engine.shared.spawn_next(&mut c);
            assert!(c.finished && c.child.is_none());
            assert_eq!(c.last_terminal, Some(Terminal::AttemptsExhausted));
            assert!(guard.held_locked().is_some());
        }
        std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn failed_split_forwarder_keeps_physical_blocking_and_gateway_dns_fallback() {
        let (support,guard,_)=recovery_guard("forwarder-fallback");
        let engine=recovery_engine(&support,guard.clone());
        let rules={
            let mut c=engine.shared.core.lock().unwrap();
            c.forwarder=None;
            c.tunnel_dns=vec!["10.1.1.1".into()];
            engine.shared.load_pf(&mut c,Some("utun5".into()),vec!["198.51.100.1".into()],true);
            guard.expected_rules_snapshot().unwrap()
        };
        assert!(rules.ends_with("block drop out quick all\n"),
            "a failed optional forwarder must not open unlisted physical TCP/UDP");
        assert!(rules.contains("on utun5 proto { udp tcp } to 10.1.1.1 port 53 no state"),
            "the system resolver must retain the current gateway DNS path");
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);
        std::fs::remove_dir_all(support).unwrap();
    }
    #[test]
    fn live_takeover_with_empty_list_keeps_old_exceptions_disabled() {
        let (support,guard,_)=recovery_guard("takeover");
        let old=guard.new_own_holder();
        let inputs=Inputs {tunnel_if:"utun5".into(),physical_if:"en0".into(),gateway_ips:vec!["198.51.100.1".into()],allow_networks:vec!["198.51.100.0/24".into()],direct_table:true,strict_dns:true,..Inputs::default()};
        assert!(guard.apply(&old,false,&inputs).is_none());
        assert!(guard.add_direct(&["203.0.113.9".into()]));
        let engine=recovery_engine(&support,guard.clone());
        let enabled={let mut c=engine.shared.core.lock().unwrap();engine.shared.take_over_held_set(&mut c);
            assert!(guard.held_locked().unwrap().1.allow_networks.is_empty(),"empty current list must also revoke old static exceptions");
            guard.expected_rules_snapshot().unwrap().contains("pass out quick to <ac_direct>")};
        eprintln!("R3 takeover: old IPs={:?}; new empty list; dynamic pass={enabled}",guard.direct_addresses_locked());
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);
        std::fs::remove_dir_all(&support).unwrap();
        assert!(!enabled,"replacement has not reconciled its empty policy, but old dynamic bypass was reenabled");
    }
    #[test]
    fn base_load_failure_recovers_on_unchanged_network_and_accepts_dns() {
        let (support,guard,tool)=recovery_guard("base-retry");
        let engine=recovery_engine(&support,guard.clone());
        std::fs::write(tool.with_extension("fail"),"").unwrap();
        let recovered={
            let mut c=engine.shared.core.lock().unwrap();c.physical_gateway=Some("192.168.1.1".into());
            c.forwarder=Some(Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST,0),53,Duration::from_millis(10),vec![],Upstreams{tunnel:vec![],local:vec![],physical_if:None,tunnel_if:None},None));
            engine.shared.load_pf(&mut c,Some("utun5".into()),vec!["198.51.100.1".into()],false);
            assert!(c.last_pf.is_some() && c.pf_error.is_some() && !guard.is_holding_locked());
            std::fs::remove_file(tool.with_extension("fail")).unwrap();
            engine.shared.refresh_network(&mut c);
            assert!(guard.is_holding_locked(),"unchanged network refresh alone must retry the mandatory load");
            eprintln!("R3 base retry: holding={}; split_needs_sync={}; error={:?}",guard.is_holding_locked(),c.split_needs_sync,c.pf_error);
            guard.is_holding_locked()
        };
        let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
        let accepted=dns_event(&engine,epoch,"vpn.example",false);
        eprintln!("R3 actual DNS queue reply accepted={accepted}");
        { let mut c=engine.shared.core.lock().unwrap();engine.shared.load_pf(&mut c,Some("utun5".into()),vec!["198.51.100.1".into()],false);assert!(guard.is_holding_locked(),"positive control: kernel stub has recovered"); }
        eprintln!("R3 positive control: explicit load_pf succeeds after fault removed");
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);
        std::fs::remove_dir_all(&support).unwrap();
        assert!(recovered,"successful later kernel operations never reinstall the saved base PF intent");
    }

    #[test]
    fn dns_acknowledgement_retries_base_without_waiting_for_a_network_event() {
        let (support,guard,tool)=recovery_guard("dns-base-retry");
        let engine=recovery_engine(&support,guard.clone());
        std::fs::write(tool.with_extension("fail"),"").unwrap();
        let epoch={let mut c=engine.shared.core.lock().unwrap();
            c.physical_gateway=Some("192.168.1.1".into());
            engine.shared.gate.ledger().policy.observe("vpn.example".into(),&["203.0.113.9".parse().unwrap()],&[]);
            c.forwarder=Some(Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST,0),53,Duration::from_millis(10),vec![],Upstreams{tunnel:vec![],local:vec![],physical_if:None,tunnel_if:None},None));
            engine.shared.load_pf(&mut c,Some("utun5".into()),vec!["198.51.100.1".into()],false);
            assert!(c.pf_needs_load);c.forwarder.as_ref().unwrap().epoch()};
        std::fs::remove_file(tool.with_extension("fail")).unwrap();
        assert!(dns_event(&engine,epoch,"vpn.example",false));assert!(guard.is_holding_locked());
        {let mut c=engine.shared.core.lock().unwrap();assert!(!c.pf_needs_load);engine.shared.update_drop_protection(&mut c,false);engine.shared.refresh_network(&mut c);assert!(!guard.is_holding_locked());}
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn one_failed_direct_install_does_not_block_unrelated_vpn_answers() {
        let (engine,support)=split_engine("claude-optional-poison");
        engine.shared.routes.test_commands(Box::new(|args|if args.contains(&"add"){1}else{0}),
            crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n203.0.113.9 192.168.9.1 UGHS en0\n".into()});
        let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
        assert!(!dns_event(&engine,epoch,"direct.example",true));
        let mut accepted=0;
        for n in 0..5 {
            let answered=commit(&engine,dns_forwarder::Observation{epoch,name:format!("vpn{n}.example"),entry:None,
                addresses:vec![Ipv4Addr::new(198,51,100,10+n)],direct:vec![]});
        if answered{accepted+=1;}
        }
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
        assert_eq!(accepted,5,"optional direct conflict must not poison unrelated VPN DNS");
    }

    #[test]
    fn saturated_split_policy_is_reported_to_the_panel() {
        let (engine,support)=split_engine("claude-capacity-notice");
        {
            for n in 0..4096u32 {engine.shared.gate.ledger().policy.observe(format!("{n}.vpn.example"),&[Ipv4Addr::new(198,18,(n>>8) as u8,n as u8)],&[]);}
        }
        let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
        assert!(dns_event(&engine,epoch,"at-the-limit.example",false));
        assert!(dns_event(&engine,epoch,"after-limit.example",false));
        let shown=engine.shared.info.lock().unwrap().last_error.clone();
        let panel=serde_json::to_value(&*engine.shared.info.lock().unwrap()).unwrap();
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
        assert!(shown.is_some_and(|s|s.contains("自动恢复")),"safe capacity fallback must be visible and say it recovers by itself");
        assert!(panel["splitWarning"].as_str().is_some_and(|s|s.contains("自动恢复")),"panel warning must have a dedicated transport field");
    }

    #[test]
    fn failed_optional_address_does_not_revoke_working_direct_addresses() {
        let (engine,support)=split_engine("claude-partial-grants");
        engine.shared.routes.test_commands(Box::new(|args|if args.contains(&"203.0.113.9")&&args.contains(&"add"){1}else{0}),crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n".into()});
        let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
        assert!(!dns_event(&engine,epoch,"bad.direct.example",true));
        let answered=commit(&engine,dns_forwarder::Observation{epoch,name:"good.direct.example".into(),entry:Some("direct.example".into()),addresses:vec![Ipv4Addr::new(203,0,113,10)],direct:vec![Ipv4Addr::new(203,0,113,10)]});
        assert!(answered);
        assert_eq!(engine.shared.guard.direct_addresses_locked(),vec!["203.0.113.10"]);
        assert_eq!(engine.shared.routes.addresses(),vec!["203.0.113.10"]);
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn failed_revocation_blocks_only_the_affected_vpn_answer() {
        let (engine,support)=split_engine("claude-revocation-isolation");
        let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
        assert!(dns_event(&engine,epoch,"direct.example",true));
        engine.shared.routes.test_commands(Box::new(|_|1),crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n203.0.113.9 192.168.1.1 UGHS en0\n".into()});
        assert!(!dns_event(&engine,epoch,"shared-vpn.example",false));
        let answered=commit(&engine,dns_forwarder::Observation{epoch,name:"unrelated-vpn.example".into(),entry:None,addresses:vec![Ipv4Addr::new(198,51,100,10)],direct:vec![]});
        assert!(answered);
        engine.shared.routes.test_commands(Box::new(|_|0),crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n".into()});
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn recovery_intents_do_not_claim_that_the_network_is_still_blocked() {
        let support=std::env::temp_dir().join(format!("ac-held-intent-{}",std::process::id()));
        std::fs::create_dir_all(&support).unwrap();
        for row in ["install 203.0.113.9 192.168.1.1","retire 203.0.113.9 192.168.1.1","203.0.113.9 192.168.1.1"] {
            std::fs::write(support.join(crate::route_owner::LEDGER),format!("boot B1\n{row}\n")).unwrap();
            assert!(!local_network_held_locked(&support),"a cleanup-only host route journal is not a blocking policy");
            assert!(support.join(crate::route_owner::LEDGER).exists(),"diagnostic ownership evidence must remain intact");
        }
        std::fs::write(route_state_path(&support),"AC_BOOT=B1\n").unwrap();
        assert!(local_network_held_locked(&support),"the default-route/DNS journal still indicates unrestored network state");
        std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn installed_route_with_unconfirmed_metadata_is_not_published_as_direct() {
        let (engine,support)=split_engine("claude-partial-journal");
        let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
        direct_routes::set_test_journal_write_budget(&engine.shared.routes,Some(1));
        let granted=dns_event(&engine,epoch,"direct.example",true);
        direct_routes::set_test_journal_write_budget(&engine.shared.routes,None);
        {let mut c=engine.shared.core.lock().unwrap();for retry in c.direct_retries.values_mut(){retry.until=Instant::now()-Duration::from_secs(1);}}
        assert!(!granted,"kernel success alone cannot override a failed route transaction");
        assert!(engine.shared.guard.direct_addresses_locked().is_empty());
        assert!(dns_event(&engine,epoch,"direct.example",true),"after metadata recovery the same query can become direct");
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn a_partially_applied_pf_add_is_removed_before_unrelated_answers_continue() {
        use std::os::unix::fs::PermissionsExt;
        let (support,guard,tool)=recovery_guard("partial-pf-add");
        std::fs::write(&tool,r#"#!/bin/sh
D=$(dirname "$0")
if [ "$1" = -E ];then echo 'Token : 123' >&2;exit 0;fi
if [ "$*" = '-s info' ];then echo 'Status: Enabled';exit 0;fi
if [ "$*" = '-a com.apple/300.AlwaysConnect -s rules' ];then cat "$D/rules";exit 0;fi
if [ "$5" = -f ];then cat > "$D/rules";exit 0;fi
if [ "$5" = -T ];then
 op=$6;shift 6
 case "$op" in replace|flush) : > "$D/table";;esac
 case "$op" in add|replace) for ip do echo "$ip" >> "$D/table";done;;esac
 if [ "$op" = add ] && [ -f "$D/fail-add" ];then exit 1;fi
fi
exit 0
"#).unwrap();std::fs::set_permissions(&tool,std::fs::Permissions::from_mode(0o700)).unwrap();
        let engine=recovery_engine(&support,guard.clone());
        let epoch={let mut c=engine.shared.core.lock().unwrap();c.physical_gateway=Some("192.168.1.1".into());
            c.forwarder=Some(Forwarder::new(SocketAddrV4::new(Ipv4Addr::LOCALHOST,0),53,Duration::from_millis(50),vec!["direct.example".into()],Upstreams{tunnel:vec![],local:vec![],physical_if:None,tunnel_if:None},None));
            engine.shared.load_pf(&mut c,Some("lo0".into()),vec!["198.51.100.1".into()],false);c.forwarder.as_ref().unwrap().epoch()};
        std::fs::write(support.join("fail-add"),"").unwrap();
        assert!(!dns_event(&engine,epoch,"direct.example",true));
        assert!(dns_event(&engine,epoch,"vpn.example",false));
        let table=std::fs::read_to_string(support.join("table")).unwrap();
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);
        assert!(!table.contains("203.0.113.9"),"a failed add must not leave an untracked kernel permission");
        std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn repeated_direct_conflicts_are_rate_limited_and_show_the_affected_name() {
        let (engine,support)=split_engine("review2-retry-rate");
        let attempts=Arc::new(std::sync::atomic::AtomicUsize::new(0));let count=attempts.clone();
        let conflict=Arc::new(AtomicBool::new(true));let blocked=conflict.clone();
        engine.shared.routes.test_commands(Box::new(move |args| {
            if args.contains(&"add")&&args.contains(&"203.0.113.9") {count.fetch_add(1,Ordering::SeqCst);if blocked.load(Ordering::SeqCst){1}else{0}}else{0}
        }),crate::network_check::Output{ok:true,text:"Destination Gateway Flags Netif Expire\n203.0.113.9 192.168.9.1 UGHS en0\n".into()});
        let epoch=engine.shared.core.lock().unwrap().forwarder.as_ref().unwrap().epoch();
        assert!(!dns_event(&engine,epoch,"direct.example",true));
        {let mut c=engine.shared.core.lock().unwrap();for retry in c.direct_retries.values_mut(){retry.until=Instant::now()+Duration::from_secs(60);}}
        for _ in 0..4 {assert!(!dns_event(&engine,epoch,"direct.example",true));}
        assert_eq!(attempts.load(Ordering::SeqCst),1,"client retries within a backoff window must not execute more route commands");
        assert!(engine.info().split_warning.is_some_and(|s|s.contains("direct.example")),"the panel must name the affected website");
        // A new, unrelated direct IP may proceed while the old one cools down.
        let answered=commit(&engine,dns_forwarder::Observation{epoch,name:"good.direct.example".into(),entry:Some("direct.example".into()),addresses:vec![Ipv4Addr::new(203,0,113,10)],direct:vec![Ipv4Addr::new(203,0,113,10)]});
        assert!(answered);assert_eq!(attempts.load(Ordering::SeqCst),1);
        // Advance the retry clock without wall-clock sleeps, checking that
        // repeated failures remain bounded rather than growing without limit.
        for _ in 0..8 {
            {let mut c=engine.shared.core.lock().unwrap();for retry in c.direct_retries.values_mut(){retry.until=Instant::now()-Duration::from_secs(1);}}
            assert!(!dns_event(&engine,epoch,"direct.example",true));
            let c=engine.shared.core.lock().unwrap();assert!(c.direct_retries.values().all(|retry|retry.until<=Instant::now()+Duration::from_secs(60)));
        }
        assert_eq!(attempts.load(Ordering::SeqCst),9);
        conflict.store(false,Ordering::SeqCst);
        {let mut c=engine.shared.core.lock().unwrap();for retry in c.direct_retries.values_mut(){retry.until=Instant::now()-Duration::from_secs(1);}}
        assert!(dns_event(&engine,epoch,"direct.example",true));
        assert!(!dns_event(&engine,0,"publication-barrier.example",false));
        assert!(engine.info().split_warning.is_none());
        assert_eq!(engine.shared.core.lock().unwrap().direct_retries.capacity(),0,"recovered retry state must release its allocation");
        engine.stop(false,false);assert!(!dns_event(&engine,0,"barrier.example",false));drop(engine);std::fs::remove_dir_all(support).unwrap();
    }

    #[test]
    fn direct_login_without_relay_runs_split_dns_and_proxy_and_disabled_split_ignores_rule_updates() {
        let (support, guard, _) = recovery_guard("direct-login-split");
        let engine = Engine::new(
            Config {
                no_routes: true,
                test_active: true,
                support_dir: support.to_string_lossy().into(),
                boot_session: "B1".into(),
                script_path: "/usr/bin/true".into(),
                physical_if: "en0".into(),
                drop_protection: true,
                relay: None,
                direct_domains: Some(vec!["direct.example".into()]),
                ..Config::default()
            },
            Hooks {
                state: Box::new(|_, _| {}),
                terminal: Box::new(|_| {}),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                local_dns: Box::new(|_| vec!["192.168.1.1".into()]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| false),
                stopped: Box::new(|| {}),
            },
            guard.clone(),
        );
        {
            let mut c = engine.shared.core.lock().unwrap();
            assert!(c.config.relay.is_none() && c.manages_split_dns());
            engine.shared.start_forwarder(&mut c);
            assert!(c.forwarder.is_some(), "forwarder starts without a certificate relay");
            c.physical_gateway = Some("192.168.1.1".into());
            c.tunnel_if = Some("utun5".into());
            c.tunnel_dns = vec!["10.1.1.1".into()];
            engine.shared.load_pf(&mut c, Some("utun5".into()), vec!["198.51.100.1".into()], false);
            let rules = guard.expected_rules_snapshot().unwrap();
            assert!(rules.contains("table <ac_direct> persist"), "direct table declared without relay");
            assert!(rules.contains("pass out quick to <ac_direct> no state"), "direct table armed without relay");
            engine.shared.refresh_network(&mut c);
            assert_eq!(c.local_dns, vec!["192.168.1.1"], "local DNS collected without relay");
        }
        engine.update_direct_domains(vec![
            "direct.example".into(),
            "proxy:0 socks5 127.0.0.1 1080".into(),
            "via:0:proxy.example".into(),
        ]);
        assert!(!dns_event(&engine, 0, "barrier.example", false));
        {
            let c = engine.shared.core.lock().unwrap();
            assert!(c.proxy.is_some(), "split proxy stays active without a certificate relay");
        }
        engine.stop(false, false);
        assert!(!dns_event(&engine, 0, "barrier.example", false));
        drop(engine);

        // An engine explicitly constructed without split DNS must not flip
        // manages_split_dns() on late rule updates while forwarder is None.
        let (disabled_support, disabled_guard, _) = recovery_guard("direct-login-split-disabled");
        let disabled = Engine::new(
            Config {
                no_routes: true,
                test_active: true,
                support_dir: disabled_support.to_string_lossy().into(),
                boot_session: "B1".into(),
                script_path: "/usr/bin/true".into(),
                physical_if: "en0".into(),
                drop_protection: true,
                relay: None,
                direct_domains: None,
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
                stopped: Box::new(|| {}),
            },
            disabled_guard,
        );
        disabled.update_direct_domains(vec!["direct.example".into()]);
        assert!(!dns_event(&disabled, 0, "barrier.example", false));
        {
            let c = disabled.shared.core.lock().unwrap();
            assert!(!c.manages_split_dns() && c.config.direct_domains.is_none() && c.forwarder.is_none());
        }
        disabled.stop(false, false);
        assert!(!dns_event(&disabled, 0, "barrier.example", false));
        drop(disabled);
        std::fs::remove_dir_all(support).unwrap();
        std::fs::remove_dir_all(disabled_support).unwrap();
    }

    #[test]
    fn minute_audit_re_enables_pf_disabled_outside_engine() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let pfctl = dir.path().join("pfctl-stub");
        std::fs::write(&pfctl, r#"#!/bin/sh
d=$(dirname "$0")
case "$*" in
    -E)
        n=$(( $(cat "$d/tok" 2>/dev/null || echo 0) + 1 ))
        echo "$n" > "$d/tok"
        echo 1 > "$d/enabled"
        echo "Token : 200$n" >&2 ;;
    '-s info')
        if [ -f "$d/enabled" ]; then echo 'Status: Enabled'; else echo 'Status: Disabled'; fi ;;
    '-a com.apple/300.AlwaysConnect -s rules')
        [ -f "$d/rules" ] && cat "$d/rules" ;;
    *'-f -')
        cat > "$d/rules" ;;
    *'-F rules')
        : > "$d/rules" ;;
esac
"#).unwrap();
        std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.path().to_owned(),
            boot: Some("B1".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();
        let engine = Engine::new(
            Config {
                no_routes: true,
                test_active: true,
                support_dir: dir.path().to_string_lossy().into(),
                boot_session: "B1".into(),
                script_path: "/usr/bin/true".into(),
                physical_if: "en0".into(),
                drop_protection: true,
                ..Config::default()
            },
            Hooks {
                state: Box::new(|_, _| {}),
                terminal: Box::new(|_| {}),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                local_dns: Box::new(|_| vec![]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| false),
                stopped: Box::new(|| {}),
            },
            guard.clone(),
        );
        {
            let mut c = engine.shared.core.lock().unwrap();
            c.physical_gateway = Some("192.168.1.1".into());
            engine.shared.load_pf(&mut c, Some("utun5".into()), vec!["198.51.100.1".into()], false);
            assert!(dir.path().join("enabled").exists());
            assert_eq!(guard.held_record_snapshot().unwrap().token.as_deref(), Some("2001"));
            // Another program turns pf off while connected.
            std::fs::remove_file(dir.path().join("enabled")).unwrap();
            std::fs::write(dir.path().join("rules"), "").unwrap();
            // Advance the existing minute audit clock and deliver the existing network tick.
            c.last_pf_audit = Instant::now() - Duration::from_secs(61);
            engine.shared.refresh_network(&mut c);
            assert!(dir.path().join("enabled").exists(), "minute audit must restore pf");
            assert_eq!(guard.held_record_snapshot().unwrap().token.as_deref(), Some("2002"));
            assert!(std::fs::read_to_string(dir.path().join("rules")).unwrap().contains("block drop out quick all"));
        }
        engine.stop(false, false);
        drop(engine);
        guard.release(None, network_guard::reason::USER);
    }

    fn write_gated_pfctl_stub(dir: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let pfctl = dir.join("pfctl-gated");
        let arm = dir.join("slow-once");
        let started = dir.join("pf-started");
        let release = dir.join("pf-release");
        let body = format!(
            r#"#!/bin/sh
d=$(dirname "$0")
case "$*" in
    -E)
        echo "Token : 42" >&2 ;;
    '-s info')
        echo 'Status: Enabled' ;;
    '-a com.apple/300.AlwaysConnect -s rules')
        if [ -f "$d/rules" ]; then cat "$d/rules"; else echo "block drop out quick all"; fi ;;
    *'-f -')
        cat > "$d/rules"
        if [ -f "{arm}" ]; then
            rm -f "{arm}"
            : > "{started}"
            i=0
            while [ ! -f "{release}" ] && [ "$i" -lt 200 ]; do
                sleep 0.02
                i=$((i + 1))
            done
        fi ;;
    *'-F rules')
        : > "$d/rules" ;;
esac
"#,
            arm = arm.display(),
            started = started.display(),
            release = release.display(),
        );
        std::fs::write(&pfctl, body).unwrap();
        std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        (pfctl, arm, started, release)
    }

    fn test_engine_with_guard(dir: &std::path::Path, guard: Arc<Guard>, drop_protection: bool, relay_gw: Option<&str>) -> Engine {
        Engine::new(
            Config {
                no_routes: true,
                test_active: true,
                support_dir: dir.to_string_lossy().into(),
                boot_session: "B1".into(),
                script_path: "/usr/bin/true".into(),
                physical_if: "en0".into(),
                drop_protection,
                relay: relay_gw.map(|gw| RelayConfig {
                    gateway_ip: gw.into(),
                    arguments: Vec::new(),
                }),
                ..Config::default()
            },
            Hooks {
                state: Box::new(|_, _| {}),
                terminal: Box::new(|_| {}),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                local_dns: Box::new(|_| vec![]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| false),
                stopped: Box::new(|| {}),
            },
            guard,
        )
    }

    fn wait_file(path: &std::path::Path) {
        let start = Instant::now();
        while !path.exists() {
            assert!(start.elapsed() < Duration::from_secs(3), "timed out waiting for {}", path.display());
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn take_over_held_set_mid_load_releases_when_drop_protection_off() {
        let dir = tempfile::tempdir().unwrap();
        let (pfctl, arm, started, release) = write_gated_pfctl_stub(dir.path());
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.path().to_owned(),
            boot: Some("B1".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();
        let engine = test_engine_with_guard(dir.path(), Arc::clone(&guard), false, None);
        // Write a same-boot saved hold and start adopt_at_start() mid-pfctl-load
        // so snapshot.record is still None when take_over_held_set runs.
        let saved = network_guard::Record {
            boot_session: "B1".into(),
            token: Some("42".into()),
            holder: "own:0".into(),
            connected: true,
            inputs: network_guard::Inputs {
                tunnel_if: "utun5".into(),
                gateway_ips: vec!["192.0.2.1".into()],
                physical_if: "en0".into(),
                allow_networks: vec!["192.168.0.0/16".into()],
                ..network_guard::Inputs::default()
            },
            direct: None,
        };
        std::fs::write(dir.path().join("guard.json"), serde_json::to_vec(&saved).unwrap()).unwrap();
        std::fs::write(&arm, "").unwrap();
        let g1 = Arc::clone(&guard);
        let t1 = std::thread::spawn(move || g1.adopt_at_start());
        wait_file(&started);

        let g_rel = release.clone();
        let unblocker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let _ = std::fs::write(&g_rel, "");
        });
        {
            let mut c = engine.shared.core.lock().unwrap();
            engine.shared.take_over_held_set(&mut c);
        }
        t1.join().unwrap();
        let _ = unblocker.join();
        assert!(!guard.is_holding_locked(), "drop_protection=false must release a hold that was mid-load");
        let rules = std::fs::read_to_string(dir.path().join("rules")).unwrap_or_default();
        assert!(!rules.contains("block drop out quick all"), "PF rules must be flushed when drop_protection=false");
        engine.stop(false, false);
    }

    #[test]
    fn take_over_held_set_mid_load_updates_holder_and_gateway_when_on() {
        let dir = tempfile::tempdir().unwrap();
        let (pfctl, arm, started, release) = write_gated_pfctl_stub(dir.path());
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.path().to_owned(),
            boot: Some("B1".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();
        let engine = test_engine_with_guard(dir.path(), Arc::clone(&guard), true, Some("198.51.100.9"));
        let saved = network_guard::Record {
            boot_session: "B1".into(),
            token: Some("42".into()),
            holder: "own:0".into(),
            connected: true,
            inputs: network_guard::Inputs {
                tunnel_if: "utun5".into(),
                gateway_ips: vec!["192.0.2.1".into()],
                physical_if: "en0".into(),
                allow_networks: vec!["192.168.0.0/16".into()],
                ..network_guard::Inputs::default()
            },
            direct: None,
        };
        std::fs::write(dir.path().join("guard.json"), serde_json::to_vec(&saved).unwrap()).unwrap();
        std::fs::write(&arm, "").unwrap();
        let g1 = Arc::clone(&guard);
        let t1 = std::thread::spawn(move || g1.adopt_at_start());
        wait_file(&started);

        let g_rel = release.clone();
        let unblocker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let _ = std::fs::write(&g_rel, "");
        });
        {
            let mut c = engine.shared.core.lock().unwrap();
            engine.shared.take_over_held_set(&mut c);
        }
        t1.join().unwrap();
        let _ = unblocker.join();
        let (holder, inputs) = guard.held_locked().expect("hold must remain active");
        assert_eq!(holder, engine.shared.holder, "new engine must take over holder from mid-load hold");
        assert_eq!(inputs.gateway_ips, vec!["198.51.100.9"], "new engine gateway must be allowed in PF");
        engine.stop(false, false);
        guard.release(None, network_guard::reason::USER);
    }

    #[test]
    fn suspend_dynamic_direct_mid_rearm_does_not_leave_direct_table_open() {
        let dir = tempfile::tempdir().unwrap();
        let (pfctl, arm, started, release) = write_gated_pfctl_stub(dir.path());
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.path().to_owned(),
            boot: Some("B1".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();
        let engine = test_engine_with_guard(dir.path(), Arc::clone(&guard), true, None);
        let holder = engine.shared.holder.clone();
        let base_blocked = network_guard::Inputs {
            tunnel_if: "utun5".into(),
            gateway_ips: vec!["192.0.2.1".into()],
            physical_if: "en0".into(),
            allow_networks: vec!["192.168.0.0/16".into()],
            direct_table: true,
            strict_dns: true,
            block_direct: true,
            ..network_guard::Inputs::default()
        };
        assert_eq!(guard.apply(&holder, false, &base_blocked), None);

        // Concurrent rearm (block_direct = false) is mid-pfctl-load; snapshot
        // still shows block_direct = true.
        let mut rearming = base_blocked.clone();
        rearming.block_direct = false;
        std::fs::write(&arm, "").unwrap();
        let g1 = Arc::clone(&guard);
        let h1 = holder.clone();
        let t1 = std::thread::spawn(move || g1.apply(&h1, false, &rearming));
        wait_file(&started);

        let g_rel = release.clone();
        let unblocker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let _ = std::fs::write(&g_rel, "");
        });
        {
            let mut c = engine.shared.core.lock().unwrap();
            c.last_pf = Some(("utun5".into(), vec!["192.0.2.1".into()]));
            assert!(engine.shared.suspend_dynamic_direct(&mut c));
        }
        let _ = t1.join().unwrap();
        let _ = unblocker.join();
        let (_, final_inputs) = guard.held_locked().unwrap();
        assert!(final_inputs.block_direct, "suspend_dynamic_direct must close <ac_direct> even when rearm was mid-load (traffic leak)");
        engine.stop(false, false);
        guard.release(None, network_guard::reason::USER);
    }

    #[test]
    fn rearm_direct_after_sync_does_not_overwrite_concurrent_allow_network_removal() {
        let dir = tempfile::tempdir().unwrap();
        let (pfctl, arm, started, release) = write_gated_pfctl_stub(dir.path());
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.path().to_owned(),
            boot: Some("B1".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();
        let engine = test_engine_with_guard(dir.path(), Arc::clone(&guard), true, None);
        let holder = engine.shared.holder.clone();
        let base_blocked = network_guard::Inputs {
            tunnel_if: "utun5".into(),
            gateway_ips: vec!["192.0.2.1".into()],
            physical_if: "en0".into(),
            allow_networks: vec!["192.168.0.0/16".into()],
            direct_table: true,
            strict_dns: true,
            block_direct: true,
            ..network_guard::Inputs::default()
        };
        assert_eq!(guard.apply(&holder, false, &base_blocked), None);

        // Concurrent allowlist removal (removing 192.168.0.0/16) is mid-pfctl-load;
        // snapshot still has 192.168.0.0/16.
        std::fs::write(&arm, "").unwrap();
        let g1 = Arc::clone(&guard);
        let t1 = std::thread::spawn(move || g1.update_held_allow_networks(&[]));
        wait_file(&started);

        let g_rel = release.clone();
        let unblocker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let _ = std::fs::write(&g_rel, "");
        });
        {
            let mut c = engine.shared.core.lock().unwrap();
            c.last_pf = Some(("utun5".into(), vec!["192.0.2.1".into()]));
            assert!(engine.shared.rearm_direct_after_sync(&mut c));
        }
        let _ = t1.join();
        let _ = unblocker.join();
        let (_, final_inputs) = guard.held_locked().unwrap();
        assert!(!final_inputs.block_direct, "direct table should be rearmed");
        assert!(final_inputs.allow_networks.is_empty(),
            "rearm_direct_after_sync must not overwrite concurrent allow_networks removal with stale snapshot: {:?}",
            final_inputs.allow_networks);
        engine.stop(false, false);
        guard.release(None, network_guard::reason::USER);
    }

    #[test]
    fn rearm_direct_after_sync_mid_suspend_does_not_stay_blocked() {
        let dir = tempfile::tempdir().unwrap();
        let (pfctl, arm, started, release) = write_gated_pfctl_stub(dir.path());
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.path().to_owned(),
            boot: Some("B1".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();
        let engine = test_engine_with_guard(dir.path(), Arc::clone(&guard), true, None);
        let holder = engine.shared.holder.clone();
        let open = network_guard::Inputs {
            tunnel_if: "utun5".into(),
            gateway_ips: vec!["192.0.2.1".into()],
            physical_if: "en0".into(),
            allow_networks: vec![],
            direct_table: true,
            strict_dns: true,
            block_direct: false,
            ..network_guard::Inputs::default()
        };
        assert_eq!(guard.apply(&holder, false, &open), None);

        // Concurrent suspend (block_direct = true) is mid-pfctl-load; snapshot
        // still shows block_direct = false.
        let mut suspending = open.clone();
        suspending.block_direct = true;
        std::fs::write(&arm, "").unwrap();
        let g1 = Arc::clone(&guard);
        let h1 = holder.clone();
        let t1 = std::thread::spawn(move || g1.apply(&h1, false, &suspending));
        wait_file(&started);

        let g_rel = release.clone();
        let unblocker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let _ = std::fs::write(&g_rel, "");
        });
        {
            let mut c = engine.shared.core.lock().unwrap();
            c.last_pf = Some(("utun5".into(), vec!["192.0.2.1".into()]));
            assert!(engine.shared.rearm_direct_after_sync(&mut c));
        }
        let _ = t1.join().unwrap();
        let _ = unblocker.join();
        let (_, final_inputs) = guard.held_locked().unwrap();
        assert!(!final_inputs.block_direct, "rearm_direct_after_sync must reopen <ac_direct> even when suspend was mid-load");
        engine.stop(false, false);
        guard.release(None, network_guard::reason::USER);
    }

    #[test]
    fn drop_protection_off_mid_queued_loads_never_ghost_reloads_and_rapid_toggles_converge() {
        // Regression (§144.4): while an engine is in a slow pfctl load with another
        // AllowNetworks event already queued, disabling drop protection must not
        // allow the queued event to ghost-reload PF, must not set pf_error, and
        // rapid on->off->on / off->on->off toggles must converge to the final choice.
        let dir = tempfile::tempdir().unwrap();
        let (pfctl, arm, started, release) = write_gated_pfctl_stub(dir.path());
        let log = dir.path().join("pfctl.log");
        let existing = std::fs::read_to_string(&pfctl).unwrap();
        let logged = existing.replacen("#!/bin/sh\n", &format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n", log.display()), 1);
        std::fs::write(&pfctl, logged).unwrap();
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.path().to_owned(),
            boot: Some("B1".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.owner_attached();
        let engine = test_engine_with_guard(dir.path(), Arc::clone(&guard), true, None);
        {
            let mut c = engine.shared.core.lock().unwrap();
            c.last_pf = Some(("utun5".into(), vec!["192.0.2.1".into()]));
            engine.shared.load_pf(&mut c, Some("utun5".into()), vec!["192.0.2.1".into()], false);
        }
        assert!(guard.is_holding_locked());

        // Arm slow pfctl on AllowNetworks(1), queue AllowNetworks(2) right behind it.
        std::fs::write(&arm, "").unwrap();
        engine.update_allow_networks(vec!["192.168.10.0/24".into()]);
        engine.update_allow_networks(vec!["192.168.20.0/24".into()]);
        wait_file(&started);

        // Release the slow stub shortly after disable_drop_protection_and_release begins waiting.
        let g_rel = release.clone();
        let unblocker = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            let _ = std::fs::write(&g_rel, "");
        });
        assert!(!guard.disable_drop_protection_and_release(network_guard::reason::USER));
        engine.update_drop_protection(false);
        let _ = unblocker.join();
        let (done, rx) = mpsc::channel();
        engine.send(Event::Barrier(done));
        rx.recv_timeout(Duration::from_secs(5)).unwrap();

        assert!(!guard.is_holding_locked(), "PF must stay released after queued AllowNetworks drained");
        assert!(!dir.path().join("guard.json").exists(), "guard.json must not be recreated by ghost reload");
        assert!(engine.info().pf_error.is_none(), "suppressed load must not surface pf_error");
        let lines: Vec<String> = std::fs::read_to_string(&log).unwrap().lines().map(str::to_owned).collect();
        let first_flush = lines.iter().position(|l| l.contains("-F rules")).expect("drop-off flushed PF");
        let ghost_loads: Vec<_> = lines[first_flush + 1..].iter().filter(|l| l.contains("-f -") || *l == "-E").collect();
        assert!(ghost_loads.is_empty(), "no ghost PF load after drop-off flush: {ghost_loads:?}");

        // Rapid off -> on -> off while busy: final state must be off with no hold.
        guard.enable_drop_protection();
        engine.update_drop_protection(true);
        assert!(!guard.disable_drop_protection_and_release(network_guard::reason::USER));
        engine.update_drop_protection(false);
        let (done, rx) = mpsc::channel();
        engine.send(Event::Barrier(done));
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!guard.is_holding_locked(), "off->on->off must end with PF released");
        assert!(engine.info().pf_error.is_none());

        // Rapid on -> off -> on: final state must hold PF again even if intermediate off was skipped.
        guard.enable_drop_protection();
        engine.update_drop_protection(true);
        let (done, rx) = mpsc::channel();
        engine.send(Event::Barrier(done));
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(guard.is_holding_locked(), "initial on must hold PF");

        assert!(!guard.disable_drop_protection_and_release(network_guard::reason::USER));
        engine.update_drop_protection(false);
        guard.enable_drop_protection();
        engine.update_drop_protection(true);
        let (done, rx) = mpsc::channel();
        engine.send(Event::Barrier(done));
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(guard.is_holding_locked(), "on->off->on must re-establish PF hold");
        assert!(engine.info().pf_error.is_none());

        engine.stop(false, false);
        let (done, rx) = mpsc::channel();
        engine.send(Event::Barrier(done));
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        guard.release(None, network_guard::reason::USER);
    }
