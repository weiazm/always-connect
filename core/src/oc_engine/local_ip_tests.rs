use super::*;
use crate::route_owner::local_addr::RouteRefreshBudget;
use crate::state_machine::SessionStatus;
use std::net::Ipv4Addr;

const ROUTER: &str = "192.168.127.1";
const IP_A: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 2);
const IP_B: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 10);
const IP_C: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 11);
const IP_D: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 12);

fn make_engine(
    dir: &Path,
    path_slot: Arc<Mutex<Option<(String, String)>>>,
    ip_slot: Arc<Mutex<Option<Ipv4Addr>>>,
    reports: Arc<Mutex<Vec<(i32, String)>>>,
    drop_protection: bool,
) -> (Engine, Arc<Guard>) {
    let guard = Arc::new(Guard::new(network_guard::Settings {
        support_dir: dir.to_path_buf(),
        boot: Some("B1".into()),
        grace: Duration::from_secs(120),
        pfctl: None,
    }));
    let p_hook = Arc::clone(&path_slot);
    let r_hook = Arc::clone(&reports);
    let engine = Engine::new(
        Config {
            no_routes: true,
            test_active: true,
            support_dir: dir.to_string_lossy().into(),
            boot_session: "B1".into(),
            script_path: "/usr/bin/true".into(),
            physical_if: "en0".into(),
            drop_protection,
            direct_domains: Some(vec![]),
            ..Config::default()
        },
        Hooks {
            state: Box::new(move |code, detail| r_hook.lock().unwrap().push((code, detail.to_owned()))),
            terminal: Box::new(|_| {}),
            network_available: Box::new(|| true),
            physical_network: Box::new(move |_| p_hook.lock().unwrap().clone()),
            local_dns: Box::new(|_| vec!["192.0.2.53".into()]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        },
        guard.clone(),
    );
    let i_hook = Arc::clone(&ip_slot);
    *engine.shared.local_ip_hook.lock().unwrap() = Some(Arc::new(move |_| *i_hook.lock().unwrap()));
    (engine, guard)
}

#[test]
fn engine_same_network_ip_change_matrix_across_states_offline_return_and_triple_changes() {
    // Covers: login prep, awaiting phone approval, connected (drop-protection ON & OFF),
    // reconnecting, offline -> return with new IP, 3 consecutive IP changes, flap throttling.
    let dir = tempfile::tempdir().unwrap();
    let path_slot = Arc::new(Mutex::new(Some((ROUTER.to_string(), "en0".to_string()))));
    let ip_slot = Arc::new(Mutex::new(Some(IP_A)));
    let reports = Arc::new(Mutex::new(Vec::<(i32, String)>::new()));
    let (engine, _guard) = make_engine(dir.path(), path_slot.clone(), ip_slot.clone(), reports.clone(), true);

    // 1. Login prep (before hook_fired): IP_A -> IP_B refreshes physical_local_ip.
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.physical_gateway = Some(ROUTER.into());
        c.physical_local_ip = Some(IP_A);
        c.hook_fired = false;
        *ip_slot.lock().unwrap() = Some(IP_B);
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.physical_local_ip, Some(IP_B), "login-prep must adopt new local IP");
    }

    // 2. Awaiting phone approval: IP_B -> IP_C refreshes physical_local_ip without losing state.
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.addr_refresh_budget = RouteRefreshBudget::default();
        c.driver = SessionDriver::new(42);
        c.driver.state = SessionStatus::AwaitingApproval;
        assert_eq!(c.driver.state, SessionStatus::AwaitingApproval);
        c.hook_fired = false;
        *ip_slot.lock().unwrap() = Some(IP_C);
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.physical_local_ip, Some(IP_C), "awaiting-approval must follow IP change");
        assert_eq!(c.driver.state, SessionStatus::AwaitingApproval);
    }

    // 3. Connected + drop protection ON -> 3 consecutive IP changes (IP_C -> IP_D -> IP_A -> IP_B),
    //    then 4th allowed, 5th throttled within 60s.
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.addr_refresh_budget = RouteRefreshBudget::default();
        c.hook_fired = true;
        c.tunnel_retrying = false;
        c.config.drop_protection = true;
        for next_ip in [IP_D, IP_A, IP_B, IP_C] {
            *ip_slot.lock().unwrap() = Some(next_ip);
            engine.shared.refresh_network(&mut c);
            assert_eq!(c.physical_local_ip, Some(next_ip), "connected+dp-on must follow {next_ip}");
        }
        // 5th rapid change in 60s is throttled without crashing or route storm.
        *ip_slot.lock().unwrap() = Some(IP_D);
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.physical_local_ip, Some(IP_C), "5th rapid change in 60s must be throttled");
        assert!(c.routes_need_repoint, "throttled change keeps repoint pending for recovery");
    }

    // 4. Connected + drop protection OFF, Reconnecting, and Offline -> back with new IP.
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.addr_refresh_budget = RouteRefreshBudget::default();
        c.config.drop_protection = false;
        c.physical_local_ip = Some(IP_A);
        *ip_slot.lock().unwrap() = Some(IP_B);
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.physical_local_ip, Some(IP_B), "connected+dp-off must follow IP change");

        // Reconnecting state
        c.tunnel_retrying = true;
        *ip_slot.lock().unwrap() = Some(IP_C);
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.physical_local_ip, Some(IP_C), "reconnecting must follow IP change");

        // Offline -> return with new IP (IP_D) on same router/interface.
        *path_slot.lock().unwrap() = None;
        *ip_slot.lock().unwrap() = None;
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.physical_gateway, None);
        assert_eq!(c.physical_local_ip, None);

        *path_slot.lock().unwrap() = Some((ROUTER.into(), "en0".into()));
        *ip_slot.lock().unwrap() = Some(IP_D);
        engine.shared.refresh_network(&mut c);
        assert_eq!(c.physical_gateway.as_deref(), Some(ROUTER));
        assert_eq!(c.physical_local_ip, Some(IP_D), "offline return with new IP must refresh");
    }

    // 5. Unfixable critical route hits retry cap (3) and surfaces clear user-facing message.
    {
        let mut c = engine.shared.core.lock().unwrap();
        c.config.no_routes = false;
        c.config.test_active = false;
        c.config.login_gateways = vec!["192.168.127.254".into()];
        c.physical_gateway = Some(ROUTER.into());
        c.physical_local_ip = Some(IP_B);
        c.stale_route_failures = 0;
        engine.shared.routes.test_local_ip_hook(Box::new(|_| Some(IP_B)));
        engine.shared.routes.test_ifa_health_hook(Box::new(|_, _, _| {
            crate::route_owner::local_addr::RouteIfaHealth::StaleIfa { observed: IP_A }
        }));
        engine.shared.routes.test_commands(
            Box::new(|_| 1),
            crate::network_check::Output {
                ok: true,
                text: "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\ndefault            192.168.127.1      UGScIg              en0\n192.168.127.254    192.168.127.1      UGHS                en0\n".into(),
            },
        );
        for _ in 0..3 {
            engine.shared.follow_network(&mut c, ROUTER, "en0", false);
        }
        assert_eq!(c.stale_route_failures, 3);
        assert_eq!(
            c.last_error.as_deref(),
            Some("当前网络路由未能自动修复，可重新连接或点击恢复网络")
        );
    }

    engine.stop(false, false);
}
