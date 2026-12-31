use super::*;
use crate::direct_routes::DirectRoutes;
use crate::network_check::Output;
use crate::proxy_only::{Network as ProxyNetwork, ProxyOnly};
use crate::route_health::{self, Fix, Role};
use crate::route_owner::{Identity, Kernel, Physical, RouteOwner, Session, Tunnel, LEDGER};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const ROUTER: &str = "192.168.127.1";
const GW_IP: &str = "192.168.127.254";
const IP_A: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 2);
const IP_B: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 10);
const IP_C: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 11);

fn sample_table(entries: &[(&str, &str, &str, &str)]) -> String {
    let mut text = String::from("Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n");
    for (dst, gw, flags, netif) in entries {
        text.push_str(&format!("{dst:<18} {gw:<18} {flags:<19} {netif}\n"));
    }
    text
}

struct MockKernel {
    local: Mutex<Option<Ipv4Addr>>,
    /// Simulated kernel `rt_ifa` per destination IPv4.
    ifa: Mutex<HashMap<Ipv4Addr, Ipv4Addr>>,
    /// Whether `route change ... -ifa <ip>` updates `rt_ifa` in place.
    in_place_refreshes_ifa: bool,
    commands: Mutex<Vec<Vec<String>>>,
}

impl MockKernel {
    fn new(initial_local: Ipv4Addr, in_place_refreshes_ifa: bool) -> Self {
        let mut ifa = HashMap::new();
        ifa.insert(GW_IP.parse().unwrap(), initial_local);
        Self {
            local: Mutex::new(Some(initial_local)),
            ifa: Mutex::new(ifa),
            in_place_refreshes_ifa,
            commands: Mutex::new(Vec::new()),
        }
    }

    fn set_local(&self, ip: Ipv4Addr) {
        *self.local.lock().unwrap() = Some(ip);
    }

    fn recorded(&self) -> Vec<Vec<String>> {
        self.commands.lock().unwrap().clone()
    }
}

impl Kernel for MockKernel {
    fn table(&self) -> Option<String> {
        let present = self.ifa.lock().unwrap().contains_key(&GW_IP.parse().unwrap());
        let mut rows = vec![
            ("default", "198.18.200.2", "UGScg", "utun4"),
            ("default", ROUTER, "UGScIg", "en0"),
        ];
        if present {
            rows.push((GW_IP, ROUTER, "UGHS", "en0"));
        }
        Some(sample_table(&rows))
    }

    fn interface_exists(&self, interface: &str) -> bool {
        matches!(interface, "en0" | "utun4")
    }

    fn identities(&self, _tunnel: &Tunnel) -> Identity {
        Identity::Matches
    }

    fn physical(&self, _table: &crate::direct_routes::table::Table<'_>, _preferred: Option<&Physical>) -> Option<Physical> {
        Some(Physical::parse("en0", ROUTER)?.with_local(*self.local.lock().unwrap()))
    }

    fn route(&self, args: &[&str]) -> bool {
        self.commands
            .lock()
            .unwrap()
            .push(args.iter().map(|s| (*s).to_owned()).collect());
        let cur = *self.local.lock().unwrap();
        let gw: Ipv4Addr = GW_IP.parse().unwrap();
        match args {
            ["-n", "delete", "-host", dst] if *dst == GW_IP => {
                self.ifa.lock().unwrap().remove(&gw);
                true
            }
            ["-n", "add", "-host", dst, _, ..] if *dst == GW_IP => {
                if let Some(ip) = cur {
                    self.ifa.lock().unwrap().insert(gw, ip);
                }
                true
            }
            ["-n", "change", "-host", dst, _, ..] if *dst == GW_IP => {
                if self.in_place_refreshes_ifa {
                    if let Some(ip) = cur {
                        self.ifa.lock().unwrap().insert(gw, ip);
                    }
                }
                true
            }
            _ => true,
        }
    }

    fn remove_dns(&self, _tunnel: &str) -> bool {
        true
    }

    fn local_ipv4(&self, _interface: &str, _router: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
        *self.local.lock().unwrap()
    }

    fn route_ifa_health(
        &self,
        dst: Ipv4Addr,
        expected_local: Option<Ipv4Addr>,
        _interface: &str,
    ) -> RouteIfaHealth {
        let Some(&bound) = self.ifa.lock().unwrap().get(&dst) else {
            return RouteIfaHealth::AddrNotAvailable;
        };
        let live = *self.local.lock().unwrap();
        if live.is_some_and(|ip| ip != bound) || expected_local.is_some_and(|ip| ip != bound) {
            RouteIfaHealth::AddrNotAvailable
        } else {
            RouteIfaHealth::Healthy
        }
    }
}

#[test]
fn gateway_refresh_prefers_in_place_and_falls_back_to_delete_add_when_kernel_keeps_stale_ifa() {
    // Case A: kernel honors `route change -ifa <new_ip>` in place -> NO delete!
    let dir_a = tempfile::tempdir().unwrap();
    let kernel_a = MockKernel::new(IP_A, true);
    let owner_a = RouteOwner { dir: dir_a.path(), boot: "B1", kernel: &kernel_a };
    let path_a = Physical::parse("en0", ROUTER).unwrap().with_local(Some(IP_A));
    let mut session_a = Session::new(
        Tunnel { name: "utun4".into(), index: 11, address: Ipv4Addr::new(198, 18, 200, 2) },
        path_a.clone(),
        GW_IP.parse().unwrap(),
        vec![path_a],
    );
    owner_a.save(Some(&session_a)).unwrap();

    kernel_a.set_local(IP_B);
    let path_b = Physical::parse("en0", ROUTER).unwrap().with_local(Some(IP_B));
    owner_a.pin_gateway(&mut session_a, &path_b).unwrap();
    let cmds_a = kernel_a.recorded();
    assert_eq!(cmds_a.len(), 1, "in-place refresh should not delete: {cmds_a:?}");
    assert_eq!(cmds_a[0], vec!["-n", "change", "-host", GW_IP, ROUTER, "-ifa", &IP_B.to_string()]);
    assert_eq!(session_a.physical.as_ref().and_then(|p| p.local), Some(IP_B));

    // Case B: kernel ignores `change -ifa` and retains stale `rt_ifa` -> falls back to delete + add!
    let dir_b = tempfile::tempdir().unwrap();
    let kernel_b = MockKernel::new(IP_A, false);
    let owner_b = RouteOwner { dir: dir_b.path(), boot: "B1", kernel: &kernel_b };
    let path_a2 = Physical::parse("en0", ROUTER).unwrap().with_local(Some(IP_A));
    let mut session_b = Session::new(
        Tunnel { name: "utun4".into(), index: 11, address: Ipv4Addr::new(198, 18, 200, 2) },
        path_a2.clone(),
        GW_IP.parse().unwrap(),
        vec![path_a2],
    );
    owner_b.save(Some(&session_b)).unwrap();

    kernel_b.set_local(IP_B);
    owner_b.pin_gateway(&mut session_b, &path_b).unwrap();
    let cmds_b = kernel_b.recorded();
    assert_eq!(cmds_b.len(), 3, "fallback must try change then delete+add: {cmds_b:?}");
    assert_eq!(cmds_b[0][1], "change");
    assert_eq!(cmds_b[1], vec!["-n", "delete", "-host", GW_IP]);
    assert_eq!(cmds_b[2], vec!["-n", "add", "-host", GW_IP, ROUTER, "-ifa", &IP_B.to_string()]);
}

#[test]
fn legacy_ledger_without_local_ip_reconciles_once_without_error_and_kernel_stale_triggers_even_same_ip() {
    let dir = tempfile::tempdir().unwrap();
    // Write a pre-§149 legacy route-ledger without `local` field.
    let legacy = format!(
        "boot B1\ntunnel {{\"tunnel\":{{\"name\":\"utun4\",\"index\":11,\"address\":\"198.18.200.2\"}},\"physical\":{{\"interface\":\"en0\",\"router\":\"{ROUTER}\"}},\"gateway\":\"{GW_IP}\",\"gateway_owners\":[{{\"interface\":\"en0\",\"router\":\"{ROUTER}\"}}],\"dns_tunnels\":[\"utun4\"]}}\n"
    );
    std::fs::write(dir.path().join(LEDGER), legacy).unwrap();

    let kernel = MockKernel::new(IP_A, true);
    let owner = RouteOwner { dir: dir.path(), boot: "B1", kernel: &kernel };
    let mut session = owner.saved().unwrap().expect("legacy ledger parses without error");
    assert_eq!(session.physical.as_ref().and_then(|p| p.local), None);

    let path_a = Physical::parse("en0", ROUTER).unwrap().with_local(Some(IP_A));
    owner.pin_gateway(&mut session, &path_a).unwrap();
    assert_eq!(kernel.recorded().len(), 1, "legacy ledger without local must reconcile once");
    assert_eq!(session.physical.as_ref().and_then(|p| p.local), Some(IP_A));

    // Second call with matching identity and healthy kernel is a no-op.
    owner.pin_gateway(&mut session, &path_a).unwrap();
    assert_eq!(kernel.recorded().len(), 1, "healthy matching identity must not rewrite");

    // Same local IP in ledger, but kernel rt_ifa went stale (simulated via old bound IP):
    // must still detect from kernel truth and refresh!
    kernel.ifa.lock().unwrap().insert(GW_IP.parse().unwrap(), IP_C);
    owner.pin_gateway(&mut session, &path_a).unwrap();
    assert_eq!(kernel.recorded().len(), 2, "kernel-detected stale rt_ifa must refresh even if ledger IP matches");
}

#[test]
fn direct_routes_rebuild_split_proxy_dns_and_legacy_entries_on_same_network_ip_change() {
    let dir = tempfile::tempdir().unwrap();
    let journal = dir.path().join("direct-routes");
    let routes = DirectRoutes::new(journal.clone(), "B1".into(), false);
    let cur_local = Arc::new(Mutex::new(IP_A));
    let bound_ifa = Arc::new(Mutex::new(HashMap::<Ipv4Addr, Ipv4Addr>::new()));
    let cmds = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));

    let entries = vec![
        "203.0.113.10".to_string(),     // split direct host
        "198.51.100.0/24".to_string(),  // direct network
        "203.0.113.20".to_string(),     // proxy server host
        "192.0.2.53".to_string(),       // local DNS host
    ];

    let cur_l = Arc::clone(&cur_local);
    routes.test_local_ip_hook(Box::new(move |_| Some(*cur_l.lock().unwrap())));
    let b_h = Arc::clone(&bound_ifa);
    let l_h = Arc::clone(&cur_local);
    routes.test_ifa_health_hook(Box::new(move |ip, expected, _| {
        let live = *l_h.lock().unwrap();
        match b_h.lock().unwrap().get(&ip).copied() {
            Some(bound) if bound == live && expected.is_none_or(|e| e == bound) => RouteIfaHealth::Healthy,
            _ => RouteIfaHealth::AddrNotAvailable,
        }
    }));

    let cmds_w = Arc::clone(&cmds);
    let b_w = Arc::clone(&bound_ifa);
    let l_w = Arc::clone(&cur_local);
    let run = Box::new(move |args: &[&str]| -> i32 {
        cmds_w.lock().unwrap().push(args.iter().map(|s| (*s).to_owned()).collect());
        let live = *l_w.lock().unwrap();
        // Simulate XNU where `change` does NOT update rt_ifa, forcing delete+add fallback.
        if let ["-n", "add", _, dst, ..] = args {
            if let Some(ip) = probe_target_ip(dst) {
                b_w.lock().unwrap().insert(ip, live);
            }
        } else if let ["-n", "delete", _, dst] = args {
            if let Some(ip) = probe_target_ip(dst) {
                b_w.lock().unwrap().remove(&ip);
            }
        }
        0
    });
    let entries_t = entries.clone();
    let b_t = Arc::clone(&bound_ifa);
    let read = Box::new(move || -> Output {
        let map = b_t.lock().unwrap();
        let mut rows: Vec<(String, String, String, String)> = vec![
            ("default".into(), ROUTER.into(), "UGScIg".into(), "en0".into()),
        ];
        for e in &entries_t {
            if probe_target_ip(e).is_some_and(|ip| map.contains_key(&ip)) {
                let flags = if e.contains('/') { "UGSc" } else { "UGHS" };
                rows.push((e.clone(), ROUTER.into(), flags.into(), "en0".into()));
            }
        }
        let borrowed: Vec<_> = rows.iter().map(|(a, b, c, d)| (a.as_str(), b.as_str(), c.as_str(), d.as_str())).collect();
        Output { ok: true, text: sample_table(&borrowed) }
    });
    routes.test_route_table(run, read);
    routes.test_attached_networks(vec![(u32::from(Ipv4Addr::new(192, 168, 127, 0)), u32::from(Ipv4Addr::new(192, 168, 127, 255)))]);

    assert!(routes.add_via(&entries, ROUTER, Some("en0")));
    assert!(routes.drift(ROUTER, "en0").unwrap().is_empty(), "all 4 routes healthy at IP_A");

    // Same network DHCP IP change: IP_A -> IP_B.
    *cur_local.lock().unwrap() = IP_B;
    let stale = routes.drift(ROUTER, "en0").unwrap();
    assert_eq!(stale.len(), 4, "all 4 routes (split/net/proxy/dns) must be flagged stale: {stale:?}");
    assert!(routes.repoint_via(ROUTER, Some("en0")));
    assert!(routes.drift(ROUTER, "en0").unwrap().is_empty(), "all 4 routes healthy at IP_B after fallback delete+add");
    for e in &entries {
        let ip = probe_target_ip(e).unwrap();
        assert_eq!(bound_ifa.lock().unwrap().get(&ip), Some(&IP_B));
    }

    // Legacy 2-column row format still parses without error.
    assert_eq!(DirectRoutes::row("203.0.113.10 192.168.127.1"), Some(("active", "203.0.113.10", "192.168.127.1")));
    assert_eq!(DirectRoutes::row("203.0.113.10 192.168.127.1 en0 192.168.127.10"), Some(("active", "203.0.113.10", "192.168.127.1")));
}

#[test]
fn path_check_reports_stale_source_instead_of_false_ok_on_eaddrnotavail() {
    let table_text = sample_table(&[
        ("default", "198.18.200.2", "UGScg", "utun4"),
        ("default", ROUTER, "UGScIg", "en0"),
        (GW_IP, ROUTER, "UGHS", "en0"),
        ("192.0.2.53", ROUTER, "UGHS", "en0"),
    ]);
    let table = crate::direct_routes::table::Table::parse(&table_text).unwrap();
    let attached = vec![(u32::from(Ipv4Addr::new(192, 168, 127, 0)), u32::from(Ipv4Addr::new(192, 168, 127, 255)))];
    let gw: Ipv4Addr = GW_IP.parse().unwrap();
    let dns: Ipv4Addr = "192.0.2.53".parse().unwrap();
    let check = route_health::plan_with_health(
        &table,
        &[(Role::Gateway, gw), (Role::Dns, dns)],
        &attached,
        Some(ROUTER),
        &|p| p == "192.0.2.53",
        false,
        &|ip| ip == gw || ip == dns,
    );
    assert!(check.has_unhealthy_critical);
    assert!(check.summary.contains("VPN 网关 0 通、1 条源地址失效"), "got: {}", check.summary);
    assert!(check.summary.contains("本地 DNS 0 通、1 条源地址失效"), "got: {}", check.summary);
    assert!(
        check.fixes.iter().any(|f| matches!(f, Fix::Refresh(gw) if gw.prefix() == GW_IP && gw.router() == ROUTER)),
        "expected Fix::Refresh for owned VPN gateway host, got: {:?}",
        check.fixes
    );
    assert!(check.fixes.contains(&Fix::Ours("192.0.2.53".into())));
}

#[test]
fn refresh_budget_allows_triple_ip_change_and_throttles_sustained_flapping() {
    let mut budget = RouteRefreshBudget::new(4, Duration::from_secs(60));
    let t0 = Instant::now();
    // Consecutive triple IP change (plus 1 margin) all pass immediately.
    for i in 0..4 {
        assert!(budget.try_acquire(t0 + Duration::from_secs(i)), "change {i} allowed");
    }
    // Rapid flapping beyond limit is throttled.
    for i in 4..10 {
        assert!(!budget.try_acquire(t0 + Duration::from_secs(i)), "flap {i} throttled");
    }
    assert_eq!(budget.throttled_count(), 6);
    assert!(budget.cooldown(t0 + Duration::from_secs(10)).is_some());
    // After window slides past, budget opens again.
    assert!(budget.try_acquire(t0 + Duration::from_secs(61)));
}

#[test]
fn proxy_only_same_network_ip_change_refreshes_and_throttles_flapping() {
    let dir = tempfile::tempdir().unwrap();
    let net = |ip: &str| ProxyNetwork {
        interface: Some("en0".into()),
        gateway: Some(ROUTER.into()),
        dns: vec!["192.0.2.53".into()],
        default_interface: Some("en0".into()),
        local_ip: Some(ip.into()),
    };
    let mut session = ProxyOnly::start(
        vec!["proxy:0 socks5 203.0.113.20 1080".into(), "via:0:proxied.example".into()],
        net("192.168.127.2"),
        dir.path(),
        "B1".into(),
        0,
        true,
    )
    .expect("starts proxy-only");

    // 3 consecutive same-network IP changes all accepted and update network state.
    for ip in ["192.168.127.10", "192.168.127.11", "192.168.127.12"] {
        session.update_network(net(ip));
        let st: serde_json::Value = serde_json::from_str(&session.status_json()).unwrap();
        assert_eq!(st["proxyOnly"], true);
    }
    // 4th succeeds; 5th+ within 60s are throttled and saved in pending_ip_refresh.
    let t0 = Instant::now();
    let _ = session.update_network_at(net("192.168.127.13"), t0);
    let mut deferred = None;
    for i in 14..20 {
        deferred = session.update_network_at(net(&format!("192.168.127.{i}")), t0 + Duration::from_secs(1));
    }
    assert!(deferred.is_some(), "5th+ change must return cooldown duration for deferred retry");
    // Before cooldown elapses, re-applying the latest IP stays throttled.
    assert!(session.update_network_at(net("192.168.127.19"), t0 + Duration::from_secs(5)).is_some());
    // After cooldown expires, re-applying the latest IP (.19) succeeds cleanly.
    assert!(session.update_network_at(net("192.168.127.19"), t0 + Duration::from_secs(62)).is_none());
    assert_eq!(session.network_for_test().local_ip.as_deref(), Some("192.168.127.19"));
    let st: serde_json::Value = serde_json::from_str(&session.status_json()).unwrap();
    assert_eq!(st["proxyOnly"], true);
    session.stop();
}

#[test]
fn select_ipv4_prefers_router_subnet_and_alias_on_same_card_is_healthy() {
    let router: Ipv4Addr = "192.168.127.1".parse().unwrap();
    let mask24 = u32::from(Ipv4Addr::new(255, 255, 255, 0));
    let mask16 = u32::from(Ipv4Addr::new(255, 255, 0, 0));
    let other_net: Ipv4Addr = "10.0.0.5".parse().unwrap();
    let alias_a: Ipv4Addr = "192.168.127.20".parse().unwrap();
    let alias_b: Ipv4Addr = "192.168.127.10".parse().unwrap();
    // Order-independent: always picks subnet-matched lowest IP (192.168.127.10), not 10.0.0.5.
    assert_eq!(
        select_ipv4_for_router(&[(other_net, mask16), (alias_a, mask24), (alias_b, mask24)], Some(router)),
        Some(alias_b)
    );
    assert_eq!(
        select_ipv4_for_router(&[(alias_b, mask24), (other_net, mask16), (alias_a, mask24)], Some(router)),
        Some(alias_b)
    );
    // Any live address on the same interface is healthy in snapshot check (no spurious refresh).
    let mut snap = RouteIfaSnapshot::new();
    snap.insert(("203.0.113.10".parse().unwrap(), 32), (Some("en0".into()), alias_a));
    snap.insert(("203.0.113.11".parse().unwrap(), 32), (Some("en0".into()), "192.168.127.99".parse().unwrap()));
    let live = vec![other_net, alias_b, alias_a];
    assert_eq!(check_entry_from_snapshot("203.0.113.10", "en0", &live, &snap), RouteIfaHealth::Healthy);
    assert!(check_entry_from_snapshot("203.0.113.11", "en0", &live, &snap).needs_refresh());
}

#[test]
fn pin_gateway_ignores_offline_unreachable_and_throttles_refresh_storm() {
    struct OfflineOrThrottledKernel {
        health: Mutex<RouteIfaHealth>,
        allow_refresh: Mutex<bool>,
        commands: Mutex<Vec<Vec<String>>>,
    }
    impl Kernel for OfflineOrThrottledKernel {
        fn table(&self) -> Option<String> {
            Some(sample_table(&[
                ("default", ROUTER, "UGScIg", "en0"),
                (GW_IP, ROUTER, "UGHS", "en0"),
            ]))
        }
        fn interface_exists(&self, _: &str) -> bool { true }
        fn identities(&self, _: &Tunnel) -> Identity { Identity::Matches }
        fn physical(&self, _: &crate::direct_routes::table::Table<'_>, _: Option<&Physical>) -> Option<Physical> {
            Some(Physical::parse("en0", ROUTER)?.with_local(Some(IP_A)))
        }
        fn route(&self, args: &[&str]) -> bool {
            self.commands.lock().unwrap().push(args.iter().map(|s| (*s).to_owned()).collect());
            true
        }
        fn remove_dns(&self, _: &str) -> bool { true }
        fn local_ipv4(&self, _: &str, _: Option<Ipv4Addr>) -> Option<Ipv4Addr> { Some(IP_A) }
        fn allow_refresh(&self) -> bool { *self.allow_refresh.lock().unwrap() }
        fn route_ifa_health(&self, _: Ipv4Addr, _: Option<Ipv4Addr>, _: &str) -> RouteIfaHealth {
            *self.health.lock().unwrap()
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let kernel = OfflineOrThrottledKernel {
        health: Mutex::new(RouteIfaHealth::Unreachable(libc::ENETUNREACH)),
        allow_refresh: Mutex::new(true),
        commands: Mutex::new(Vec::new()),
    };
    let owner = RouteOwner { dir: dir.path(), boot: "B1", kernel: &kernel };
    let path_a = Physical::parse("en0", ROUTER).unwrap().with_local(Some(IP_A));
    let mut session = Session {
        tunnel: Some(Tunnel { name: "utun4".into(), index: 4, address: "198.18.200.2".parse().unwrap() }),
        physical: Some(path_a.clone()),
        gateway: Some(GW_IP.parse().unwrap()),
        gateway_owners: vec![path_a.clone()],
        dns_tunnels: vec![],
    };
    // 1. Offline ENETUNREACH must NOT trigger any route rewrite.
    owner.pin_gateway(&mut session, &path_a).expect("retains on offline unreachable");
    assert!(kernel.commands.lock().unwrap().is_empty(), "offline Unreachable must never rewrite routes");

    // 2. StaleIfa while throttled must NOT issue route mutations either.
    *kernel.health.lock().unwrap() = RouteIfaHealth::StaleIfa { observed: IP_B };
    *kernel.allow_refresh.lock().unwrap() = false;
    owner.pin_gateway(&mut session, &path_a).expect("throttled refresh returns Ok without thrashing");
    assert!(kernel.commands.lock().unwrap().is_empty(), "throttled refresh must not mutate kernel routes");
}

#[test]
fn check_paths_rechecks_after_partial_repair_and_reports_unhealthy_when_other_critical_stays_stale() {
    let dir = tempfile::tempdir().unwrap();
    let direct = DirectRoutes::new(dir.path().join(LEDGER), "B1".into(), false);
    let gw: Ipv4Addr = GW_IP.parse().unwrap();
    let dns: Ipv4Addr = "192.0.2.53".parse().unwrap();
    let gw_fixed = Arc::new(Mutex::new(false));
    let gw_f_w = Arc::clone(&gw_fixed);
    direct.test_local_ip_hook(Box::new(|_| Some(IP_B)));
    // Gateway gets fixed, but local DNS stays stale even after repair.
    let gw_f_h = Arc::clone(&gw_fixed);
    direct.test_ifa_health_hook(Box::new(move |ip, _, _| {
        if ip == gw && *gw_f_h.lock().unwrap() {
            RouteIfaHealth::Healthy
        } else {
            RouteIfaHealth::StaleIfa { observed: IP_A }
        }
    }));
    direct.test_route_table(
        Box::new(move |args| {
            if args.contains(&GW_IP) { *gw_f_w.lock().unwrap() = true; }
            0
        }),
        Box::new(|| Output {
            ok: true,
            text: sample_table(&[
                ("default", "198.18.200.2", "UGScg", "utun4"),
                ("default", ROUTER, "UGScIg", "en0"),
                (GW_IP, ROUTER, "UGHS", "en0"),
                ("192.0.2.53", ROUTER, "UGHS", "en0"),
            ]),
        }),
    );
    direct.test_attached_networks(vec![(
        u32::from(Ipv4Addr::new(192, 168, 127, 0)),
        u32::from(Ipv4Addr::new(192, 168, 127, 255)),
    )]);

    let outcome = crate::route_owner::check_paths(
        &direct,
        dir.path(),
        "B1",
        &[(Role::Gateway, gw), (Role::Dns, dns)],
        Some(ROUTER),
        "en0",
        "换网",
        false,
    );
    assert!(outcome.repaired >= 1, "gateway was repaired");
    assert!(!outcome.healthy, "must recheck and stay unhealthy while DNS is still stale");
}

#[test]
fn benchmark_1000_direct_routes_snapshot_check_is_fast() {
    let live = vec![IP_B];
    let mut snapshot = RouteIfaSnapshot::with_capacity(1024);
    let mut entries = Vec::with_capacity(1000);
    for i in 0u32..1000 {
        let ip = Ipv4Addr::new(198, 51, ((i >> 8) & 0xff) as u8, (i & 0xff) as u8);
        let ifa = if i % 10 == 0 { IP_A } else { IP_B };
        snapshot.insert((ip, 32), (Some("en0".into()), ifa));
        entries.push(ip.to_string());
    }
    let started = Instant::now();
    let stale: usize = entries
        .iter()
        .filter(|e| check_entry_from_snapshot(e, "en0", &live, &snapshot).needs_refresh())
        .count();
    let elapsed = started.elapsed();
    // Also exercise real NET_RT_DUMP on macOS to verify single-syscall overhead.
    let dump_started = Instant::now();
    let real_dump = dump_route_ifas();
    let dump_elapsed = dump_started.elapsed();
    eprintln!(
        "1000-route snapshot check: {:?} (stale={stale}), real NET_RT_DUMP: {:?} (rows={})",
        elapsed,
        dump_elapsed,
        real_dump.as_ref().map_or(0, HashMap::len)
    );
    assert_eq!(stale, 100);
    assert!(elapsed < Duration::from_millis(50), "1000-route check too slow: {elapsed:?}");
    assert!(dump_elapsed < Duration::from_millis(50), "NET_RT_DUMP too slow: {dump_elapsed:?}");
}

#[test]
fn check_paths_never_mutates_system_default_on_stale_ifa_and_passes_ifa_on_dead_default() {
    // Part A: system default route with stale_ifa must NOT be modified or deleted.
    let dir_a = tempfile::tempdir().unwrap();
    let direct_a = DirectRoutes::new(dir_a.path().join(LEDGER), "B1".into(), false);
    let cmds_a = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let cmds_a_w = Arc::clone(&cmds_a);
    let dns: Ipv4Addr = "192.0.2.53".parse().unwrap();
    direct_a.test_local_ip_hook(Box::new(|_| Some(IP_B)));
    direct_a.test_ifa_health_hook(Box::new(|_, _, _| RouteIfaHealth::AddrNotAvailable));
    direct_a.test_route_table(
        Box::new(move |args| {
            cmds_a_w.lock().unwrap().push(args.iter().map(|s| (*s).to_owned()).collect());
            0
        }),
        Box::new(|| Output {
            ok: true,
            text: sample_table(&[("default", ROUTER, "UGScg", "en0")]),
        }),
    );
    direct_a.test_attached_networks(vec![(
        u32::from(Ipv4Addr::new(192, 168, 127, 0)),
        u32::from(Ipv4Addr::new(192, 168, 127, 255)),
    )]);
    let outcome_a = crate::route_owner::check_paths(
        &direct_a,
        dir_a.path(),
        "B1",
        &[(Role::Dns, dns)],
        Some(ROUTER),
        "en0",
        "换网",
        false,
    );
    assert!(
        cmds_a.lock().unwrap().is_empty(),
        "stale_ifa on system default route must issue zero mutations: {:?}",
        *cmds_a.lock().unwrap()
    );
    assert!(!outcome_a.healthy);

    // Part B: genuinely dead default (pointing to vanished router 192.0.2.1) gets -ifa <IP_B>.
    let dir_b = tempfile::tempdir().unwrap();
    let direct_b = DirectRoutes::new(dir_b.path().join(LEDGER), "B1".into(), false);
    let cmds_b = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));
    let cmds_b_w = Arc::clone(&cmds_b);
    direct_b.test_local_ip_hook(Box::new(|_| Some(IP_B)));
    direct_b.test_ifa_health_hook(Box::new(|_, _, _| RouteIfaHealth::Healthy));
    direct_b.test_route_table(
        Box::new(move |args| {
            cmds_b_w.lock().unwrap().push(args.iter().map(|s| (*s).to_owned()).collect());
            0
        }),
        Box::new(|| Output {
            ok: true,
            text: sample_table(&[("default", "192.0.2.1", "UGScg", "en0")]),
        }),
    );
    direct_b.test_attached_networks(vec![(
        u32::from(Ipv4Addr::new(192, 168, 127, 0)),
        u32::from(Ipv4Addr::new(192, 168, 127, 255)),
    )]);
    let _ = crate::route_owner::check_paths(
        &direct_b,
        dir_b.path(),
        "B1",
        &[(Role::Dns, dns)],
        Some(ROUTER),
        "en0",
        "换网",
        false,
    );
    let recorded = cmds_b.lock().unwrap().clone();
    assert!(
        recorded.iter().any(|c| c == &vec!["-n", "change", "default", ROUTER, "-ifa", &IP_B.to_string()]),
        "dead default repair must pass -ifa <local_ip>, got: {recorded:?}"
    );
}

#[test]
fn direct_routes_add_via_borrow_conflict_falls_back_to_delete_add_when_change_keeps_stale_ifa() {
    let dir = tempfile::tempdir().unwrap();
    let routes = DirectRoutes::new(dir.path().join("direct-routes"), "B1".into(), false);
    let target = "203.0.113.55".to_string();
    let target_ip: Ipv4Addr = target.parse().unwrap();
    let present = Arc::new(Mutex::new(true));
    let bound_ifa = Arc::new(Mutex::new(IP_A));
    let cmds = Arc::new(Mutex::new(Vec::<Vec<String>>::new()));

    routes.test_local_ip_hook(Box::new(|_| Some(IP_B)));
    let b_h = Arc::clone(&bound_ifa);
    routes.test_ifa_health_hook(Box::new(move |ip, expected, _| {
        if ip == target_ip {
            let bound = *b_h.lock().unwrap();
            if bound == IP_B && expected.is_none_or(|e| e == bound) {
                RouteIfaHealth::Healthy
            } else {
                RouteIfaHealth::StaleIfa { observed: bound }
            }
        } else {
            RouteIfaHealth::Healthy
        }
    }));

    let cmds_w = Arc::clone(&cmds);
    let p_w = Arc::clone(&present);
    let b_w = Arc::clone(&bound_ifa);
    let run = Box::new(move |args: &[&str]| -> i32 {
        cmds_w.lock().unwrap().push(args.iter().map(|s| (*s).to_owned()).collect());
        match args {
            ["-n", "add", "-host", dst, ..] if *dst == "203.0.113.55" => {
                if *p_w.lock().unwrap() {
                    17 // EEXIST -> triggers Conflict::Borrow
                } else {
                    *p_w.lock().unwrap() = true;
                    *b_w.lock().unwrap() = IP_B;
                    0
                }
            }
            // Simulate XNU ignoring `change -ifa`: returns 0 but keeps stale rt_ifa = IP_A!
            ["-n", "change", "-host", dst, ..] if *dst == "203.0.113.55" => 0,
            ["-n", "delete", "-host", dst] if *dst == "203.0.113.55" => {
                *p_w.lock().unwrap() = false;
                0
            }
            _ => 0,
        }
    });
    let p_r = Arc::clone(&present);
    let read = Box::new(move || -> Output {
        let mut rows = vec![("default", ROUTER, "UGScIg", "en0")];
        if *p_r.lock().unwrap() {
            rows.push(("203.0.113.55", ROUTER, "UGHS", "en0"));
        }
        Output { ok: true, text: sample_table(&rows) }
    });
    routes.test_route_table(run, read);
    routes.test_attached_networks(vec![(
        u32::from(Ipv4Addr::new(192, 168, 127, 0)),
        u32::from(Ipv4Addr::new(192, 168, 127, 255)),
    )]);

    assert!(routes.add_via(&[target.clone()], ROUTER, Some("en0")));
    let recorded = cmds.lock().unwrap().clone();
    assert_eq!(
        *bound_ifa.lock().unwrap(),
        IP_B,
        "Borrow conflict must recheck rt_ifa and fall back to delete+add when change keeps stale rt_ifa: {recorded:?}"
    );
    assert!(
        recorded.iter().any(|c| c == &vec!["-n", "delete", "-host", "203.0.113.55"]),
        "expected delete fallback in {recorded:?}"
    );
}

#[test]
fn round2_local_addr_cross_platform_mutants_killed() {
    // 1. entry_prefix (all 10 mutants): host IP, /24 masked, /32, /0, /33 invalid.
    assert_eq!(entry_prefix("198.51.100.77"), Some((Ipv4Addr::new(198, 51, 100, 77), 32)));
    assert_eq!(entry_prefix("198.51.100.77/24"), Some((Ipv4Addr::new(198, 51, 100, 0), 24)));
    assert_eq!(entry_prefix("198.51.100.77/32"), Some((Ipv4Addr::new(198, 51, 100, 77), 32)));
    assert_eq!(entry_prefix("198.51.100.77/0"), Some((Ipv4Addr::new(0, 0, 0, 0), 0)));
    assert_eq!(entry_prefix("198.51.100.77/33"), None);

    // 2. select_ipv4_for_router: ignores mask==0 entry for subnet match; prefers more specific /24 over /16.
    let router = Ipv4Addr::new(192, 168, 127, 1);
    let ip_zero_mask = Ipv4Addr::new(10, 0, 0, 1);
    let ip_16 = Ipv4Addr::new(192, 168, 1, 5);
    let ip_24 = Ipv4Addr::new(192, 168, 127, 50);
    let m16 = u32::from(Ipv4Addr::new(255, 255, 0, 0));
    let m24 = u32::from(Ipv4Addr::new(255, 255, 255, 0));
    assert_eq!(
        select_ipv4_for_router(&[(ip_zero_mask, 0), (ip_16, m16), (ip_24, m24)], Some(router)),
        Some(ip_24),
        "must ignore mask==0 and prefer more specific /24 over /16"
    );
    // Kill `mask != 0 &&` -> `||`: when neither entry matches router's /24, fallback min() must pick the lower IP.
    let unrelated_lo = Ipv4Addr::new(10, 0, 0, 1);
    let unrelated_hi = Ipv4Addr::new(172, 16, 0, 2);
    assert_eq!(
        select_ipv4_for_router(&[(unrelated_lo, 0), (unrelated_hi, m24)], Some(router)),
        Some(unrelated_lo),
        "non-matching /24 entry must not beat lower IP via || mutation"
    );
    assert_eq!(select_ipv4_for_router(&[(ip_24, m24), (ip_16, m16)], Some(router)), Some(ip_24));
    assert_eq!(select_ipv4_for_router(&[], Some(router)), None);

    // 2b. Global try_acquire_gateway_refresh allows initial refreshes then throttles burst.
    let mut allowed = 0usize;
    let mut denied = 0usize;
    for _ in 0..16 {
        if try_acquire_gateway_refresh() {
            allowed += 1;
        } else {
            denied += 1;
        }
    }
    assert!(allowed >= 1 && denied >= 1, "expected both allowed and throttled acquisitions, got {allowed}/{denied}");

    // 2c. Live getifaddrs wrappers (interface_ipv4_entries / interface_ipv4s / interface_ipv4_for_router).
    assert!(interface_ipv4_entries("").is_empty());
    assert!(interface_ipv4s("").is_empty());
    let mut live_sample: Option<(String, Ipv4Addr)> = None;
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } == 0 {
        let mut cur = list;
        while !cur.is_null() {
            let e = unsafe { &*cur };
            cur = e.ifa_next;
            if e.ifa_name.is_null() || e.ifa_addr.is_null() { continue; }
            if unsafe { (*e.ifa_addr).sa_family } as i32 != libc::AF_INET { continue; }
            if (e.ifa_flags & libc::IFF_UP as u32) == 0 { continue; }
            let ip = Ipv4Addr::from(u32::from_be(unsafe {
                (*(e.ifa_addr as *const libc::sockaddr_in)).sin_addr.s_addr
            }));
            if ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() { continue; }
            let name = unsafe { std::ffi::CStr::from_ptr(e.ifa_name) }.to_string_lossy().into_owned();
            live_sample = Some((name, ip));
            break;
        }
        unsafe { libc::freeifaddrs(list) };
    }
    if let Some((iface, ip)) = live_sample {
        let entries = interface_ipv4_entries(&iface);
        assert!(entries.iter().any(|&(addr, mask)| addr == ip && mask != 0), "missing live {iface}/{ip}: {entries:?}");
        assert!(interface_ipv4s(&iface).contains(&ip));
        assert!(interface_ipv4_for_router(&iface, Some(ip)).is_some());
    }

    // 3. RouteRefreshBudget::cooldown: None while under budget, Some(d) when exhausted.
    let mut budget = RouteRefreshBudget::new(2, Duration::from_secs(60));
    let t0 = Instant::now();
    assert_eq!(budget.cooldown(t0), None);
    assert!(budget.try_acquire(t0));
    assert_eq!(budget.cooldown(t0 + Duration::from_secs(1)), None);
    assert!(budget.try_acquire(t0 + Duration::from_secs(2)));
    assert_eq!(budget.cooldown(t0 + Duration::from_secs(10)), Some(Duration::from_secs(50)));

    // 4. interface_ipv4_entries_from: filters empty iface, down, wrong card, loopback/link-local/unspecified, dedups & sorts.
    let raw = vec![
        ("en0".into(), true, Ipv4Addr::new(192, 168, 1, 20), m24),
        ("en0".into(), true, Ipv4Addr::new(192, 168, 1, 10), m24),
        ("en0".into(), true, Ipv4Addr::new(192, 168, 1, 10), m16), // duplicate IP skipped
        ("en0".into(), false, Ipv4Addr::new(192, 168, 1, 30), m24), // down
        ("en1".into(), true, Ipv4Addr::new(192, 168, 1, 40), m24), // other card
        ("en0".into(), true, Ipv4Addr::new(127, 0, 0, 1), m24), // loopback
        ("en0".into(), true, Ipv4Addr::new(169, 254, 1, 2), m16), // link-local
        ("en0".into(), true, Ipv4Addr::new(0, 0, 0, 0), 0), // unspecified
    ];
    assert!(interface_ipv4_entries_from("", &raw).is_empty());
    assert_eq!(
        interface_ipv4_entries_from("en0", &raw),
        vec![
            (Ipv4Addr::new(192, 168, 1, 10), m24),
            (Ipv4Addr::new(192, 168, 1, 20), m24),
        ]
    );
}

fn push_sa_in(buf: &mut Vec<u8>, ip: Ipv4Addr) {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = DARWIN_AF_INET as u8;
    sa[4..8].copy_from_slice(&ip.octets());
    buf.extend_from_slice(&sa);
}

fn push_sa_netmask(buf: &mut Vec<u8>, octets: &[u8]) {
    if octets.is_empty() {
        // BSD len==0 default /0 netmask advances by 4 bytes.
        buf.extend_from_slice(&[0u8; 4]);
        return;
    }
    let len = 4 + octets.len();
    let step = len.max(1).next_multiple_of(4);
    let mut sa = vec![0u8; step];
    sa[0] = len as u8;
    sa[1] = DARWIN_AF_INET as u8;
    sa[4..4 + octets.len()].copy_from_slice(octets);
    buf.extend_from_slice(&sa);
}

fn push_sa_dl(buf: &mut Vec<u8>, name: &[u8]) {
    let len = 8 + name.len();
    let step = len.max(1).next_multiple_of(4);
    let mut sa = vec![0u8; step];
    sa[0] = len as u8;
    sa[1] = DARWIN_AF_LINK as u8;
    sa[5] = name.len() as u8;
    sa[8..8 + name.len()].copy_from_slice(name);
    buf.extend_from_slice(&sa);
}

fn encode_rt_msg(
    flags: i32,
    addrs: i32,
    index: u16,
    rtm_type: u8,
    pid: i32,
    seq: i32,
    errno: i32,
    payload: &[u8],
) -> Vec<u8> {
    let total = DARWIN_RT_MSGHDR_LEN + payload.len();
    let mut hdr: DarwinRtMsghdr = unsafe { std::mem::zeroed() };
    hdr.rtm_msglen = total as u16;
    hdr.rtm_version = DARWIN_RTM_VERSION;
    hdr.rtm_type = rtm_type;
    hdr.rtm_index = index;
    hdr.rtm_flags = flags;
    hdr.rtm_addrs = addrs;
    hdr.rtm_pid = pid;
    hdr.rtm_seq = seq;
    hdr.rtm_errno = errno;
    let mut out = vec![0u8; total];
    unsafe { std::ptr::write_unaligned(out.as_mut_ptr().cast::<DarwinRtMsghdr>(), hdr) };
    out[DARWIN_RT_MSGHDR_LEN..].copy_from_slice(payload);
    out
}

#[test]
fn round2_darwin_rt_parsers_and_rtm_get_mutants_killed() {
    // 1. parse_rt_addrs: full DST + truncated /24 NETMASK + AF_LINK IFP + IFA.
    let mut payload = Vec::new();
    push_sa_in(&mut payload, Ipv4Addr::new(198, 51, 100, 99));
    push_sa_netmask(&mut payload, &[255, 255, 255]); // len=7, padded to 8
    push_sa_dl(&mut payload, b"en0");
    push_sa_in(&mut payload, IP_A);
    let addrs = DARWIN_RTA_DST | DARWIN_RTA_NETMASK | DARWIN_RTA_IFP | DARWIN_RTA_IFA;
    assert_eq!(
        parse_rt_addrs(addrs, &payload),
        (
            Some(Ipv4Addr::new(198, 51, 100, 99)),
            Some(24),
            Some("en0".into()),
            Some(IP_A),
        )
    );

    // Non-contiguous netmask (255.0.255.0) rejected; len==0 netmask -> /0; invalid/empty IFP & 0.0.0.0 IFA rejected.
    let mut bad_mask_payload = Vec::new();
    push_sa_in(&mut bad_mask_payload, Ipv4Addr::new(10, 0, 0, 1));
    push_sa_netmask(&mut bad_mask_payload, &[255, 0, 255, 0]);
    push_sa_dl(&mut bad_mask_payload, b"en-bad!");
    push_sa_in(&mut bad_mask_payload, Ipv4Addr::UNSPECIFIED);
    assert_eq!(
        parse_rt_addrs(addrs, &bad_mask_payload),
        (Some(Ipv4Addr::new(10, 0, 0, 1)), None, None, None)
    );

    let mut default_payload = Vec::new();
    push_sa_in(&mut default_payload, Ipv4Addr::new(0, 0, 0, 0));
    push_sa_netmask(&mut default_payload, &[]);
    push_sa_dl(&mut default_payload, b"");
    push_sa_in(&mut default_payload, IP_B);
    assert_eq!(
        parse_rt_addrs(addrs, &default_payload),
        (Some(Ipv4Addr::new(0, 0, 0, 0)), Some(0), None, Some(IP_B))
    );

    // Wrong address family for DST/IFP/IFA and truncated payload.
    let mut wrong_fam = vec![0u8; 16];
    wrong_fam[0] = 16;
    wrong_fam[1] = DARWIN_AF_LINK as u8; // not AF_INET for DST
    assert_eq!(parse_rt_addrs(DARWIN_RTA_DST, &wrong_fam), (None, None, None, None));
    assert_eq!(parse_rt_addrs(DARWIN_RTA_DST, &[16, 2, 0]), (None, None, None, None));

    // 2. parse_rt_dump_with: skips !RTF_UP and RTF_IFSCOPE (with distinct IPs so mutants inserting them fail!),
    // handles exact msglen == HEADER and exact offset + msglen == buf.len(), masks /24, handles RTF_HOST,
    // handles /0 default, resolves missing RTA_IFP via if_index.
    let mut skipped_down_payload = Vec::new();
    push_sa_in(&mut skipped_down_payload, Ipv4Addr::new(198, 51, 101, 1));
    push_sa_netmask(&mut skipped_down_payload, &[255, 255, 255]);
    push_sa_dl(&mut skipped_down_payload, b"en0");
    push_sa_in(&mut skipped_down_payload, IP_A);

    let mut skipped_scope_payload = Vec::new();
    push_sa_in(&mut skipped_scope_payload, Ipv4Addr::new(198, 51, 102, 1));
    push_sa_netmask(&mut skipped_scope_payload, &[255, 255, 255]);
    push_sa_dl(&mut skipped_scope_payload, b"en0");
    push_sa_in(&mut skipped_scope_payload, IP_A);

    let mut stream = Vec::new();
    // Exact msglen == HEADER (empty payload) must be skipped cleanly, NOT break the loop (kills msglen < HEADER -> <=).
    stream.extend_from_slice(&encode_rt_msg(DARWIN_RTF_UP, 0, 0, DARWIN_RTM_GET, 0, 0, 0, &[]));
    // Skipped: not RTF_UP (distinct IP 198.51.101.0/24).
    stream.extend_from_slice(&encode_rt_msg(0, addrs, 4, DARWIN_RTM_GET, 0, 0, 0, &skipped_down_payload));
    // Skipped: RTF_IFSCOPE (distinct IP 198.51.102.0/24).
    stream.extend_from_slice(&encode_rt_msg(
        DARWIN_RTF_UP | DARWIN_RTF_IFSCOPE,
        addrs,
        4,
        DARWIN_RTM_GET,
        0,
        0,
        0,
        &skipped_scope_payload,
    ));
    // Valid /24 network route with RTA_IFP = en0 (dst 198.51.100.99 masked to .0/24).
    stream.extend_from_slice(&encode_rt_msg(DARWIN_RTF_UP, addrs, 4, DARWIN_RTM_GET, 0, 0, 0, &payload));
    // Duplicate /24 with different IFA must NOT overwrite first (tests or_insert).
    let mut dup_payload = Vec::new();
    push_sa_in(&mut dup_payload, Ipv4Addr::new(198, 51, 100, 1));
    push_sa_netmask(&mut dup_payload, &[255, 255, 255]);
    push_sa_dl(&mut dup_payload, b"en1");
    push_sa_in(&mut dup_payload, IP_C);
    stream.extend_from_slice(&encode_rt_msg(DARWIN_RTF_UP, addrs, 5, DARWIN_RTM_GET, 0, 0, 0, &dup_payload));
    // Valid RTF_HOST route without RTA_IFP -> resolves via index 7 -> "en7".
    let mut host_payload = Vec::new();
    push_sa_in(&mut host_payload, Ipv4Addr::new(203, 0, 113, 5));
    push_sa_in(&mut host_payload, IP_B);
    stream.extend_from_slice(&encode_rt_msg(
        DARWIN_RTF_UP | DARWIN_RTF_HOST,
        DARWIN_RTA_DST | DARWIN_RTA_IFA,
        7,
        DARWIN_RTM_GET,
        0,
        0,
        0,
        &host_payload,
    ));
    // Valid /0 default route AT EXACT END OF BUFFER (offset + msglen == buf.len(), kills > -> >= / ==).
    stream.extend_from_slice(&encode_rt_msg(DARWIN_RTF_UP, addrs, 8, DARWIN_RTM_GET, 0, 0, 0, &default_payload));

    let mut lookups = 0usize;
    let snap = parse_rt_dump_with(&stream, |idx| {
        lookups += 1;
        if idx == 7 { Some("en7".into()) } else { None }
    });
    assert_eq!(lookups, 2);
    assert_eq!(snap.get(&(Ipv4Addr::new(198, 51, 100, 0), 24)), Some(&(Some("en0".into()), IP_A)));
    assert_eq!(snap.get(&(Ipv4Addr::new(203, 0, 113, 5), 32)), Some(&(Some("en7".into()), IP_B)));
    assert_eq!(snap.get(&(Ipv4Addr::new(0, 0, 0, 0), 0)), Some(&(None, IP_B)));
    assert_eq!(snap.len(), 3);

    // Separate stream with invalid msglen < HEADER stops cleanly.
    let mut bad_len = encode_rt_msg(DARWIN_RTF_UP, 0, 0, DARWIN_RTM_GET, 0, 0, 0, &[]);
    bad_len[0] = 4;
    bad_len[1] = 0;
    assert!(parse_rt_dump_with(&bad_len, |_| None).is_empty());

    // 3. build_rtm_get_request & parse_rtm_get_reply.
    let dst = Ipv4Addr::new(198, 51, 100, 42);
    let req = build_rtm_get_request(dst, 1234, 10_005);
    let hdr = unsafe { std::ptr::read_unaligned(req.as_ptr().cast::<DarwinRtMsghdr>()) };
    assert_eq!(hdr.rtm_msglen as usize, req.len());
    assert_eq!(hdr.rtm_version, DARWIN_RTM_VERSION);
    assert_eq!(hdr.rtm_type, DARWIN_RTM_GET);
    assert_eq!(hdr.rtm_addrs, DARWIN_RTA_DST | DARWIN_RTA_IFP);
    assert_eq!(hdr.rtm_pid, 1234);
    assert_eq!(hdr.rtm_seq, 10_005);
    assert_eq!(req[DARWIN_RT_MSGHDR_LEN], 16);
    assert_eq!(req[DARWIN_RT_MSGHDR_LEN + 1], DARWIN_AF_INET as u8);
    assert_eq!(&req[DARWIN_RT_MSGHDR_LEN + 4..DARWIN_RT_MSGHDR_LEN + 8], &dst.octets());
    assert_eq!(req[DARWIN_RT_MSGHDR_LEN + 16], 20);
    assert_eq!(req[DARWIN_RT_MSGHDR_LEN + 17], DARWIN_AF_LINK as u8);

    // Reply matching, filtering, and errno handling.
    let ok_reply = encode_rt_msg(DARWIN_RTF_UP, addrs, 4, DARWIN_RTM_GET, 1234, 10_005, 0, &payload);
    assert_eq!(
        parse_rtm_get_reply(&ok_reply, 1234, 10_005),
        Some(Some((Some("en0".into()), Some(IP_A))))
    );
    assert_eq!(parse_rtm_get_reply(&ok_reply[..DARWIN_RT_MSGHDR_LEN - 1], 1234, 10_005), None);
    assert_eq!(parse_rtm_get_reply(&ok_reply, 9999, 10_005), None);
    assert_eq!(parse_rtm_get_reply(&ok_reply, 1234, 10_006), None);
    let wrong_type = encode_rt_msg(DARWIN_RTF_UP, addrs, 4, 1, 1234, 10_005, 0, &payload);
    assert_eq!(parse_rtm_get_reply(&wrong_type, 1234, 10_005), None);
    let err_reply = encode_rt_msg(DARWIN_RTF_UP, addrs, 4, DARWIN_RTM_GET, 1234, 10_005, 3, &payload);
    assert_eq!(parse_rtm_get_reply(&err_reply, 1234, 10_005), Some(None));

    // 4. evaluate_route_ifa_observation: same card stale -> StaleIfa; other card / empty live / matching live -> None.
    assert_eq!(
        evaluate_route_ifa_observation(Some((Some("en0".into()), Some(IP_A))), "en0", &[IP_B]),
        Some(RouteIfaHealth::StaleIfa { observed: IP_A })
    );
    assert_eq!(
        evaluate_route_ifa_observation(Some((None, Some(IP_A))), "en0", &[IP_B]),
        Some(RouteIfaHealth::StaleIfa { observed: IP_A })
    );
    assert_eq!(
        evaluate_route_ifa_observation(Some((Some("en1".into()), Some(IP_A))), "en0", &[IP_B]),
        None
    );
    assert_eq!(
        evaluate_route_ifa_observation(Some((Some("en0".into()), Some(IP_B))), "en0", &[IP_B]),
        None
    );
    assert_eq!(
        evaluate_route_ifa_observation(Some((Some("en0".into()), Some(IP_A))), "en0", &[]),
        None
    );
}

#[cfg(target_os = "macos")]
#[test]
fn darwin_rt_wire_constants_match_libc() {
    assert_eq!(DARWIN_RT_MSGHDR_LEN, std::mem::size_of::<libc::rt_msghdr>());
    assert_eq!(DARWIN_AF_INET, libc::AF_INET);
    assert_eq!(DARWIN_AF_LINK, libc::AF_LINK);
    assert_eq!(DARWIN_RTAX_MAX, libc::RTAX_MAX as usize);
    assert_eq!(DARWIN_RTA_DST, libc::RTA_DST);
    assert_eq!(DARWIN_RTA_NETMASK, libc::RTA_NETMASK);
    assert_eq!(DARWIN_RTA_IFP, libc::RTA_IFP);
    assert_eq!(DARWIN_RTA_IFA, libc::RTA_IFA);
    assert_eq!(DARWIN_RTM_VERSION, libc::RTM_VERSION as u8);
    assert_eq!(DARWIN_RTM_GET, libc::RTM_GET as u8);
    assert_eq!(DARWIN_RTF_UP, libc::RTF_UP);
    assert_eq!(DARWIN_RTF_HOST, libc::RTF_HOST);
    assert_eq!(DARWIN_RTF_IFSCOPE, libc::RTF_IFSCOPE);
}
