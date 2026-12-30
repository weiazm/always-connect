use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn attached_interfaces_from_filters_physical_up_and_non_link_local() {
    let ip = |s: &str| s.parse::<Ipv4Addr>().unwrap();
    let entries = vec![
        ("en0".into(), true, ip("192.168.1.5"), ip("255.255.255.0")),
        ("en1".into(), false, ip("192.168.2.5"), ip("255.255.255.0")),
        ("utun0".into(), true, ip("10.0.0.2"), ip("255.255.255.0")),
        ("lo0".into(), true, ip("127.0.0.1"), ip("255.0.0.0")),
        ("en2".into(), true, ip("169.254.10.2"), ip("255.255.0.0")),
        ("en3".into(), true, ip("198.51.100.7"), ip("255.255.255.255")),
    ];
    let got = attached_interfaces_from(&entries);
    assert_eq!(
        got,
        vec![
            ("en0".into(), (0xC0A8_0100, 0xC0A8_01FF)),
            ("en3".into(), (0xC633_6407, 0xC633_6407)),
        ]
    );
}

#[test]
fn route_in_scope_uses_system_tool_stub_and_validates_darwin_ack() {
    let dir = tempfile::tempdir().unwrap();
    let stub = dir.path().join("route");
    let fail = dir.path().join("fail");
    let locale = dir.path().join("locale");
    fs::write(
        &stub,
        format!(
            "#!/bin/sh\nprintf '%s' \"$LC_ALL\" > '{}'\nif [ -f '{}' ]; then echo 'route: writing to routing socket: File exists' >&2; exit 0; fi\nprintf 'add host 203.0.113.9: gateway 192.0.2.1\\n'\nexit 0\n",
            locale.display(),
            fail.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();

    let _guard = crate::child_io::TestToolGuard::install(dir.path().to_path_buf());
    assert_eq!(
        route_in_scope(
            &["-n", "add", "-host", "203.0.113.9", "192.0.2.1"],
            crate::network_log::RouteScope::Direct
        ),
        0
    );
    assert_eq!(fs::read_to_string(&locale).unwrap(), "C");

    fs::write(&fail, "1").unwrap();
    assert_eq!(
        route_in_scope(
            &["-n", "add", "-host", "203.0.113.9", "192.0.2.1"],
            crate::network_log::RouteScope::Direct
        ),
        -1
    );
}

#[test]
fn direct_routes_high_risk_conflict_and_drift_edge_cases() {
    let table_text = "Destination Gateway Flags Netif Expire\n\
                      203.0.113.9 192.0.2.1 UGHS en0\n\
                      203.0.113.10 198.51.100.1 UGHS en0\n";
    let table = Table::parse(table_text).unwrap();
    let attached = vec![(0xC633_6400u32, 0xC633_64FFu32)]; // 198.51.100.0/24

    // Missing table -> always Foreign.
    assert_eq!(conflict(None, "203.0.113.9", "192.0.2.1", Some("en0"), &attached), Conflict::Foreign);
    // Identical path -> Borrow.
    assert_eq!(conflict(Some(&table), "203.0.113.9", "192.0.2.1", Some("en0"), &attached), Conflict::Borrow);
    // Stranded route with live new gateway on attached network -> TakeOver.
    assert_eq!(conflict(Some(&table), "203.0.113.9", "198.51.100.1", Some("en0"), &attached), Conflict::TakeOver);
    // Stranded route while new gateway is NOT on attached network -> Foreign (between networks).
    assert_eq!(conflict(Some(&table), "203.0.113.9", "192.0.2.2", Some("en0"), &attached), Conflict::Foreign);
    // Live route on attached network with different gateway -> Foreign.
    assert_eq!(conflict(Some(&table), "203.0.113.10", "198.51.100.2", Some("en0"), &attached), Conflict::Foreign);

    // drift() flags gateway change, interface change, local IP change, and missing table entry.
    let dir = tempfile::tempdir().unwrap();
    let routes = DirectRoutes::new(dir.path().join("direct-routes"), "B1".into(), false);
    routes.test_local_ip_hook(Box::new(|_| Some("198.51.100.10".parse().unwrap())));
    routes.test_commands(
        Box::new(|_| 0),
        crate::network_check::Output {
            ok: true,
            text: "Destination Gateway Flags Netif Expire\n203.0.113.9 198.51.100.1 UGHS en0\n".into(),
        },
    );
    assert!(routes.add_via(&["203.0.113.9".into()], "198.51.100.1", Some("en0")));
    assert!(routes.drift("198.51.100.1", "en0").unwrap().is_empty());
    assert_eq!(routes.drift("198.51.100.2", "en0").unwrap(), vec!["203.0.113.9"]);
    assert_eq!(routes.drift("198.51.100.1", "en1").unwrap(), vec!["203.0.113.9"]);
    routes.test_local_ip_hook(Box::new(|_| Some("198.51.100.11".parse().unwrap())));
    assert_eq!(routes.drift("198.51.100.1", "en0").unwrap(), vec!["203.0.113.9"]);
}

#[test]
fn round2_direct_routes_high_risk_mutants_killed() {
    // 1. table.rs: default_route, exact_route, Hop::is_default (kills all 7 table.rs mutants).
    let tbl = Table::parse(
        "Destination Gateway Flags Netif Expire\n\
         default 192.0.2.1 UGScg en0\n\
         default link#7 UScI utun4\n\
         203.0.113.9 192.0.2.1 UGHS en0\n",
    )
    .unwrap();
    let global_def = tbl.default_route(None).unwrap().unwrap();
    assert_eq!(global_def.gateway, "192.0.2.1");
    assert_eq!(global_def.interface, "en0");
    let scoped_def = tbl.default_route(Some("utun4")).unwrap().unwrap();
    assert_eq!(scoped_def.interface, "utun4");
    assert_eq!(tbl.default_route(Some("utun9")), Some(None));
    let exact = tbl.exact_route("203.0.113.9").unwrap().unwrap();
    assert_eq!(exact.gateway, "192.0.2.1");
    assert_eq!(tbl.exact_route("203.0.113.10"), Some(None));

    // 2. gateway_entry 62: /32 pointing to own assigned IP rejected; /32 for external IP accepted.
    let own = HashSet::from([Ipv4Addr::new(203, 0, 113, 8)]);
    assert!(!gateway_entry("203.0.113.8/32", &own), "own /32 must be rejected");
    assert!(gateway_entry("203.0.113.9/32", &own), "non-own /32 must be accepted");

    // 3. add_via 607-608: on shared route-ledger, skips VPN gateway host AND /32, but STILL adds wider /24 containing it.
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join(crate::route_owner::LEDGER);
    fs::write(
        &ledger,
        "boot B1\ntunnel {\"tunnel\":{\"name\":\"utun4\",\"index\":4,\"address\":\"198.18.0.2\"},\"physical\":{\"interface\":\"en0\",\"router\":\"192.0.2.1\"},\"gateway\":\"203.0.113.5\",\"gateway_owners\":[],\"dns_tunnels\":[]}\n",
    )
    .unwrap();
    let shared = DirectRoutes::new(ledger.clone(), "B1".into(), true);
    assert!(shared.add_via(
        &["203.0.113.5".into(), "203.0.113.5/32".into(), "203.0.113.0/24".into()],
        "192.0.2.1",
        Some("en0")
    ));
    assert_eq!(shared.addresses(), vec!["203.0.113.0/24"]);
    // forget_empty on shared ledger with tunnel row must NOT delete the ledger file!
    assert!(shared.remove_all());
    assert!(ledger.exists(), "shared ledger with tunnel row must remain after direct remove_all");

    // 4. repoint_via 698: with no_routes=true and Some("en0"), still repoints tracked entries (not skipped via drift()).
    let dir2 = tempfile::tempdir().unwrap();
    let r_noroutes = DirectRoutes::new(dir2.path().join("direct-routes"), "B1".into(), true);
    assert!(r_noroutes.add_via(&["203.0.113.9".into()], "192.0.2.1", Some("en0")));
    assert!(r_noroutes.repoint_via("192.0.2.2", Some("en0")));
    assert!(fs::read_to_string(dir2.path().join("direct-routes")).unwrap().contains("203.0.113.9 192.0.2.2"));

    // 5. add_via 654-655: Conflict::Borrow with stale IFA attempts `change` and returns false when `change` fails.
    let dir3 = tempfile::tempdir().unwrap();
    let r_borrow = DirectRoutes::new(dir3.path().join("direct-routes"), "B1".into(), false);
    r_borrow.test_local_ip_hook(Box::new(|_| Some("198.51.100.10".parse().unwrap())));
    r_borrow.test_ifa_health_hook(Box::new(|_, _, _| {
        crate::route_owner::local_addr::RouteIfaHealth::StaleIfa {
            observed: "198.51.100.2".parse().unwrap(),
        }
    }));
    r_borrow.test_commands(
        Box::new(|_| 1), // both add (conflict) and change (stale IFA refresh) fail
        crate::network_check::Output {
            ok: true,
            text: "Destination Gateway Flags Netif Expire\n203.0.113.9 198.51.100.1 UGHS en0\n".into(),
        },
    );
    assert!(!r_borrow.add_via(&["203.0.113.9".into()], "198.51.100.1", Some("en0")));
}

#[test]
fn round2_direct_routes_helpers_astray_and_table_mutants_killed() {
    // 1. is_entry 37:5 & table.rs Hop::is_default 62:47.
    assert!(!is_entry("not-an-ip"));
    assert!(is_entry("203.0.113.5"));
    assert!(is_entry("203.0.113.0/24"));
    let hop_def = table::Hop {
        prefix: "default".into(),
        gateway: "192.0.2.1",
        interface: "en0",
        static_gateway: true,
    };
    let hop_host = table::Hop {
        prefix: "203.0.113.5".into(),
        gateway: "192.0.2.1",
        interface: "en0",
        static_gateway: true,
    };
    assert!(hop_def.is_default());
    assert!(!hop_host.is_default());

    // 2. is_local_private 127:34/40 & local_vm_networks_from 142..149.
    assert!(is_local_private(Ipv4Addr::new(198, 18, 0, 1)));
    assert!(is_local_private(Ipv4Addr::new(198, 19, 255, 254)));
    assert!(!is_local_private(Ipv4Addr::new(198, 20, 0, 1)));
    assert!(!is_local_private(Ipv4Addr::new(199, 18, 0, 1)));

    let entries = vec![
        ("bridge100".into(), Ipv4Addr::new(169, 254, 1, 2), Ipv4Addr::new(255, 255, 0, 0)), // link-local skipped
        ("bridge100".into(), Ipv4Addr::new(127, 0, 0, 1), Ipv4Addr::new(255, 0, 0, 0)),     // loopback skipped
        ("bridge100".into(), Ipv4Addr::new(10, 1, 2, 3), Ipv4Addr::new(255, 0, 0, 0)),      // /8 capped to /16 -> 10.1.0.0/16
        ("bridge100".into(), Ipv4Addr::new(198, 18, 5, 1), Ipv4Addr::new(255, 255, 0, 0)),  // /16 exact -> 198.18.0.0/16
        ("bridge100".into(), Ipv4Addr::new(8, 8, 8, 1), Ipv4Addr::new(255, 255, 255, 0)),   // public skipped
        ("bridge100".into(), Ipv4Addr::new(192, 168, 64, 1), Ipv4Addr::new(255, 255, 255, 0)), // /24 kept
    ];
    let vm = local_vm_networks_from(&entries, &HashSet::new());
    assert_eq!(vm, vec!["10.1.0.0/16", "198.18.0.0/16", "192.168.64.0/24"]);

    // 3. astray (896), contains_address (902), managed_addresses (903), remove (858,867), remove_all (912,913).
    let dir = tempfile::tempdir().unwrap();
    let routes = DirectRoutes::new(dir.path().join("direct-routes"), "B1".into(), true);
    assert!(routes.add_via(&["203.0.113.10".into(), "203.0.113.11".into()], "192.0.2.1", Some("en0")));
    assert!(routes.contains_address("203.0.113.10"));
    assert!(!routes.contains_address("203.0.113.99"));
    let mut managed = routes.managed_addresses();
    managed.sort();
    assert_eq!(managed, vec!["203.0.113.10", "203.0.113.11"]);
    assert!(routes.astray().is_empty());
    assert!(routes.remove(&["203.0.113.10".into()]));
    assert!(!routes.contains_address("203.0.113.10"));
    assert!(routes.contains_address("203.0.113.11"));
    assert!(routes.remove_all());
    assert!(routes.managed_addresses().is_empty());
    assert!(!dir.path().join("direct-routes").exists());

    // astray() returns entries left pending after a failed repoint of an owned route.
    let dir_a = tempfile::tempdir().unwrap();
    let r_astray = DirectRoutes::new(dir_a.path().join("direct-routes"), "B1".into(), false);
    let added = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fail_cmds = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let added_r = std::sync::Arc::clone(&added);
    let added_w = std::sync::Arc::clone(&added);
    let fail_cmds_cb = std::sync::Arc::clone(&fail_cmds);
    r_astray.test_route_table(
        Box::new(move |args| {
            if fail_cmds_cb.load(std::sync::atomic::Ordering::SeqCst) {
                return 1;
            }
            if args.contains(&"add") {
                added_w.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            0
        }),
        Box::new(move || crate::network_check::Output {
            ok: true,
            text: if added_r.load(std::sync::atomic::Ordering::SeqCst) {
                "Destination Gateway Flags Netif Expire\n203.0.113.10 198.51.100.1 UGHS en0\n".into()
            } else {
                "Destination Gateway Flags Netif Expire\n".into()
            },
        }),
    );
    assert!(r_astray.add_via(&["203.0.113.10".into()], "198.51.100.1", Some("en0")));
    fail_cmds.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(!r_astray.repoint_via("198.51.100.2", Some("en0")));
    assert_eq!(r_astray.astray(), vec!["203.0.113.10".to_string()]);
}
