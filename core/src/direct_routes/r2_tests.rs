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
