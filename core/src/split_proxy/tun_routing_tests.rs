//! Offline checks for TUN-03 and TUN-04 (spec/split-proxy-tun.md).
//! Route snapshots and PF text are evaluated in memory.

use super::{redirect::without_addresses, Table};
use crate::direct_routes::{networks_to_route, table::Table as RouteTable};
use crate::dns_forwarder::cidr_range;
use crate::network_guard::{self, Inputs};

#[test]
fn tun_03_more_specific_direct_route_wins_in_the_tun_snapshot() {
    let lan = [cidr_range("192.0.2.0/24").unwrap()];
    let direct_networks = networks_to_route(&["203.0.113.0/26".into()], &lan);
    assert_eq!(direct_networks, ["203.0.113.0/26"]);

    let proxy = Table::parse(&["proxy:0 socks5 192.0.2.11 1080", "vianet:0:203.0.113.0/24"]);
    let proxy_networks = without_addresses(
        networks_to_route(&proxy.networks(), &lan),
        &proxy.server_addresses(),
    );
    assert_eq!(proxy_networks, ["203.0.113.0/24"]);
    assert_eq!(proxy.route_ip("203.0.113.31".parse().unwrap()), Some(0));

    // Spec §3.2 proposes splitting the /24 into two live /25 routes with a
    // covering reject route. The direct /26 is more specific than either.
    let proxy_only = "Destination Gateway Flags Netif Expire\n\
        default 198.51.100.1 UGScg utun4\n\
        203.0.113/24 127.0.0.1 UGRS lo0\n\
        203.0.113.0/25 link#17 US utun17\n\
        203.0.113.128/25 link#17 US utun17\n";
    let both = format!("{proxy_only}{} 192.0.2.1 UGS en0\n", direct_networks[0]);
    for (snapshot, overlap_prefix, overlap_interface) in [
        (proxy_only, "203.0.113.0/25", "utun17"),
        (both.as_str(), "203.0.113.0/26", "en0"),
    ] {
        let routes = RouteTable::parse(snapshot).unwrap();
        for (destination, prefix, interface) in [
            ("203.0.113.31", overlap_prefix, overlap_interface),
            ("203.0.113.95", "203.0.113.0/25", "utun17"),
            ("203.0.113.159", "203.0.113.128/25", "utun17"),
            ("198.51.100.31", "default", "utun4"),
        ] {
            let hop = routes
                .effective(destination.parse().unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(
                (hop.prefix.as_str(), hop.interface),
                (prefix, interface),
                "{destination}"
            );
        }
    }
}

#[test]
fn tun_04_half_defaults_in_the_current_proxy_plan() {
    // Characterize current admission pending a product decision (§8.7).
    // These prefixes are test data and never passed to a route writer.
    let lan = [cidr_range("192.0.2.0/24").unwrap()];
    let proxy = Table::parse(&[
        "proxy:0 socks5 192.0.2.11 1080",
        "vianet:0:0.0.0.0/1",
        "vianet:0:128.0.0.0/1",
    ]);
    let halves = ["0.0.0.0/1", "128.0.0.0/1"];
    for half in halves {
        assert!(crate::egress_control::valid_rule(half, false), "{half}");
    }
    let planned = networks_to_route(&proxy.networks(), &lan);
    assert_eq!(planned, halves);
    let servers = proxy.server_addresses();
    let planned = without_addresses(planned, &servers);
    let server = u32::from(servers[0]);
    assert!(planned.iter().all(|prefix| {
        let (first, last) = cidr_range(prefix).unwrap();
        !(first..=last).contains(&server)
    }));
    let mut snapshot = String::from(
        "Destination Gateway Flags Netif Expire\n\
        default 192.0.2.1 UGScg en0\n\
        192.0.2/24 link#1 UCS en0\n",
    );
    for prefix in planned {
        snapshot.push_str(&format!("{prefix} link#17 US utun17\n"));
    }
    let routes = RouteTable::parse(&snapshot).unwrap();
    assert_eq!(routes.contains("0.0.0.0/1"), Some(true));
    assert_eq!(
        routes.default_route(None).unwrap().unwrap().interface,
        "en0"
    );
    assert_eq!(
        routes.effective(servers[0]).unwrap().unwrap().interface,
        "en0"
    );
    for destination in ["198.51.100.31", "203.0.113.31"] {
        let hop = routes
            .effective(destination.parse().unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(
            hop.interface, "utun17",
            "{destination} escaped the in-memory proxy plan"
        );
    }
}

#[test]
fn tun_04_drop_protection_baseline_rules() {
    let login = Inputs {
        physical_if: "en0".into(),
        gateway_ips: vec!["198.51.100.1".into()],
        login_port: Some(443),
        strict_dns: true,
        ..Inputs::default()
    };
    let with_tunnel = Inputs {
        tunnel_if: "utun4".into(),
        login_port: None,
        ..login.clone()
    };
    let login_rules = network_guard::text(false, &login).unwrap();
    let held_rules = network_guard::text(false, &with_tunnel).unwrap();
    let connected_rules = network_guard::text(true, &with_tunnel).unwrap();
    for rules in [&login_rules, &held_rules] {
        assert_eq!(rules.lines().last(), Some("block drop out quick all"));
        assert!(rules
            .lines()
            .any(|line| line == "pass out quick on lo0 all no state"));
        assert!(!rules
            .lines()
            .any(|line| line == "pass out quick on en0 all no state"));
    }
    // No explicit proxy-utun allowance exists. A low-numbered proxy interface
    // could appear to work under the legacy list after a tunnel is known.
    assert!(!login_rules.contains("utun"));
    for rules in [&held_rules, &connected_rules] {
        assert!(rules
            .lines()
            .any(|line| line.starts_with("pass out quick on { utun0 ")
                && line.split_whitespace().any(|word| word == "utun17")));
        assert!(!rules.contains("pass out quick on utun17 "));
    }
}
