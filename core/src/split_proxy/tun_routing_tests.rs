//! Offline checks for TUN-03 and TUN-04 (spec/split-proxy-tun.md).
//! Route snapshots and PF text are evaluated in memory.

use super::{redirect::without_addresses, Table};
use crate::direct_routes::{networks_to_route, table::Table as RouteTable};
use crate::dns_forwarder::cidr_range;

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
fn tun_04_half_defaults_can_capture_traffic_without_owning_the_literal_default() {
    // Evaluate a hypothetical route table in memory while admission and
    // drop-protection policy are being finalized.
    let snapshot =
        "Destination Gateway Flags Netif Expire\n\
        default 192.0.2.1 UGScg en0\n\
        192.0.2/24 link#1 UCS en0\n\
        0.0.0.0/1 link#17 US utun17\n\
        128.0.0.0/1 link#17 US utun17\n";
    let routes = RouteTable::parse(snapshot).unwrap();
    assert_eq!(routes.contains("0.0.0.0/1"), Some(true));
    assert_eq!(
        routes.default_route(None).unwrap().unwrap().interface,
        "en0"
    );
    assert_eq!(
        routes
            .effective("192.0.2.11".parse().unwrap())
            .unwrap()
            .unwrap()
            .interface,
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
