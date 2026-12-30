use super::*;

// Documentation addresses only (RFC 5737 / RFC 3849) and example names.
const MAC: [u8; 4] = [10, 0, 0, 2];
const SITE: [u8; 4] = [198, 51, 100, 10];
const OTHER: [u8; 4] = [192, 0, 2, 50];
const PA: u8 = 0x18; // PSH|ACK

thread_local! {
    static CLOCK: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(Some(10_000)) };
}

fn sites() -> ProtectedSites {
    ProtectedSites::new(&[
        SiteGroup { id: 1, sites: vec!["protected.example".into()] },
        SiteGroup { id: 2, sites: vec!["*.second.example".into(), "".into()] },
    ])
}

fn gate_with(cfg: GateConfig) -> Gate {
    CLOCK.set(Some(10_000));
    let mut gate = Gate::new(GateConfig { probe_alpn: b"ac-probe-test".to_vec(), ..cfg }, sites());
    gate.clock = || CLOCK.get();
    gate
}

fn gate() -> Gate {
    gate_with(GateConfig::default())
}

fn allow() -> Verdict {
    Verdict::Allow { evidence_at_ms: CLOCK.get().unwrap() }
}

/// Everything the gate wants sent, committing checked releases at once.
fn drain(gate: &mut Gate) -> Vec<Out> {
    let mut output = Vec::new();
    loop {
        let actions = gate.drain();
        if actions.is_empty() {
            return output;
        }
        for action in actions {
            if let Out::SendChecked(id) = action {
                gate.send_checked(id, Instant::now(), |packets| {
                    output.extend(packets.iter().cloned().map(Out::ToTunnel));
                    true
                });
            } else {
                output.push(action);
            }
        }
    }
}

/// SYN then the first data packet; returns the step of the data packet.
fn connect_and_send(g: &mut Gate, sport: u16, dst: [u8; 4], payload: &[u8], now: Instant) -> (Step, Vec<u8>) {
    assert_eq!(g.outbound(&tcp4(MAC, sport, dst, 443, 1000, 0, SYN, &[]), now), Step::Forward);
    let data = tcp4(MAC, sport, dst, 443, 1001, 5001, PA, payload);
    (g.outbound(&data, now), data)
}

fn checks(out: &[Out]) -> Vec<(GroupId, String)> {
    out.iter().filter_map(|o| if let Out::Check { group, host, .. } = o { Some((*group, host.clone())) } else { None }).collect()
}

fn request_for(out: &[Out], group: GroupId) -> RequestId {
    let ids: Vec<_> = out.iter().filter_map(|o| match o {
        Out::Check { group: id, request_id, .. } if *id == group => Some(*request_id),
        _ => None,
    }).collect();
    let [id] = ids.as_slice() else { panic!("expected one check for rule {group}, got {out:?}") };
    *id
}

fn tcp4(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = flags;
    t.extend_from_slice(payload);
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((20 + t.len()) as u16).to_be_bytes());
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    ip.extend_from_slice(&t);
    ip
}

fn tcp6(src: Ipv6Addr, sport: u16, dst: Ipv6Addr, dport: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; 20];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[4..8].copy_from_slice(&seq.to_be_bytes());
    t[8..12].copy_from_slice(&ack.to_be_bytes());
    t[12] = 5 << 4;
    t[13] = flags;
    t.extend_from_slice(payload);
    let mut ip = vec![0u8; 40];
    ip[0] = 0x60;
    ip[4..6].copy_from_slice(&(t.len() as u16).to_be_bytes());
    ip[6] = 6;
    ip[7] = 64;
    ip[8..24].copy_from_slice(&src.octets());
    ip[24..40].copy_from_slice(&dst.octets());
    ip.extend_from_slice(&t);
    ip
}

fn udp4(src: [u8; 4], sport: u16, dst: [u8; 4], dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = vec![0u8; 8];
    u[0..2].copy_from_slice(&sport.to_be_bytes());
    u[2..4].copy_from_slice(&dport.to_be_bytes());
    u[4..6].copy_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    u.extend_from_slice(payload);
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((20 + u.len()) as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src);
    ip[16..20].copy_from_slice(&dst);
    ip.extend_from_slice(&u);
    ip
}

fn hello(sni: Option<&str>, alpn: &[&[u8]], ech: bool, pad: usize) -> Vec<u8> {
    let mut ext = Vec::new();
    let mut push = |ty: u16, body: &[u8]| {
        ext.extend_from_slice(&ty.to_be_bytes());
        ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
        ext.extend_from_slice(body);
    };
    if pad > 0 {
        push(21, &vec![0u8; pad]);
    }
    if ech {
        push(0xfe0d, &[0, 1, 2, 3]);
    }
    if let Some(n) = sni {
        let mut b = Vec::new();
        b.extend_from_slice(&((n.len() + 3) as u16).to_be_bytes());
        b.push(0);
        b.extend_from_slice(&(n.len() as u16).to_be_bytes());
        b.extend_from_slice(n.as_bytes());
        push(0, &b);
    }
    if !alpn.is_empty() {
        let mut l = Vec::new();
        for a in alpn {
            l.push(a.len() as u8);
            l.extend_from_slice(a);
        }
        let mut b = (l.len() as u16).to_be_bytes().to_vec();
        b.extend_from_slice(&l);
        push(16, &b);
    }
    let mut body = vec![3, 3];
    body.extend_from_slice(&[7u8; 32]);
    body.push(32);
    body.extend_from_slice(&[9u8; 32]);
    body.extend_from_slice(&[0, 2, 0x13, 0x01]);
    body.extend_from_slice(&[1, 0]);
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut hs = vec![1];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

fn verify_checksums(p: &[u8]) {
    let q = parse_ip(p).expect("parses");
    match q.src {
        IpAddr::V4(_) => {
            assert_eq!(fold(sum16(&p[..20], 0)), 0, "IPv4 header checksum");
            let mut pseudo = p[12..20].to_vec();
            pseudo.extend_from_slice(&[0, 6, 0, (p.len() - 20) as u8]);
            assert_eq!(fold(sum16(&p[20..], sum16(&pseudo, 0))), 0, "TCP checksum");
        }
        IpAddr::V6(_) => {
            let mut pseudo = p[8..40].to_vec();
            pseudo.extend_from_slice(&[0, 0, 0, (p.len() - 40) as u8, 0, 0, 0, 6]);
            assert_eq!(fold(sum16(&p[40..], sum16(&pseudo, 0))), 0, "TCP checksum");
        }
    }
}


#[test]
fn protected_sites_cover_their_subdomains_only() {
    let s = sites();
    assert_eq!(s.group_for("protected.example"), Some(1));
    assert_eq!(s.group_for("API.Protected.Example."), Some(1));
    assert_eq!(s.group_for("notprotected.example"), None);
    assert_eq!(s.group_for("second.example"), Some(2), "a leading *. is the site itself");
    assert_eq!(s.group_for("example"), None);
    assert!(ProtectedSites::new(&[SiteGroup { id: 3, sites: vec![" ".into()] }]).is_empty());
}

#[test]
fn expanded_rules_match_names_and_ipv4_in_order() {
    let s = ProtectedSites::new(&[
        SiteGroup { id: 1, sites: vec!["ipcidr:198.51.100.0/24".into(), "ipcidr:198.51.100.4/32".into()] },
        SiteGroup { id: 2, sites: ["domain:family.example", "full:exact.example", "keyword:fixture",
            r"regexp:^node[0-9]+\.example$"].map(str::to_owned).to_vec() },
    ]);
    let ip = "198.51.100.10".parse().unwrap();
    for name in ["family.example", "a.family.example", "exact.example", "a.fixture.example", "node12.example"] {
        assert_eq!(s.group_for_target(name, ip), Some(2), "{name} wins over IPv4");
    }
    for name in ["a.exact.example", "notfamily.example", "node.example", ""] {
        assert_eq!(s.group_for(name), None);
        assert_eq!(s.group_for_target(name, ip), Some(1));
    }
    assert_eq!(s.group_for_ip("2001:db8::1".parse().unwrap()), None);
}

#[test]
fn network_rules_check_nameless_connections_without_trapping_the_own_probe() {
    let mut g = gate();
    g.sites = ProtectedSites::new(&[SiteGroup { id: 4, sites: vec!["ipcidr:198.51.100.0/24".into()] }]);
    let now = Instant::now();
    let (step, _) = connect_and_send(&mut g, 40_000, SITE, b"raw payload", now);
    assert_eq!(step, Step::Consumed);
    assert_eq!(checks(&drain(&mut g)), vec![(4, String::new())]);
    let (step, _) = connect_and_send(&mut g, 40_001, OTHER, b"raw payload", now);
    assert_eq!(step, Step::Forward);
    let (step, _) = connect_and_send(&mut g, 40_002, SITE, b"GET / HTTP/1.1\r\nHost: 198.51.100.10\r\n\r\n", now);
    assert_eq!(step, Step::Consumed);
    assert!(drain(&mut g).is_empty(), "shares the nameless check for this destination");
    let probe = hello(Some("probe.example"), &[b"ac-probe-test"], false, 0);
    let (step, _) = connect_and_send(&mut g, 40_003, SITE, &probe, now);
    assert_eq!(step, Step::Forward);

    let mut g = Gate::new(GateConfig::default(), g.sites);
    let (step, _) = connect_and_send(&mut g, 40_004, SITE, b"GE", now);
    assert_eq!(step, Step::Consumed);
    assert!(drain(&mut g).is_empty());
    g.tick(now + Duration::from_secs(3));
    assert_eq!(checks(&drain(&mut g)), vec![(4, String::new())]);
    let (step, _) = connect_and_send(&mut g, 40_005, SITE,
        b"GET / HTTP/1.1\r\nHost: outside.example\r\n\r\n", now + Duration::from_secs(3));
    assert_eq!(step, Step::Consumed);
    assert_eq!(checks(&drain(&mut g)), vec![(4, "outside.example".into())]);
}

#[test]
fn other_sites_pass_at_their_first_packet() {
    let mut g = gate();
    let now = Instant::now();
    let (step, _) = connect_and_send(&mut g, 40000, OTHER, &hello(Some("www.example.org"), &[b"h2"], false, 0), now);
    assert_eq!(step, Step::Forward);
    assert!(drain(&mut g).is_empty());
    assert_eq!(g.outbound(&tcp4(MAC, 40000, OTHER, 443, 1300, 5001, PA, b"more"), now), Step::Forward);
}

#[test]
fn a_protected_name_is_held_until_its_exit_is_allowed() {
    let mut g = gate();
    let now = Instant::now();
    let (step, data) = connect_and_send(&mut g, 40001, SITE, &hello(Some("api.protected.example"), &[b"h2"], false, 0), now);
    assert_eq!(step, Step::Consumed);
    let out = drain(&mut g);
    assert_eq!(checks(&out), vec![(1, "api.protected.example".into())]);
    let [Out::Check { destination, .. }] = out.as_slice() else { panic!("{out:?}") };
    assert_eq!(*destination, SocketAddr::from((SITE, 443)));
    // More data while waiting stays held, in order.
    let more = tcp4(MAC, 40001, SITE, 443, 1001 + (data.len() as u32 - 40), 5001, PA, b"x");
    assert_eq!(g.outbound(&more, now), Step::Consumed);
    g.verdict(1, request_for(&out, 1), allow(), now);
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(data), Out::ToTunnel(more)]);
    assert_eq!(g.outbound(&tcp4(MAC, 40001, SITE, 443, 2000, 5001, PA, b"y"), now), Step::Forward);
}

#[test]
fn a_wrong_exit_resets_the_application_and_is_counted() {
    let mut g = gate();
    let now = Instant::now();
    let payload = hello(Some("protected.example"), &[], false, 0);
    connect_and_send(&mut g, 40002, SITE, &payload, now);
    let request = request_for(&drain(&mut g), 1);
    g.verdict(1, request, Verdict::Block, now);
    let out = drain(&mut g);
    let [Out::ToHost(rst)] = out.as_slice() else { panic!("expected a RST, got {out:?}") };
    verify_checksums(rst);
    let p = parse_ip(rst).unwrap();
    assert_eq!((p.src, p.dst), (IpAddr::V4(SITE.into()), IpAddr::V4(MAC.into())));
    let L4::Tcp(t) = p.l4 else { panic!() };
    assert_eq!((t.sport, t.dport, t.flags), (443, 40002, RST | ACK));
    assert_eq!(t.seq, 5001, "the client's acknowledged number");
    assert_eq!(t.ack, 1001 + payload.len() as u32);
    // Nothing of this connection reaches the tunnel afterwards.
    assert_eq!(g.outbound(&tcp4(MAC, 40002, SITE, 443, 1001, 5001, PA, &payload), now), Step::Consumed);
    assert!(matches!(drain(&mut g).as_slice(), [Out::ToHost(_)]));
    let denied = g.take_denied_group().unwrap();
    assert_eq!((denied.group, denied.count, denied.last_host.as_deref()), (1, 1, Some("protected.example")));
    assert!(g.take_denied_group().is_none());
}

#[test]
fn an_unreadable_exit_lets_the_connection_through() {
    let mut g = gate();
    let now = Instant::now();
    let (_, data) = connect_and_send(&mut g, 40003, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    let request = request_for(&drain(&mut g), 1);
    g.verdict(1, request, Verdict::Unverified, now);
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(data)]);
    assert!(g.take_denied_group().is_none());
}

#[test]
fn connections_to_one_destination_share_a_check_and_a_recent_result() {
    let mut g = gate();
    let now = Instant::now();
    let payload = hello(Some("protected.example"), &[], false, 0);
    let (_, a) = connect_and_send(&mut g, 40010, SITE, &payload, now);
    let (_, b) = connect_and_send(&mut g, 40011, SITE, &payload, now);
    let out = drain(&mut g);
    assert_eq!(checks(&out).len(), 1);
    g.verdict(1, request_for(&out, 1), allow(), now);
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(a), Out::ToTunnel(b)]);
    // Within a second the same target reuses it; another server is checked.
    let (_, c) = connect_and_send(&mut g, 40012, SITE, &payload, now + Duration::from_millis(500));
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(c)]);
    connect_and_send(&mut g, 40013, OTHER, &payload, now);
    assert_eq!(checks(&drain(&mut g)), vec![(1, "protected.example".into())]);
    connect_and_send(&mut g, 40014, SITE, &payload, now + Duration::from_secs(2));
    assert_eq!(checks(&drain(&mut g)).len(), 1, "an older result is not reused");
}

#[test]
fn a_recent_wrong_exit_resets_new_connections_at_once() {
    let mut g = gate();
    let now = Instant::now();
    let payload = hello(Some("protected.example"), &[], false, 0);
    connect_and_send(&mut g, 40020, SITE, &payload, now);
    let request = request_for(&drain(&mut g), 1);
    g.verdict(1, request, Verdict::Block, now);
    drain(&mut g);
    connect_and_send(&mut g, 40021, SITE, &payload, now + Duration::from_millis(100));
    assert!(matches!(drain(&mut g).as_slice(), [Out::ToHost(_)]));
    assert_eq!(g.take_denied_group().unwrap().count, 2);
}

#[test]
fn evidence_must_still_be_fresh_when_the_first_packet_is_written() {
    let mut g = gate();
    let now = Instant::now();
    let (_, data) = connect_and_send(&mut g, 40030, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    let first = request_for(&drain(&mut g), 1);
    g.verdict(1, first, allow(), now);
    let out = g.drain();
    let [Out::SendChecked(id)] = out.as_slice() else { panic!("{out:?}") };
    // The release waits behind a slow write; the observation ages past a second.
    CLOCK.set(Some(11_500));
    g.send_checked(*id, now, |_| panic!("stale evidence must not release packets"));
    let retry = request_for(&g.drain(), 1);
    assert_ne!(retry, first, "one fresh check instead");
    g.verdict(1, retry, allow(), now);
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(data)]);
}

#[test]
fn a_late_or_invalid_allow_cannot_release() {
    let mut g = gate();
    let now = Instant::now();
    let payload = hello(Some("protected.example"), &[], false, 0);
    connect_and_send(&mut g, 40040, SITE, &payload, now);
    let request = request_for(&drain(&mut g), 1);
    g.verdict(1, request, Verdict::Allow { evidence_at_ms: 0 }, now);
    assert!(matches!(drain(&mut g).as_slice(), [Out::ToHost(_)]));

    connect_and_send(&mut g, 40041, OTHER, &payload, now);
    let request = request_for(&drain(&mut g), 1);
    g.verdict(2, request, allow(), now);
    assert!(drain(&mut g).is_empty(), "another rule's answer is ignored");
    g.verdict(1, request, Verdict::Allow { evidence_at_ms: 8_000 }, now);
    let retry = request_for(&drain(&mut g), 1);
    g.verdict(1, retry, Verdict::Allow { evidence_at_ms: 8_000 }, now);
    assert!(matches!(drain(&mut g).as_slice(), [Out::ToHost(_)]), "a second stale answer blocks");
}

#[test]
fn a_check_that_never_answers_blocks() {
    let mut g = gate();
    let now = Instant::now();
    connect_and_send(&mut g, 40050, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    let request = request_for(&drain(&mut g), 1);
    g.tick(now + Duration::from_secs(3));
    assert!(matches!(drain(&mut g).as_slice(), [Out::ToHost(_)]));
    g.verdict(1, request, allow(), now + Duration::from_secs(3));
    assert!(drain(&mut g).is_empty());
}

#[test]
fn invalidation_and_new_sites_refuse_waiting_connections_and_recheck() {
    let mut g = gate();
    let now = Instant::now();
    let payload = hello(Some("protected.example"), &[], false, 0);
    connect_and_send(&mut g, 40060, SITE, &payload, now);
    let request = request_for(&drain(&mut g), 1);
    g.invalidate();
    assert!(matches!(drain(&mut g).as_slice(), [Out::ToHost(_)]));
    g.verdict(1, request, allow(), now);
    assert!(drain(&mut g).is_empty());
    assert!(g.take_denied_group().is_none(), "internal refusals are not protection denials");

    g.reconfigure(Vec::new(), ProtectedSites::new(&[SiteGroup { id: 3, sites: vec!["other.example".into()] }]));
    let (step, _) = connect_and_send(&mut g, 40061, SITE, &payload, now);
    assert_eq!(step, Step::Forward, "no longer protected");
}

#[test]
fn split_hellos_wait_for_the_name_and_unreadable_ones_pass_after_a_while() {
    let mut g = gate();
    let now = Instant::now();
    let payload = hello(Some("protected.example"), &[], false, 3000);
    let (step, first) = {
        assert_eq!(g.outbound(&tcp4(MAC, 40070, SITE, 443, 1000, 0, SYN, &[]), now), Step::Forward);
        let data = tcp4(MAC, 40070, SITE, 443, 1001, 5001, PA, &payload[..1400]);
        (g.outbound(&data, now), data)
    };
    assert_eq!(step, Step::Consumed);
    assert!(drain(&mut g).is_empty());
    let rest = tcp4(MAC, 40070, SITE, 443, 2401, 5001, PA, &payload[1400..]);
    assert_eq!(g.outbound(&rest, now), Step::Consumed);
    let request = request_for(&drain(&mut g), 1);
    g.verdict(1, request, allow(), now);
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(first), Out::ToTunnel(rest)]);

    // A hello that never completes: no name to read, it passes (best effort).
    let (step, part) = {
        assert_eq!(g.outbound(&tcp4(MAC, 40071, SITE, 443, 1000, 0, SYN, &[]), now), Step::Forward);
        let data = tcp4(MAC, 40071, SITE, 443, 1001, 5001, PA, &payload[..1400]);
        (g.outbound(&data, now), data)
    };
    assert_eq!(step, Step::Consumed);
    g.tick(now + Duration::from_secs(3));
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(part)]);
}

#[test]
fn http_is_decided_by_its_host_and_other_protocols_pass() {
    let mut g = gate();
    let now = Instant::now();
    let (step, _) = connect_and_send(&mut g, 40080, SITE, b"GET / HTTP/1.1\r\nHost: www.second.example:8080\r\n\r\n", now);
    assert_eq!(step, Step::Consumed);
    assert_eq!(checks(&drain(&mut g)), vec![(2, "www.second.example".into())]);
    let (step, _) = connect_and_send(&mut g, 40081, SITE, b"SSH-2.0-client\r\n", now);
    assert_eq!(step, Step::Forward);
    let (step, _) = connect_and_send(&mut g, 40082, SITE, &hello(None, &[], true, 0), now);
    assert_eq!(step, Step::Forward, "a hello without a name passes");
}

#[test]
fn own_probes_pass_by_their_alpn_marker() {
    let mut g = gate();
    let (step, _) = connect_and_send(&mut g, 40090, SITE, &hello(Some("protected.example"), &[b"http/1.1", b"ac-probe-test"], false, 0), Instant::now());
    assert_eq!(step, Step::Forward);
    assert!(drain(&mut g).is_empty());
}

#[test]
fn quic_is_dropped_only_while_a_site_is_protected() {
    let mut g = gate();
    let now = Instant::now();
    assert_eq!(g.outbound(&udp4(MAC, 50000, OTHER, 443, b"quic"), now), Step::Consumed);
    assert_eq!(g.outbound(&udp4(MAC, 50000, OTHER, 53, b"dns"), now), Step::Forward);
    let mut idle = Gate::new(GateConfig::default(), ProtectedSites::default());
    assert_eq!(idle.outbound(&udp4(MAC, 50000, OTHER, 443, b"quic"), now), Step::Forward);
    let (step, _) = connect_and_send(&mut idle, 50001, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    assert_eq!(step, Step::Forward);
    assert_eq!(idle.flow_count(), 0, "nothing is tracked without protected sites");
}

#[test]
fn connections_older_than_the_gate_pass() {
    let mut g = gate();
    let now = Instant::now();
    let payload = hello(Some("protected.example"), &[], false, 0);
    assert_eq!(g.outbound(&tcp4(MAC, 40100, SITE, 443, 7000, 5001, PA, &payload), now), Step::Forward);
    assert_eq!(g.flow_count(), 0);
}

#[test]
fn fast_open_data_on_the_syn_is_held() {
    let mut g = gate();
    let now = Instant::now();
    let syn = tcp4(MAC, 40110, SITE, 443, 1000, 0, SYN, &hello(Some("protected.example"), &[], false, 0));
    assert_eq!(g.outbound(&syn, now), Step::Consumed);
    let request = request_for(&drain(&mut g), 1);
    g.verdict(1, request, allow(), now);
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(syn)]);
}

#[test]
fn ipv6_connections_are_gated_too() {
    let mut g = gate();
    let now = Instant::now();
    let (mac, site): (Ipv6Addr, Ipv6Addr) = ("2001:db8::2".parse().unwrap(), "2001:db8::10".parse().unwrap());
    assert_eq!(g.outbound(&tcp6(mac, 40120, site, 443, 1000, 0, SYN, &[]), now), Step::Forward);
    let data = tcp6(mac, 40120, site, 443, 1001, 5001, PA, &hello(Some("protected.example"), &[], false, 0));
    assert_eq!(g.outbound(&data, now), Step::Consumed);
    let request = request_for(&drain(&mut g), 1);
    g.verdict(1, request, Verdict::Block, now);
    let out = drain(&mut g);
    let [Out::ToHost(rst)] = out.as_slice() else { panic!("{out:?}") };
    verify_checksums(rst);
}

#[test]
fn eviction_never_drops_held_connections_and_a_full_table_refuses() {
    let mut g = gate_with(GateConfig { max_flows: 16, ..GateConfig::default() });
    let now = Instant::now();
    let (_, held) = connect_and_send(&mut g, 40130, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    let request = request_for(&drain(&mut g), 1);
    for i in 0..200u16 {
        connect_and_send(&mut g, 41000 + i, OTHER, &hello(Some("www.example.org"), &[], false, 0), now + Duration::from_millis(i as u64 + 1));
    }
    assert!(g.flow_count() <= 16);
    g.verdict(1, request, allow(), now);
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(held)], "the held connection survived eviction");

    let mut full = gate_with(GateConfig { max_flows: 1, ..GateConfig::default() });
    connect_and_send(&mut full, 40131, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    drain(&mut full);
    assert_eq!(full.outbound(&tcp4(MAC, 40132, SITE, 443, 1000, 0, SYN, &[]), now), Step::Consumed);
    assert!(matches!(drain(&mut full).as_slice(), [Out::ToHost(_)]));
}

#[test]
fn pending_checks_and_held_bytes_are_bounded() {
    let mut g = gate_with(GateConfig { max_held_bytes: 512, ..GateConfig::default() });
    let now = Instant::now();
    let payload = hello(Some("protected.example"), &[], false, 0);
    for i in 0..MAX_PENDING_PER_GROUP {
        connect_and_send(&mut g, 42000 + i as u16, [198, 51, 100, i as u8 + 10], &payload, now);
    }
    let out = drain(&mut g);
    assert_eq!(out.len(), MAX_PENDING_PER_GROUP);
    let Out::Check { request_id, destination, .. } = &out[0] else { panic!("{out:?}") };
    connect_and_send(&mut g, 42100, OTHER, &payload, now);
    assert!(matches!(drain(&mut g).as_slice(), [Out::ToHost(_)]));

    let IpAddr::V4(dst) = destination.ip() else { panic!() };
    let ack = tcp4(MAC, 42000, dst.octets(), 443, 1001 + payload.len() as u32, 5001, ACK, &[]);
    for _ in 0..32 {
        assert_eq!(g.outbound(&ack, now), Step::Consumed);
    }
    g.verdict(1, *request_id, allow(), now);
    let sent: usize = drain(&mut g).iter().map(|out| match out {
        Out::ToTunnel(packet) => packet.len(),
        _ => panic!("{out:?}"),
    }).sum();
    assert!(sent <= 512);
}

#[test]
fn denial_counts_keep_the_first_hosts_and_have_fixed_limits() {
    let mut g = gate();
    let now = Instant::now();
    for i in 0..(MAX_REPORTED_HOSTS as u16 + 2) {
        let host = format!("h{i}.protected.example");
        connect_and_send(&mut g, 43000 + i, SITE, &hello(Some(&host), &[], false, 0), now);
        let request = request_for(&drain(&mut g), 1);
        g.verdict(1, request, Verdict::Block, now);
        drain(&mut g);
    }
    let denied = g.take_denied_group().unwrap();
    assert_eq!(denied.count, MAX_REPORTED_HOSTS as u64 + 2);
    assert_eq!(denied.hosts.len(), MAX_REPORTED_HOSTS);
    assert!(denied.hosts_truncated);
    assert_eq!(denied.last_host, None, "the latest host is past the list");
}

#[test]
fn idle_connections_are_forgotten() {
    let mut g = gate();
    let t0 = Instant::now();
    connect_and_send(&mut g, 44000, OTHER, &hello(Some("www.example.org"), &[], false, 0), t0);
    assert_eq!(g.flow_count(), 1);
    g.tick(t0 + Duration::from_secs(16 * 60));
    assert_eq!(g.flow_count(), 0);
}

#[test]
fn malformed_input_never_panics_and_passes() {
    let mut g = gate();
    let now = Instant::now();
    for junk in [&b""[..], &[0x45], &[0x60; 10], &[0x45, 0, 0, 10, 0, 0, 0, 0, 64, 6]] {
        assert_eq!(g.outbound(junk, now), Step::Forward);
    }
    let mut rec = hello(Some("protected.example"), &[], false, 0);
    rec[3] = 0xff;
    rec[4] = 0xff;
    connect_and_send(&mut g, 45000, OTHER, &rec, now);
    for cut in 0..rec.len() {
        let _ = client_hello(&rec[..cut]);
        let _ = sniff(&rec[..cut]);
    }
}

#[test]
fn sniffers_read_names() {
    assert_eq!(
        client_hello(&hello(Some("Mixed.Case.Example."), &[b"h2"], true, 0)),
        Hello::Found { sni: Some("mixed.case.example".into()), alpn: vec![b"h2".to_vec()] }
    );
    assert_eq!(client_hello(&hello(None, &[], false, 0)), Hello::Found { sni: None, alpn: vec![] });
    assert_eq!(client_hello(b"\x16\x03\x01\x00"), Hello::Incomplete);
    assert_eq!(client_hello(b"\x17\x03\x03\x00\x10"), Hello::Other);
    assert_eq!(http_host(b"GE"), HttpHost::Incomplete);
    assert_eq!(http_host(b"SSH-2.0-x\r\n"), HttpHost::NotHttp);
    assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:80\r\n\r\n"), HttpHost::Host(Some("2001:db8::1".into())));
    assert_eq!(http_host(b"GET / HTTP/1.0\r\n\r\n"), HttpHost::Host(None));
}

#[test]
fn multi_segment_probe_hello_passes_while_protected_client_hello_waits() {
    let mut g = gate();
    let now = Instant::now();
    // 1. A regular client connects to a protected site and waits for its verdict.
    let client_hello = hello(Some("protected.example"), &[b"h2", b"http/1.1"], false, 0);
    let (step, held_pkt) = connect_and_send(&mut g, 46001, SITE, &client_hello, now);
    assert_eq!(step, Step::Consumed);
    let req_id = request_for(&drain(&mut g), 1);

    // 2. Simultaneously, EgressProbe opens a probe connection to the exact same
    // protected host+IP with a large post-quantum ClientHello (~1560 bytes)
    // segmented across 3 TCP packets. It must pass via probe_alpn without
    // spawning another check.
    let probe_hello = hello(Some("protected.example"), &[b"http/1.1", b"ac-probe-test"], false, 1260);
    assert!(probe_hello.len() > 1200);
    assert_eq!(g.outbound(&tcp4(MAC, 46002, SITE, 443, 2000, 0, SYN, &[]), now), Step::Forward);
    let seg1 = &probe_hello[..536];
    let seg2 = &probe_hello[536..1072];
    let seg3 = &probe_hello[1072..];
    let p1 = tcp4(MAC, 46002, SITE, 443, 2001, 6001, ACK, seg1);
    let p2 = tcp4(MAC, 46002, SITE, 443, 2001 + seg1.len() as u32, 6001, ACK, seg2);
    let p3 = tcp4(MAC, 46002, SITE, 443, 2001 + (seg1.len() + seg2.len()) as u32, 6001, PA, seg3);
    assert_eq!(g.outbound(&p1, now), Step::Consumed);
    assert!(drain(&mut g).is_empty());
    assert_eq!(g.outbound(&p2, now), Step::Consumed);
    assert!(drain(&mut g).is_empty());
    assert_eq!(g.outbound(&p3, now), Step::Consumed);
    let probe_out = drain(&mut g);
    assert_eq!(probe_out, vec![Out::ToTunnel(p1), Out::ToTunnel(p2), Out::ToTunnel(p3)],
               "segmented probe hello must be forwarded immediately via probe_alpn");

    // 3. Once the controller returns Allow, the waiting client connection releases.
    g.verdict(1, req_id, allow(), now);
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(held_pkt)]);
}

#[test]
fn invalidate_blocks_in_flight_checked_releases() {
    // A flow that already received Allow and queued Out::SendChecked must be
    // blocked (with a RST to Mac) if invalidate() fires before send_checked commits.
    // Queue an earlier ToMac alongside SendChecked so invalidate() must retain
    // non-check outputs while removing SendChecked.
    let mut g = gate_with(GateConfig { max_held_bytes: 32, ..GateConfig::default() });
    let now = Instant::now();
    connect_and_send(&mut g, 47000, SITE, &[0x16u8; 64], now);
    // Do not drain the ToMac yet; now queue a valid flow on a fresh gate with normal limit.
    assert!(g.drain().iter().any(|o| matches!(o, Out::ToHost(_))));

    let mut g = gate();
    let (step, _pkt) = connect_and_send(&mut g, 47001, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    assert_eq!(step, Step::Consumed);
    let req_id = request_for(&g.drain(), 1);
    g.verdict(1, req_id, allow(), now);
    let pending = g.drain();
    let release_id = match pending.as_slice() {
        [Out::SendChecked(id)] => *id,
        other => panic!("expected single SendChecked, got {other:?}"),
    };
    // Queue another SendChecked and a ToMac simultaneously before invalidate.
    g.out.push(Out::ToHost(vec![0x45; 40]));
    g.out.push(Out::SendChecked(release_id));

    g.invalidate();
    let out = g.drain();
    let to_mac_count = out.iter().filter(|o| matches!(o, Out::ToHost(_))).count();
    assert!(to_mac_count >= 2, "invalidate must keep prior ToMac AND emit RST for queued release: {out:?}");
    assert!(!out.iter().any(|o| matches!(o, Out::SendChecked(_) | Out::ToTunnel(_))));

    // A stale send_checked callback for that release_id must be a silent no-op.
    let mut called = false;
    g.send_checked(release_id, now, |_| { called = true; true });
    assert!(!called, "invalidated release token must never forward packets");
}

#[test]
fn send_checked_handles_enqueue_failure_stale_evidence_and_missing_clock() {
    let now = Instant::now();

    // 1. Enqueue failure (send returns false) -> flow transitions to Blocked with RST.
    let mut g = gate();
    connect_and_send(&mut g, 47101, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    let req_id = request_for(&g.drain(), 1);
    g.verdict(1, req_id, allow(), now);
    let drained = g.drain();
    let [Out::SendChecked(rid)] = drained.as_slice() else { panic!("expected SendChecked") };
    g.send_checked(*rid, now, |_| false);
    let out = g.drain();
    assert!(out.iter().any(|o| matches!(o, Out::ToHost(_))), "enqueue failure must RST flow: {out:?}");
    // Subsequent payload on the blocked flow stays blocked (Consumed + RST).
    let followup = tcp4(MAC, 47101, SITE, 443, 1200, 5001, PA, b"after");
    assert_eq!(g.outbound(&followup, now), Step::Consumed);
    assert!(g.drain().iter().any(|o| matches!(o, Out::ToHost(_))));

    // 2. Evidence ages past EVIDENCE_AGE_MS before send_checked -> retries once,
    // and if the retry's evidence is also stale it fails closed (blocks).
    let mut g = gate();
    connect_and_send(&mut g, 47102, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    let req1 = request_for(&g.drain(), 1);
    let issued_at = CLOCK.get().unwrap();
    g.verdict(1, req1, Verdict::Allow { evidence_at_ms: issued_at }, now);
    let drained = g.drain();
    let [Out::SendChecked(rid)] = drained.as_slice() else { panic!("expected SendChecked") };
    CLOCK.set(Some(issued_at + EVIDENCE_AGE_MS + 1));
    g.send_checked(*rid, now, |_| panic!("stale evidence must not send"));
    let retry_out = g.drain();
    let req2 = request_for(&retry_out, 1);
    assert_ne!(req1, req2);
    // Second stale Allow on an already-retried check must block immediately.
    g.verdict(1, req2, Verdict::Allow { evidence_at_ms: issued_at }, now);
    let blocked_out = g.drain();
    assert!(blocked_out.iter().any(|o| matches!(o, Out::ToHost(_))), "second stale verdict must RST: {blocked_out:?}");

    // 3. Clock unavailable (None) during send_checked -> fails closed (blocks).
    let mut g = gate();
    connect_and_send(&mut g, 47103, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    let req = request_for(&g.drain(), 1);
    g.verdict(1, req, allow(), now);
    let drained = g.drain();
    let [Out::SendChecked(rid)] = drained.as_slice() else { panic!("expected SendChecked") };
    CLOCK.set(None);
    g.send_checked(*rid, now, |_| panic!("missing clock must fail closed"));
    let out = g.drain();
    assert!(out.iter().any(|o| matches!(o, Out::ToHost(_))), "missing clock must RST flow: {out:?}");
    CLOCK.set(Some(10_000));
}

#[test]
fn oversized_initial_packet_blocks_and_pure_ack_stays_ordered_behind_held_data() {
    let now = Instant::now();

    // 1. Initial data packet larger than max_held_bytes -> immediate Blocked + RST.
    let mut g = gate_with(GateConfig { max_held_bytes: 32, ..GateConfig::default() });
    let big = vec![0x16u8; 64];
    let (step, _) = connect_and_send(&mut g, 47201, SITE, &big, now);
    assert_eq!(step, Step::Consumed);
    assert!(g.drain().iter().any(|o| matches!(o, Out::ToHost(_))), "oversized initial packet must RST");

    // 2. Pure ACK arriving while ClientHello is held stays queued behind held data
    // and is released in order when verdict arrives.
    let mut g = gate();
    let ch = hello(Some("protected.example"), &[], false, 0);
    let split = ch.len() / 2;
    assert_eq!(g.outbound(&tcp4(MAC, 47202, SITE, 443, 1000, 0, SYN, &[]), now), Step::Forward);
    let p1 = tcp4(MAC, 47202, SITE, 443, 1001, 5001, ACK, &ch[..split]);
    let pure_ack = tcp4(MAC, 47202, SITE, 443, 1001 + split as u32, 5002, ACK, &[]);
    let p2 = tcp4(MAC, 47202, SITE, 443, 1001 + split as u32, 5002, PA, &ch[split..]);
    assert_eq!(g.outbound(&p1, now), Step::Consumed);
    assert_eq!(g.outbound(&pure_ack, now), Step::Consumed);
    assert_eq!(g.outbound(&p2, now), Step::Consumed);
    let req = request_for(&drain(&mut g), 1);
    g.verdict(1, req, allow(), now);
    assert_eq!(drain(&mut g), vec![Out::ToTunnel(p1), Out::ToTunnel(pure_ack), Out::ToTunnel(p2)]);
}

#[test]
fn parse_ip_and_client_hello_cover_fragments_ipv6_ext_and_oversized_records() {
    let mut g = gate();
    let now = Instant::now();

    // 1. IPv4 fragmented packet (MF/offset bits set) parses as L4::Other and forwards.
    let mut frag4 = tcp4(MAC, 47301, SITE, 443, 1, 0, SYN, &[]);
    frag4[6] = 0x20; // MF flag
    assert_eq!(g.outbound(&frag4, now), Step::Forward);

    // 2. IPv6 with Hop-by-Hop (0) -> Fragment (44) extension headers parses as L4::Other.
    let mut v6_frag = vec![0u8; 40 + 8 + 8];
    v6_frag[0] = 0x60;
    v6_frag[4..6].copy_from_slice(&16u16.to_be_bytes());
    v6_frag[6] = 0; // Hop-by-Hop
    v6_frag[7] = 64;
    v6_frag[23] = 1;
    v6_frag[39] = 2;
    v6_frag[40] = 44; // Next header = Fragment
    v6_frag[41] = 0;  // 8-byte extension header
    assert_eq!(g.outbound(&v6_frag, now), Step::Forward);

    // 3. IPv6 with truncated extension header returns None (forwards).
    let mut v6_short = vec![0u8; 44];
    v6_short[0] = 0x60;
    v6_short[4..6].copy_from_slice(&4u16.to_be_bytes());
    v6_short[6] = 0;
    assert_eq!(g.outbound(&v6_short, now), Step::Forward);

    // 4. Truncated TCP and UDP payloads return None (forward).
    let mut short_tcp = vec![0u8; 30];
    short_tcp[0] = 0x45;
    short_tcp[2..4].copy_from_slice(&30u16.to_be_bytes());
    short_tcp[9] = 6;
    assert_eq!(g.outbound(&short_tcp, now), Step::Forward);

    let mut short_udp = vec![0u8; 24];
    short_udp[0] = 0x45;
    short_udp[2..4].copy_from_slice(&24u16.to_be_bytes());
    short_udp[9] = 17;
    assert_eq!(g.outbound(&short_udp, now), Step::Forward);

    // 5. Fragmented TLS records exceeding MAX_HELLO + 5 terminate as Hello::Other.
    let mut records = Vec::new();
    // Handshake header claiming a 16 KiB ClientHello split across 1-byte records.
    records.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x3f, 0xf0]);
    while records.len() < MAX_HELLO + 64 {
        records.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x01, 0x00]);
    }
    assert_eq!(client_hello(&records), Hello::Other);
}

#[test]
fn evidence_clock_dns_policies_blocked_flows_and_verdict_age_boundary() {
    // 1. Real monotonic evidence clock returns non-trivial monotonically non-decreasing ms.
    let t1 = evidence_clock_ms().expect("evidence_clock_ms");
    std::thread::sleep(Duration::from_millis(2));
    let t2 = evidence_clock_ms().expect("evidence_clock_ms");
    assert!(t1 > 1 && t2 >= t1, "unexpected clock values: {t1} -> {t2}");

    // 2. ProtectedSites DNS policy plumbing & address-exception matching.
    let mut ps = ProtectedSites::new(&[
        SiteGroup { id: 1, sites: vec!["protected.example".into(), "except:ipcidr:198.51.100.99/32".into()] },
        SiteGroup { id: 2, sites: vec!["*.second.example".into()] },
    ]);
    let policy = std::sync::Arc::new(
        crate::rule_dns::Config {
            primary: "198.51.100.53".into(),
            backup: None,
            doh: false,
            fallback: None,
        }
        .compile()
        .expect("valid plain DNS config"),
    );
    ps.set_dns(vec![(1, policy.clone())]);
    assert!(ps.dns_for_name("protected.example").is_some());
    assert!(ps.dns_for_name("a.second.example").is_none());
    assert!(ps.dns_for_name("other.example").is_none());
    let health: Vec<_> = ps.dns_health(7).collect();
    assert_eq!(health.len(), 1);
    assert_eq!(health[0].route, "egress:1");
    let policies: Vec<_> = ps.dns_policies().collect();
    assert_eq!(policies.len(), 1);
    assert_eq!(policies[0].0, 0);
    let servers: Vec<_> = ps.plain_dns_servers().collect();
    assert_eq!(servers, vec![Ipv4Addr::new(198, 51, 100, 53)]);

    assert!(ps.name_needs_addresses("protected.example"));
    assert!(!ps.name_needs_addresses("a.second.example"));
    assert!(!ps.name_needs_addresses("other.example"));
    let no_exc = ProtectedSites::new(&[SiteGroup { id: 1, sites: vec!["protected.example".into()] }]);
    assert!(!no_exc.name_needs_addresses("protected.example"));
    assert_eq!(ps.group_for_addresses("protected.example", std::iter::empty()), Some(1));
    assert_eq!(
        ps.group_for_addresses("protected.example", std::iter::once(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)))),
        None
    );
    assert_eq!(
        ps.group_for_addresses("protected.example", std::iter::once(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))),
        Some(1)
    );

    // 3. BlockedFlows deduplicates same (flow, isn) and accurately counts repeated hosts.
    let mut bf = BlockedFlows::default();
    let k1 = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 50001, dst: IpAddr::V4(SITE.into()), dport: 443 };
    let k2 = FlowKey { sport: 50002, ..k1 };
    let k3 = FlowKey { sport: 50003, ..k1 };
    bf.record(k1, 100, 1, "protected.example");
    bf.record(k1, 100, 1, "protected.example"); // duplicate flow+ISN ignored
    bf.record(k2, 200, 1, "protected.example");
    bf.record(k3, 300, 1, "protected.example");
    let stats = bf.groups.get(&1).expect("group 1 recorded");
    assert_eq!(stats.count, 3);
    assert_eq!(stats.hosts.len(), 1);
    assert_eq!(stats.hosts[0].count, 3);
    assert_eq!(stats.last_host.as_deref(), Some("protected.example"));

    // 4. Gate::verdict strict boundary: age == EVIDENCE_AGE_MS retries; age == EVIDENCE_AGE_MS - 1 allows.
    let now = Instant::now();
    let mut g = gate();
    CLOCK.set(Some(20_000));
    connect_and_send(&mut g, 47401, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    let req1 = request_for(&g.drain(), 1);
    g.verdict(1, req1, Verdict::Allow { evidence_at_ms: 20_000 - EVIDENCE_AGE_MS }, now);
    let out1 = g.drain();
    assert!(out1.iter().any(|o| matches!(o, Out::Check { .. })), "age == EVIDENCE_AGE_MS must retry, not release: {out1:?}");
    let req2 = request_for(&out1, 1);
    g.verdict(1, req2, Verdict::Allow { evidence_at_ms: 20_000 - (EVIDENCE_AGE_MS - 1) }, now);
    let out2 = g.drain();
    assert!(out2.iter().any(|o| matches!(o, Out::SendChecked(_))), "age == EVIDENCE_AGE_MS - 1 must queue release: {out2:?}");

    // 5. send_checked strict boundary: age == EVIDENCE_AGE_MS retries; tick evicts cached verdict at exact reuse.
    let [Out::SendChecked(rid)] = out2.as_slice() else { panic!("expected SendChecked") };
    CLOCK.set(Some(20_000 + 1)); // evidence_at_ms = 20_000 - (EVIDENCE_AGE_MS - 1) => age == EVIDENCE_AGE_MS
    g.send_checked(*rid, now, |_| panic!("age == EVIDENCE_AGE_MS at send_checked must not send"));
    assert!(g.drain().iter().any(|o| matches!(o, Out::ToHost(_) | Out::Check { .. })));

    let mut g2 = gate();
    CLOCK.set(Some(30_000));
    connect_and_send(&mut g2, 47402, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    let r = request_for(&g2.drain(), 1);
    g2.verdict(1, r, allow(), now);
    let _ = drain(&mut g2);
    // Advance exactly by cfg.reuse -> cached entry must expire and trigger a fresh Check.
    let t_exp = now + g2.cfg.reuse;
    g2.tick(t_exp);
    connect_and_send(&mut g2, 47403, SITE, &hello(Some("protected.example"), &[], false, 0), t_exp);
    assert!(g2.drain().iter().any(|o| matches!(o, Out::Check { .. })), "cached verdict must expire at exact reuse boundary");

    // 6. group_for_addresses excludes a host matching except: even when its IP is inside a protected CIDR.
    let ps_exc = ProtectedSites::new(&[SiteGroup {
        id: 1,
        sites: vec!["ipcidr:198.51.100.0/24".into(), "except:full:bypass.example".into()],
    }]);
    assert_eq!(ps_exc.group_for_addresses("bypass.example", std::iter::once(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))), None);
    assert_eq!(ps_exc.group_for_addresses("other.example", std::iter::once(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)))), Some(1));
}
