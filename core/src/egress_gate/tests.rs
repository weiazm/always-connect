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

#[test]
fn round2_egress_gate_remaining_mutants_killed() {
    // 1. BlockedFlows::record 292:30: non-ASCII short host & >253-byte ASCII host are omitted; 253-byte ASCII host is kept.
    let mut bf = BlockedFlows::default();
    let base_key = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 51000, dst: IpAddr::V4(SITE.into()), dport: 443 };
    bf.record(base_key, 1, 1, "中文.example");
    assert!(bf.groups[&1].hosts.is_empty() && bf.groups[&1].last_host.is_none());
    let over = "a".repeat(254);
    bf.record(FlowKey { sport: 51001, ..base_key }, 2, 1, &over);
    assert!(bf.groups[&1].hosts.is_empty() && bf.groups[&1].last_host.is_none());
    let exact = "b".repeat(253);
    bf.record(FlowKey { sport: 51002, ..base_key }, 3, 1, &exact);
    assert_eq!(bf.groups[&1].hosts.len(), 1);
    assert_eq!(bf.groups[&1].last_host.as_deref(), Some(exact.as_str()));

    // 2. Gate::cache 468:32: caps at exact MAX_CACHED_PER_GROUP (128), rejects 129th new target.
    let now = Instant::now();
    let mut g_cache = gate();
    for i in 0..=MAX_CACHED_PER_GROUP {
        let tgt = CheckTarget {
            host: format!("h{i}.protected.example"),
            destination: SocketAddr::new(IpAddr::V4(SITE.into()), 443),
        };
        g_cache.cache(1, &tgt, Cached::Blocked, now);
    }
    assert_eq!(g_cache.groups[&1].recent.len(), MAX_CACHED_PER_GROUP);

    // 3. Gate::retry_check 506-515: coalesces matching retried+started, blocks mismatched started, enforces MAX_PENDING_PER_GROUP.
    let mut g_retry = gate();
    CLOCK.set(Some(20_000));
    let k_a = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 51100, dst: IpAddr::V4(SITE.into()), dport: 443 };
    let k_b = FlowKey { sport: 51101, ..k_a };
    let k_c = FlowKey { sport: 51102, ..k_a };
    let k_d = FlowKey { sport: 51103, ..k_a };
    for k in [k_a, k_b, k_c, k_d] {
        g_retry.flows.insert(k, Flow {
            state: State::Holding(Box::new(Held {
                packets: vec![], bytes: 0, stream: vec![], next: 1, since: now, checking: true,
                client_isn: 0, last: ClientSeg { seq: 1, ack: 1, has_ack: true, syn: false, len: 0 },
            })),
            last_seen: now,
        });
    }
    let target = CheckTarget { host: "protected.example".into(), destination: SocketAddr::new(IpAddr::V4(SITE.into()), 443) };
    let check_a = PendingCheck { id: RequestId::new(1).unwrap(), target: target.clone(), started: now, retried: false, waiting: vec![k_a] };
    g_retry.retry_check(1, check_a, now);
    assert_eq!(g_retry.drain().len(), 1, "first retry emits Out::Check");
    // Second retry with identical started coalesces into existing retried pending check without blocking.
    let check_b = PendingCheck { id: RequestId::new(2).unwrap(), target: target.clone(), started: now, retried: false, waiting: vec![k_b] };
    g_retry.retry_check(1, check_b, now);
    assert!(g_retry.drain().is_empty());
    assert_eq!(g_retry.groups[&1].pending[0].waiting, vec![k_a, k_b]);
    // Different started timestamp must NOT coalesce -> blocks k_c immediately.
    let check_c = PendingCheck { id: RequestId::new(3).unwrap(), target: target.clone(), started: now + Duration::from_millis(1), retried: false, waiting: vec![k_c] };
    g_retry.retry_check(1, check_c, now + Duration::from_millis(1));
    assert!(matches!(g_retry.flows[&k_c].state, State::Blocked));
    assert!(!g_retry.drain().is_empty());
    // Fill pending to MAX_PENDING_PER_GROUP -> next retry for new target is blocked (kills 515:46 < -> <=).
    while g_retry.groups[&1].pending.len() < MAX_PENDING_PER_GROUP {
        let idx = g_retry.groups[&1].pending.len();
        g_retry.groups.get_mut(&1).unwrap().pending.push(PendingCheck {
            id: RequestId::new((100 + idx) as u64).unwrap(),
            target: CheckTarget { host: format!("fill{idx}.example"), destination: target.destination },
            started: now, retried: true, waiting: vec![],
        });
    }
    let check_d = PendingCheck {
        id: RequestId::new(200).unwrap(),
        target: CheckTarget { host: "overflow.example".into(), destination: target.destination },
        started: now, retried: false, waiting: vec![k_d],
    };
    g_retry.retry_check(1, check_d, now);
    assert!(matches!(g_retry.flows[&k_d].state, State::Blocked));

    // 4. Gate::tick 582-594: reuse boundary (< reuse kept, == reuse dropped), pending-only & recent-only groups retained,
    // empty group dropped, holding flow retained past idle, pass flow kept at idle-1ms and evicted at idle.
    let mut g_tick = gate();
    CLOCK.set(Some(30_000));
    connect_and_send(&mut g_tick, 51200, SITE, &hello(Some("protected.example"), &[], false, 0), now);
    let r_tick = request_for(&g_tick.drain(), 1);
    // Group 1 has ONLY pending (no recent) -> tick before check_timeout keeps group 1.
    g_tick.tick(now + Duration::from_millis(10));
    assert!(g_tick.groups.contains_key(&1));
    // Group 2 has ONLY recent -> tick at reuse - 1ms keeps group 2, tick at exact reuse drops group 2.
    let tgt2 = CheckTarget { host: "a.second.example".into(), destination: SocketAddr::new(IpAddr::V4(SITE.into()), 443) };
    g_tick.cache(2, &tgt2, Cached::Blocked, now);
    g_tick.tick(now + g_tick.cfg.reuse - Duration::from_millis(1));
    assert!(g_tick.groups.contains_key(&2) && g_tick.groups[&2].recent.contains_key(&tgt2));
    g_tick.tick(now + g_tick.cfg.reuse);
    assert!(!g_tick.groups.contains_key(&2), "group with neither pending nor recent must be removed");
    // Pass flow retained at idle - 1ms and evicted at exact idle; holding flow (without expiring pending check) retained even past idle.
    let k_pass = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 51201, dst: IpAddr::V4(OTHER.into()), dport: 443 };
    g_tick.flows.insert(k_pass, Flow { state: State::Pass, last_seen: now });
    let k_hold_idle = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 51202, dst: IpAddr::V4(SITE.into()), dport: 443 };
    g_tick.flows.insert(k_hold_idle, Flow {
        state: State::Holding(Box::new(Held {
            packets: vec![], bytes: 0, stream: vec![], next: 1, since: now, checking: true,
            client_isn: 0, last: ClientSeg { seq: 1, ack: 1, has_ack: true, syn: false, len: 0 },
        })),
        last_seen: now,
    });
    g_tick.verdict(1, r_tick, Verdict::Allow { evidence_at_ms: 30_000 }, now);
    g_tick.tick(now + g_tick.cfg.idle - Duration::from_millis(1));
    assert!(g_tick.flows.contains_key(&k_pass), "pass flow below idle must stay");
    g_tick.tick(now + g_tick.cfg.idle);
    assert!(!g_tick.flows.contains_key(&k_pass), "pass flow at exact idle must be evicted");
    assert!(g_tick.flows.contains_key(&k_hold_idle), "holding flow must not be evicted by idle timeout");

    // 5. Gate::outbound_tcp 600-654 & after_hold 682:34:
    // (a) SYN without ACK on full table -> RST has seq=0, ack=isn+1 (kills 600:72 & -> |/^).
    let mut g_full = gate_with(GateConfig { max_flows: 1, ..GateConfig::default() });
    let k_hold_full = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 51300, dst: IpAddr::V4(SITE.into()), dport: 443 };
    g_full.flows.insert(k_hold_full, Flow {
        state: State::Holding(Box::new(Held {
            packets: vec![], bytes: 0, stream: vec![], next: 1, since: now, checking: true,
            client_isn: 0, last: ClientSeg { seq: 1, ack: 1, has_ack: true, syn: false, len: 0 },
        })),
        last_seen: now,
    });
    let syn_pkt = tcp4(MAC, 51301, SITE, 443, 7000, 9999, SYN, &[]);
    assert_eq!(g_full.outbound(&syn_pkt, now), Step::Consumed);
    let drained_full = g_full.drain();
    let [Out::ToHost(rst_bytes)] = drained_full.as_slice() else { panic!("expected RST") };
    let L4::Tcp(rst_tcp) = parse_ip(rst_bytes).unwrap().l4 else { panic!("expected TCP RST") };
    assert_eq!(rst_tcp.seq, 0, "SYN without ACK must produce RST with seq=0");
    assert_eq!(rst_tcp.ack, 7001);

    // (b) Exact max_held_bytes on first & second packet, pure ACK accounting, partial overlap vs full retransmit, and full-buffer incomplete sniff.
    let partial_tls = [0x16u8, 0x03, 0x01, 0x00, 0x40, 0x01, 0x00, 0x00, 0x3c]; // incomplete ClientHello (9 bytes)
    let first_pkt = tcp4(MAC, 51310, OTHER, 443, 1001, 5001, PA, &partial_tls);
    let mut g_lim = gate_with(GateConfig { max_held_bytes: first_pkt.len(), ..GateConfig::default() });
    assert_eq!(g_lim.outbound(&tcp4(MAC, 51310, OTHER, 443, 1000, 0, SYN, &[]), now), Step::Forward);
    // Exact pkt.len() == max_held_bytes is NOT rejected as oversize; and because full==true with Incomplete sniff,
    // after_hold classifies immediately and passes non-protected OTHER (kills 627:30 AND 682:34!).
    assert_eq!(g_lim.outbound(&first_pkt, now), Step::Forward);

    // Second packet exact max_held_bytes + pure ACK + partial overlap vs retransmit.
    let ack_pkt = tcp4(MAC, 51311, OTHER, 443, 1010, 5001, ACK, &[]);
    let next_pkt = tcp4(MAC, 51311, OTHER, 443, 1010, 5001, PA, &[0u8; 4]);
    let mut g_hold2 = gate_with(GateConfig { max_held_bytes: first_pkt.len() + ack_pkt.len() + next_pkt.len(), ..GateConfig::default() });
    assert_eq!(g_hold2.outbound(&tcp4(MAC, 51311, OTHER, 443, 1000, 0, SYN, &[]), now), Step::Forward);
    assert_eq!(g_hold2.outbound(&tcp4(MAC, 51311, OTHER, 443, 1001, 5001, PA, &partial_tls), now), Step::Consumed);
    let k_51311 = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 51311, dst: IpAddr::V4(OTHER.into()), dport: 443 };
    let bytes_after_1 = match &g_hold2.flows[&k_51311].state { State::Holding(h) => h.bytes, _ => panic!() };
    // Pure ACK increments h.bytes by ack_pkt.len() (not *=) and appends packet.
    assert_eq!(g_hold2.outbound(&ack_pkt, now), Step::Consumed);
    let (pkts_after_ack, bytes_after_ack) = match &g_hold2.flows[&k_51311].state {
        State::Holding(h) => (h.packets.len(), h.bytes),
        _ => panic!(),
    };
    assert_eq!(pkts_after_ack, 2);
    assert_eq!(bytes_after_ack, bytes_after_1 + ack_pkt.len());
    // Pure retransmit (data_start < next && data_start+len <= next) is dropped.
    let retransmit = tcp4(MAC, 51311, OTHER, 443, 1001, 5001, PA, &partial_tls[..4]);
    assert_eq!(g_hold2.outbound(&retransmit, now), Step::Consumed);
    assert_eq!(match &g_hold2.flows[&k_51311].state { State::Holding(h) => h.packets.len(), _ => panic!() }, 2);
    // Partial overlap (data_start < next && data_start+len > next) is NOT treated as pure retransmit -> reaches exact max_held_bytes & releases!
    let overlap = tcp4(MAC, 51311, OTHER, 443, 1008, 5001, PA, &[0u8; 4]);
    assert_eq!(g_hold2.outbound(&overlap, now), Step::Consumed);
    assert!(matches!(g_hold2.flows[&k_51311].state, State::Pass), "hitting exact max_held_bytes via partial overlap must classify & release");
    assert_eq!(g_hold2.drain().len(), 3, "all 3 held packets (data1 + ack + overlap) released");

    // 6. Gate::wait_for_check 719:39, 721:56, 721:112: reuse exact boundary + EVIDENCE_AGE_MS exact boundary on cached Allow.
    let mut g_wc = gate();
    let wc_reuse = g_wc.cfg.reuse;
    CLOCK.set(Some(50_000));
    let tgt_wc = CheckTarget { host: "protected.example".into(), destination: SocketAddr::new(IpAddr::V4(SITE.into()), 443) };
    g_wc.cache(1, &tgt_wc, Cached::Allowed(50_000), now);
    // At reuse - 1ms and evidence_age == EVIDENCE_AGE_MS - 1 -> SendChecked (cache hit).
    CLOCK.set(Some(50_000 + EVIDENCE_AGE_MS - 1));
    connect_and_send(&mut g_wc, 51400, SITE, &hello(Some("protected.example"), &[], false, 0), now + wc_reuse - Duration::from_millis(1));
    assert!(g_wc.drain().iter().any(|o| matches!(o, Out::SendChecked(_))));
    // At reuse - 1ms and evidence_age == EVIDENCE_AGE_MS -> cache stale, emits fresh Check (kills 721:56 & 721:112!).
    CLOCK.set(Some(50_000 + EVIDENCE_AGE_MS));
    connect_and_send(&mut g_wc, 51401, SITE, &hello(Some("protected.example"), &[], false, 0), now + wc_reuse - Duration::from_millis(1));
    assert!(g_wc.drain().iter().any(|o| matches!(o, Out::Check { .. })));
    // Fresh evidence_age but at exact now + reuse -> cache expired, emits fresh Check (kills 719:39!).
    let mut g_wc2 = gate();
    let wc2_reuse = g_wc2.cfg.reuse;
    CLOCK.set(Some(50_000));
    g_wc2.cache(1, &tgt_wc, Cached::Allowed(50_000), now);
    connect_and_send(&mut g_wc2, 51402, SITE, &hello(Some("protected.example"), &[], false, 0), now + wc2_reuse);
    assert!(g_wc2.drain().iter().any(|o| matches!(o, Out::Check { .. })));

    // 7. Gate::evict 809:37: max_flows=16 evicts exactly 16/8 = 2 flows (not 1 and not 16).
    let mut g_ev = gate_with(GateConfig { max_flows: 16, ..GateConfig::default() });
    for i in 0..16u16 {
        let k = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 52000 + i, dst: IpAddr::V4(OTHER.into()), dport: 443 };
        g_ev.flows.insert(k, Flow { state: State::Pass, last_seen: now + Duration::from_millis(i as u64) });
    }
    let k_new = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 52100, dst: IpAddr::V4(OTHER.into()), dport: 443 };
    assert!(g_ev.insert(k_new, State::Pass, now + Duration::from_secs(1)));
    assert_eq!(g_ev.flows.len(), 15, "evicting 16/8=2 then inserting 1 must leave 15 flows");

    // 8. be32, seq_lt, seq_le, sum16, fold, build_rst (849, 930-957).
    assert_eq!(be32(&[0, 1, 2, 3, 4, 5], 1), 0x0102_0304);
    assert_eq!(be32(&[0, 1, 2, 3, 4, 5], 2), 0x0203_0405);
    assert!(seq_lt(10, 20) && !seq_lt(10, 10) && !seq_lt(20, 10) && seq_lt(u32::MAX, 1));
    assert!(seq_le(10, 10) && seq_le(10, 20) && !seq_le(20, 10));
    assert_eq!(sum16(&[0x12, 0x34, 0x56], 0), 0x6834);
    assert_eq!(sum16(&[0x01, 0x02, 0x03, 0x04], 0), 0x0406);
    assert_eq!(fold(0x0001_0001), !0x0002u16);
    assert_eq!(fold(0x0001_FFFF), !0x0001u16);
    // build_rst: has_ack=true && syn=true must take else branch (seq=0, ack=seq+1+len).
    let rst_syn_ack = build_rst(
        &base_key,
        ClientSeg { seq: 100, ack: 555, has_ack: true, syn: true, len: 5 },
    ).unwrap();
    let L4::Tcp(t_sa) = parse_ip(&rst_syn_ack).unwrap().l4 else { panic!() };
    assert_eq!(t_sa.seq, 0);
    assert_eq!(t_sa.ack, 106);
    assert_eq!(fold(sum16(&rst_syn_ack[..20], 0)), 0, "IPv4 header checksum must be valid");

    // 9. parse_ip IPv4, IPv6 extension headers (0/43/60/44), TCP & UDP boundaries (859-920).
    assert!(parse_ip(&[0x45; 19]).is_none());
    let mut v4_min = [0u8; 20];
    v4_min[0] = 0x45; v4_min[3] = 20; v4_min[9] = 1; // ICMP
    assert!(matches!(parse_ip(&v4_min).unwrap().l4, L4::Other));
    let mut v4_bad_ihl = v4_min; v4_bad_ihl[0] = 0x44;
    assert!(parse_ip(&v4_bad_ihl).is_none());
    let mut v4_bad_tot_lo = v4_min; v4_bad_tot_lo[3] = 19;
    assert!(parse_ip(&v4_bad_tot_lo).is_none());
    let mut v4_bad_tot_hi = v4_min; v4_bad_tot_hi[3] = 21;
    assert!(parse_ip(&v4_bad_tot_hi).is_none());

    assert!(parse_ip(&[0x60; 39]).is_none());
    let mut v6_min = [0u8; 40];
    v6_min[0] = 0x60; v6_min[6] = 59; // No Next Header
    assert!(matches!(parse_ip(&v6_min).unwrap().l4, L4::Other));
    let mut v6_over = v6_min; v6_over[5] = 1;
    assert!(parse_ip(&v6_over).is_none());

    // IPv6 with Hop-by-Hop (0, ext_len=1 => 16 bytes) -> Routing (43, ext_len=0 => 8 bytes) -> DestOpt (60, ext_len=0 => 8 bytes) -> TCP (6).
    // Set non-zero last byte of IPv6 dst (v6_ext[39] = 7) so pkt[at - 1] cannot accidentally equal hdr_ext_len (kills 896:39).
    let mut v6_ext = vec![0u8; 40 + 16 + 8 + 8 + 20 + 4];
    v6_ext[0] = 0x60;
    v6_ext[4..6].copy_from_slice(&(16u16 + 8 + 8 + 20 + 4).to_be_bytes());
    v6_ext[6] = 0; // Hop-by-Hop
    v6_ext[39] = 7;
    v6_ext[40] = 43; v6_ext[41] = 1; // Routing next, 16 bytes
    v6_ext[56] = 60; v6_ext[57] = 0; // DestOpt next, 8 bytes
    v6_ext[64] = 6;  v6_ext[65] = 0; // TCP next, 8 bytes
    let tcp_off = 40 + 16 + 8 + 8;
    v6_ext[tcp_off..tcp_off + 2].copy_from_slice(&12345u16.to_be_bytes());
    v6_ext[tcp_off + 2..tcp_off + 4].copy_from_slice(&443u16.to_be_bytes());
    v6_ext[tcp_off + 12] = 5 << 4;
    v6_ext[tcp_off + 20..tcp_off + 24].copy_from_slice(b"PING");
    let parsed_v6 = parse_ip(&v6_ext).expect("IPv6 with 3 ext headers must parse");
    assert_eq!(parsed_v6.payload, b"PING");
    // Truncated extension header (total == 40 + 7 < 40 + 8) -> None; exact 8-byte ext header -> Ok.
    let mut v6_trunc = vec![0u8; 47];
    v6_trunc[0] = 0x60; v6_trunc[5] = 7; v6_trunc[6] = 0;
    assert!(parse_ip(&v6_trunc).is_none());
    let mut v6_exact_ext = vec![0u8; 48];
    v6_exact_ext[0] = 0x60; v6_exact_ext[5] = 8; v6_exact_ext[6] = 0; v6_exact_ext[40] = 59; v6_exact_ext[41] = 0;
    assert!(matches!(parse_ip(&v6_exact_ext).unwrap().l4, L4::Other));
    // IPv6 Fragment header (44) -> L4::Other.
    let mut v6_frag = vec![0u8; 48];
    v6_frag[0] = 0x60; v6_frag[5] = 8; v6_frag[6] = 44;
    assert!(matches!(parse_ip(&v6_frag).unwrap().l4, L4::Other));

    // TCP & UDP minimum lengths and bad TCP data offset.
    let mut v4_tcp19 = vec![0u8; 39]; v4_tcp19[0] = 0x45; v4_tcp19[3] = 39; v4_tcp19[9] = 6;
    assert!(parse_ip(&v4_tcp19).is_none());
    let mut v4_tcp_bad_off = vec![0u8; 40]; v4_tcp_bad_off[0] = 0x45; v4_tcp_bad_off[3] = 40; v4_tcp_bad_off[9] = 6;
    v4_tcp_bad_off[32] = 4 << 4; // off = 16 < 20
    assert!(parse_ip(&v4_tcp_bad_off).is_none());
    v4_tcp_bad_off[32] = 6 << 4; // off = 24 > 20
    assert!(parse_ip(&v4_tcp_bad_off).is_none());
    let mut v4_udp7 = vec![0u8; 27]; v4_udp7[0] = 0x45; v4_udp7[3] = 27; v4_udp7[9] = 17;
    assert!(parse_ip(&v4_udp7).is_none());
    let mut v4_udp8 = vec![0u8; 28]; v4_udp8[0] = 0x45; v4_udp8[3] = 28; v4_udp8[9] = 17;
    v4_udp8[22..24].copy_from_slice(&53u16.to_be_bytes());
    assert!(matches!(parse_ip(&v4_udp8).unwrap().l4, L4::Udp { dport: 53 }));

    // 10. client_hello & parse_hello_body boundaries (1060-1129).
    // Record len == 0 -> Other; len == MAX_HELLO + 256 -> Incomplete; len == MAX_HELLO + 257 -> Other.
    assert_eq!(client_hello(&[0x16, 0x03, 0x01, 0x00, 0x00]), Hello::Other);
    let max_rec = (MAX_HELLO + 256) as u16;
    assert_eq!(client_hello(&[0x16, 0x03, 0x01, (max_rec >> 8) as u8, max_rec as u8]), Hello::Incomplete);
    let over_rec = (MAX_HELLO + 257) as u16;
    assert_eq!(client_hello(&[0x16, 0x03, 0x01, (over_rec >> 8) as u8, over_rec as u8]), Hello::Other);
    // Split ClientHello across two TLS records (kills at += 5 + len).
    let full_hello = hello(Some("protected.example"), &[&b"h2"[..], &b"http/1.1"[..]], false, 0);
    let body = &full_hello[5..];
    let split_at = 10;
    let mut two_rec = Vec::new();
    two_rec.extend_from_slice(&[0x16, 0x03, 0x01, 0, split_at as u8]);
    two_rec.extend_from_slice(&body[..split_at]);
    let rem = body.len() - split_at;
    two_rec.extend_from_slice(&[0x16, 0x03, 0x01, (rem >> 8) as u8, rem as u8]);
    two_rec.extend_from_slice(&body[split_at..]);
    assert_eq!(
        client_hello(&two_rec),
        Hello::Found { sni: Some("protected.example".into()), alpn: vec![b"h2".to_vec(), b"http/1.1".to_vec()] }
    );
    // Handshake length > MAX_HELLO (hs[1]=1 => 65536 + 4 > MAX_HELLO) and exact MAX_HELLO boundary.
    let mut over_hs = vec![0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x01, 0x00, 0x00];
    assert_eq!(client_hello(&over_hs), Hello::Other);
    let need_exact = (MAX_HELLO - 4) as u32;
    over_hs[6] = ((need_exact >> 16) & 0xff) as u8;
    over_hs[7] = ((need_exact >> 8) & 0xff) as u8;
    over_hs[8] = (need_exact & 0xff) as u8;
    assert_eq!(client_hello(&over_hs), Hello::Incomplete, "exact need == MAX_HELLO must not be rejected");
    let need_over = (MAX_HELLO - 3) as u32;
    over_hs[6] = ((need_over >> 16) & 0xff) as u8;
    over_hs[7] = ((need_over >> 8) & 0xff) as u8;
    over_hs[8] = (need_over & 0xff) as u8;
    assert_eq!(client_hello(&over_hs), Hello::Other, "need == MAX_HELLO + 1 must be rejected");
    // Multi-record accumulation hitting at >= MAX_HELLO + 5 while incomplete -> Other.
    let mut at_limit = Vec::new();
    for i in 0..5 {
        let sz: u16 = if i < 4 { 4090 } else { 20 };
        at_limit.extend_from_slice(&[0x16, 0x03, 0x01, (sz >> 8) as u8, sz as u8]);
        let mut payload = vec![0u8; sz as usize];
        if i == 0 {
            payload[0] = 0x01;
            payload[1] = ((need_exact >> 16) & 0xff) as u8;
            payload[2] = ((need_exact >> 8) & 0xff) as u8;
            payload[3] = (need_exact & 0xff) as u8;
        }
        at_limit.extend_from_slice(&payload);
    }
    assert_eq!(client_hello(&at_limit), Hello::Other);

    // parse_hello_body exact truncation boundaries and malformed SNI/ALPN extensions.
    assert_eq!(parse_hello_body(&[0u8; 34]), Hello::Other);
    assert_eq!(parse_hello_body(&[0u8; 35]), Hello::Other); // sid_len=0, missing cipher_suites len
    let mut hb = vec![0u8; 37]; // version(2)+random(32)+sid(1)+cs_len(2)
    assert_eq!(parse_hello_body(&hb), Hello::Other); // missing compression len
    hb.push(0); // comp_len=0 => total 38, no extensions field -> Found empty
    assert_eq!(parse_hello_body(&hb), Hello::Found { sni: None, alpn: vec![] });
    // Non-zero sid(1), cs(2), comp(1) => p moves via += 1+h[p], += 2+be16, += 1+h[p]
    let mut hb2 = vec![0u8; 34];
    hb2.push(1); hb2.push(0xAA); // sid_len=1
    hb2.extend_from_slice(&[0, 2, 0x13, 0x01]); // cs_len=2
    hb2.push(1); hb2.push(0x00); // comp_len=1
    assert_eq!(parse_hello_body(&hb2), Hello::Found { sni: None, alpn: vec![] });
    // Extensions header with ext_len=0 (exact) vs ext_len=1 (truncated).
    let mut hb_ext0 = hb2.clone(); hb_ext0.extend_from_slice(&[0, 0]);
    assert_eq!(parse_hello_body(&hb_ext0), Hello::Found { sni: None, alpn: vec![] });
    let mut hb_ext_bad = hb2.clone(); hb_ext_bad.extend_from_slice(&[0, 1]);
    assert_eq!(parse_hello_body(&hb_ext_bad), Hello::Other);
    // Extension type 0 with len=4 (short) + type 0 with e[2]=1 (non-hostname) + type 16 with len=1 (short) -> no panic, empty sni/alpn.
    let mut hb_ext_guard = hb2.clone();
    let exts: Vec<u8> = [
        &[0u8, 0, 0, 4, 0, 2, 0, 0][..],      // ty=0, len=4 (< 5)
        &[0u8, 0, 0, 5, 0, 3, 1, 0, 0][..],   // ty=0, len=5, e[2]=1 (!= 0)
        &[0u8, 16, 0, 1, 0][..],              // ty=16, len=1 (< 2)
    ].concat();
    hb_ext_guard.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hb_ext_guard.extend_from_slice(&exts);
    assert_eq!(parse_hello_body(&hb_ext_guard), Hello::Found { sni: None, alpn: vec![] });

    // 11. http_host 1160 & 1164 boundaries.
    let mut req_8191 = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
    req_8191.resize(8191, b'a');
    assert_eq!(http_host(&req_8191), HttpHost::Incomplete);
    req_8191.push(b'a');
    assert_eq!(req_8191.len(), 8192);
    assert_eq!(http_host(&req_8191), HttpHost::Host(None));
    assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost:\r\n\r\n"), HttpHost::Host(None));
    assert_eq!(http_host(b"GET / HTTP/1.1\r\nHost:a\r\n\r\n"), HttpHost::Host(Some("a".into())));
    assert_eq!(http_host(b"GET / HTTP/1.1\r\nX-Other: foo.example\r\n\r\n"), HttpHost::Host(None));
    // Bare "Host:" (len == 5) followed by real "Host: real.example" must find "real.example" (kills 1164:23 > -> >=).
    assert_eq!(
        http_host(b"GET / HTTP/1.1\r\nHost:\r\nHost: real.example\r\n\r\n"),
        HttpHost::Host(Some("real.example".into()))
    );

    // 12. Remaining killable egress_gate edge mutants:
    // (a) BlockedFlows::record 284:56: at MAX_REPORTED_GROUPS, existing group still increments count.
    let mut bf_cap = BlockedFlows::default();
    for gid in 1..=(MAX_REPORTED_GROUPS as u32) {
        bf_cap.record(FlowKey { sport: 53000 + gid as u16, ..base_key }, gid, gid, "a.example");
    }
    bf_cap.record(FlowKey { sport: 54000, ..base_key }, 999, 1, "a.example");
    assert_eq!(bf_cap.groups[&1].count, 2, "existing group must still record when groups.len() == MAX_REPORTED_GROUPS");
    // (b) outbound_tcp 600:72: blocked flow receiving non-SYN non-ACK (flags=0) payload gets RST with seq=0 (has_ack=false).
    let mut g_noack = gate();
    let k_blk = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 54001, dst: IpAddr::V4(SITE.into()), dport: 443 };
    g_noack.flows.insert(k_blk, Flow { state: State::Blocked, last_seen: now });
    assert_eq!(g_noack.outbound(&tcp4(MAC, 54001, SITE, 443, 3000, 8888, 0, b"hi"), now), Step::Consumed);
    let dr_na = g_noack.drain();
    let [Out::ToHost(rst_na)] = dr_na.as_slice() else { panic!("expected RST") };
    let L4::Tcp(t_na) = parse_ip(rst_na).unwrap().l4 else { panic!() };
    assert_eq!(t_na.seq, 0, "flags=0 has_ack must be false -> seq=0");
    // (c) outbound_tcp 648:44: SYN retransmit with empty payload while Holding must NOT be treated as pure ACK.
    let mut g_syn = gate();
    assert_eq!(g_syn.outbound(&tcp4(MAC, 54002, OTHER, 443, 1000, 0, SYN, &[]), now), Step::Forward);
    assert_eq!(g_syn.outbound(&tcp4(MAC, 54002, OTHER, 443, 1001, 5001, PA, &partial_tls), now), Step::Consumed);
    let k_syn = FlowKey { proto: 6, src: IpAddr::V4(MAC.into()), sport: 54002, dst: IpAddr::V4(OTHER.into()), dport: 443 };
    assert_eq!(g_syn.outbound(&tcp4(MAC, 54002, OTHER, 443, 1000, 0, SYN, &[]), now), Step::Consumed);
    assert_eq!(match &g_syn.flows[&k_syn].state { State::Holding(h) => h.packets.len(), _ => panic!() }, 1,
        "SYN retransmit while holding must be dropped as retransmit, not pushed as pure ACK");
    // (d) parse_ip 864:49 & 880:22: valid IPv4 & IPv6 packets with trailing Ethernet padding (total < pkt.len()).
    let mut v4_pad = vec![0u8; 24];
    v4_pad[0] = 0x45; v4_pad[3] = 20; v4_pad[9] = 1;
    assert!(parse_ip(&v4_pad).is_some(), "padded IPv4 (total < pkt.len()) must parse");
    let mut v6_pad = vec![0u8; 44];
    v6_pad[0] = 0x60; v6_pad[6] = 59;
    assert!(parse_ip(&v6_pad).is_some(), "padded IPv6 (total < pkt.len()) must parse");
    // (e) client_hello 1073:46: hs[1]=1 with valid 38-byte hello body must be rejected as >MAX_HELLO (not shifted right to 0).
    let mut hs_big = vec![0x16, 0x03, 0x01, 0x00, 42, 0x01, 0x01, 0x00, 38];
    hs_big.extend_from_slice(&[0u8; 38]);
    assert_eq!(client_hello(&hs_big), Hello::Other);
    // (f) client_hello 1081:28: total bytes exactly MAX_HELLO (16384 < MAX_HELLO + 5) while incomplete -> Incomplete (not Other).
    let mut rec_under = Vec::new();
    for i in 0..4 {
        let sz: u16 = 4091; // 4 * (5 + 4091) = 16384 == MAX_HELLO < MAX_HELLO + 5
        rec_under.extend_from_slice(&[0x16, 0x03, 0x01, (sz >> 8) as u8, sz as u8]);
        let mut pl = vec![0u8; sz as usize];
        if i == 0 {
            pl[0] = 0x01;
            pl[1] = ((need_exact >> 16) & 0xff) as u8;
            pl[2] = ((need_exact >> 8) & 0xff) as u8;
            pl[3] = (need_exact & 0xff) as u8;
        }
        rec_under.extend_from_slice(&pl);
    }
    assert_eq!(rec_under.len(), MAX_HELLO);
    assert_eq!(client_hello(&rec_under), Hello::Incomplete);
    // (g) parse_hello_body 1129:26/30: e.len()=5, q=2, n=3 => 2+1+3=6 > 5 breaks cleanly,
    // while both 2*1+3=5 and 2+1*3=5 pass the check and panic out-of-bounds on e[3..6].
    let mut hb_alpn_trunc = hb2.clone();
    let alpn_ext = [0u8, 16, 0, 5, 0, 3, 3, b'h', b'2'];
    hb_alpn_trunc.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
    hb_alpn_trunc.extend_from_slice(&alpn_ext);
    assert_eq!(parse_hello_body(&hb_alpn_trunc), Hello::Found { sni: None, alpn: vec![] });

    // (h) parse_ip 864:40: IPv4 with valid ihl=20 but total=16 < ihl must return None (kills || -> &&).
    let mut v4_bad_total = vec![0u8; 20];
    v4_bad_total[0] = 0x45; // v4, ihl=20
    v4_bad_total[2] = 0;
    v4_bad_total[3] = 16; // total=16 < ihl=20
    assert!(parse_ip(&v4_bad_total).is_none());

    // (i) parse_ip 898:21: IPv6 fragment header (next=44) returns L4::Other with empty payload.
    let mut v6_frag = vec![0u8; 48];
    v6_frag[0] = 0x60;
    v6_frag[4] = 0;
    v6_frag[5] = 8; // payload len = 8
    v6_frag[6] = 44; // Fragment header
    v6_frag[23] = 1; // src ::1
    v6_frag[39] = 2; // dst ::2
    let parsed_frag = parse_ip(&v6_frag).expect("IPv6 fragment packet parses as L4::Other");
    assert!(matches!(parsed_frag.l4, L4::Other));
    assert!(parsed_frag.payload.is_empty());
}
