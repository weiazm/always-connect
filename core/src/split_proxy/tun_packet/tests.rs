use super::*;

const LOCAL: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 249);
const PEER: Ipv4Addr = Ipv4Addr::new(198, 19, 255, 250);
const SITE: Ipv4Addr = Ipv4Addr::new(198, 19, 128, 1);
const LISTENER: SocketAddrV4 = SocketAddrV4::new(LOCAL, 23456);
const APP: SocketAddrV4 = SocketAddrV4::new(LOCAL, 50001);
const DESTINATION: SocketAddrV4 = SocketAddrV4::new(SITE, 443);
const ORIGINAL: Flow = Flow {
    source: APP,
    destination: DESTINATION,
};

fn fixed(bytes: &str) -> Vec<u8> {
    bytes
        .split_ascii_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect()
}

fn tcp(flow: Flow, flags: u8, table: &mut TcpRewrite, now: Instant) -> Option<Flow> {
    let mut bytes = [0; IP_HEADER + TCP_HEADER];
    bytes[0] = 0x45;
    bytes[3] = bytes.len() as u8;
    bytes[9] = 6;
    bytes[12..16].copy_from_slice(&flow.source.ip().octets());
    bytes[16..20].copy_from_slice(&flow.destination.ip().octets());
    bytes[20..22].copy_from_slice(&flow.source.port().to_be_bytes());
    bytes[22..24].copy_from_slice(&flow.destination.port().to_be_bytes());
    bytes[32] = 0x50;
    bytes[33] = flags;
    let mut packet = Packet::parse(&mut bytes).unwrap();
    table.rewrite(&mut packet, now).then(|| packet.flow())
}

#[test]
fn rewrites_fixed_frames_in_both_directions() {
    let mut outgoing = fixed(
        "45 00 00 2f 00 91 40 00 40 06 2e 16 c6 13 ff f9 c6 13 80 01
        c3 51 01 bb 00 00 04 d2 00 00 16 2e 60 02 20 00 c7 91 00 00 02 04 05 b4 61 62 63",
    );
    let mut reply = fixed(
        "45 00 00 29 00 91 40 00 40 06 ae 22 c6 13 ff f9 c6 13 ff fa
        5b a0 c0 00 00 00 04 d2 00 00 16 2e 50 12 20 00 55 14 00 00 78",
    );
    let now = Instant::now();
    let mut table = TcpRewrite::new(LISTENER, PEER);
    let mut packet = Packet::parse(&mut outgoing).unwrap();
    assert_eq!(packet.flow(), ORIGINAL);
    assert!(table.rewrite(&mut packet, now));
    assert_eq!(
        packet.bytes(),
        fixed(
            "45 00 00 2f 00 91 40 00 40 06 ae 1c c6 13 ff fa c6 13 ff f9
        c0 00 5b a0 00 00 04 d2 00 00 16 2e 60 02 20 00 f1 03 00 00 02 04 05 b4 61 62 63"
        )
    );
    assert_eq!(table.original(packet.flow().source, now), Some(ORIGINAL));

    let mut packet = Packet::parse(&mut reply).unwrap();
    assert!(table.rewrite(&mut packet, now));
    assert_eq!(
        packet.bytes(),
        fixed(
            "45 00 00 29 00 91 40 00 40 06 2e 1c c6 13 80 01 c6 13 ff f9
        01 bb c3 51 00 00 04 d2 00 00 16 2e 50 12 20 00 2b a2 00 00 78"
        )
    );
}

#[test]
fn rfc1624_zero_checksum() {
    let sum = replace_words(u32::from(!0xdd2fu16), &[0x55, 0x55], &[0x32, 0x85]);
    assert_eq!(checksum(sum), 0x0000);
}

#[test]
fn parses_udp_and_rejects_bad_ipv4_and_transport_lengths() {
    let udp = fixed(
        "45 00 00 1f 00 91 00 00 40 11 00 00 c6 13 ff f9 c6 13 80 01
        c3 51 01 bb 00 0b 00 00 61 62 63",
    );
    let mut valid = udp.clone();
    let mut packet = Packet::parse(&mut valid).unwrap();
    assert_eq!(packet.flow(), ORIGINAL);
    assert_eq!(packet.udp_payload(), Some(b"abc".as_slice()));
    let mut table = TcpRewrite::new(LISTENER, PEER);
    assert!(!table.rewrite(&mut packet, Instant::now()));
    assert_eq!(packet.bytes(), udp);

    for (offset, value, why) in [
        (0, 0x46, "IPv4 options"),
        (0, 0x65, "IPv6"),
        (3, 30, "IP length shorter than frame"),
        (3, 32, "IP length longer than frame"),
        (6, 0x20, "first fragment with more to come"),
        (7, 0x01, "fragment with nonzero offset"),
        (9, 1, "unhandled protocol"),
        (25, 7, "UDP length below minimum"),
        (25, 10, "UDP length shorter than transport"),
        (25, 12, "UDP length longer than transport"),
    ] {
        let mut bad = udp.clone();
        bad[offset] = value;
        assert!(Packet::parse(&mut bad).is_none(), "{why}");
    }
    let mut header_only = udp[..20].to_vec();
    header_only[3] = 20;
    assert!(Packet::parse(&mut header_only).is_none());

    let tcp = fixed(
        "45 00 00 28 00 91 00 00 40 06 00 00 c6 13 ff f9 c6 13 80 01
        c3 51 01 bb 00 00 04 d2 00 00 16 2e 50 02 20 00 00 00 00 00",
    );
    for invalid_offset in [0x40, 0x60] {
        let mut bad = tcp.clone();
        bad[32] = invalid_offset;
        assert!(Packet::parse(&mut bad).is_none());
    }
    let mut short = tcp[..39].to_vec();
    short[3] = 39;
    assert!(Packet::parse(&mut short).is_none());
}

#[test]
fn udp_reply_restores_the_source_and_checksums() {
    let mut reply = Vec::new();
    assert!(udp_reply(ORIGINAL, b"abc", &mut reply));
    assert_eq!(
        reply,
        fixed(
            "45 00 00 1f 00 00 00 00 40 11 6e ac c6 13 80 01 c6 13 ff f9
            01 bb c3 51 00 0b 6a 46 61 62 63"
        )
    );
    let packet = Packet::parse(&mut reply).unwrap();
    assert_eq!(
        packet.flow(),
        Flow {
            source: DESTINATION,
            destination: APP
        }
    );
    assert_eq!(packet.udp_payload(), Some(b"abc".as_slice()));

    let oversized = vec![0; usize::from(u16::MAX) - IP_HEADER - UDP_HEADER + 1];
    assert!(!udp_reply(ORIGINAL, &oversized, &mut reply));
}

#[test]
fn icmp_unreachable_quotes_the_original_ip_and_udp_headers() {
    let mut udp = fixed(
        "45 00 00 1f 00 91 00 00 40 11 6e 1b c6 13 ff f9 c6 13 80 01
        c3 51 01 bb 00 0b 00 00 61 62 63",
    );
    let packet = Packet::parse(&mut udp).unwrap();
    assert_eq!(
        packet.udp_unreachable().as_slice(),
        fixed(
            "45 00 00 38 00 00 00 00 40 01 6e a3 c6 13 80 01 c6 13 ff f9
            03 03 37 e5 00 00 00 00 45 00 00 1f 00 91 00 00 40 11 6e 1b
            c6 13 ff f9 c6 13 80 01 c3 51 01 bb 00 0b 00 00"
        )
    );
}

#[test]
fn requires_an_initial_syn_and_matches_the_full_tuple() {
    let mut table = TcpRewrite::new(LISTENER, PEER);
    let now = Instant::now();
    assert!(tcp(ORIGINAL, TCP_ACK, &mut table, now).is_none());
    assert!(tcp(ORIGINAL, TCP_SYN | TCP_ACK, &mut table, now).is_none());
    let translated = tcp(ORIGINAL, TCP_SYN, &mut table, now).unwrap();
    assert_eq!(tcp(ORIGINAL, TCP_SYN, &mut table, now), Some(translated));
    let second = Flow {
        source: APP,
        destination: SocketAddrV4::new(SITE, 80),
    };
    let translated_second = tcp(second, TCP_SYN, &mut table, now).unwrap();
    assert_ne!(translated.source, translated_second.source);
    assert_eq!(table.original(translated_second.source, now), Some(second));
    assert_eq!(
        table.original(SocketAddrV4::new(LOCAL, translated.source.port()), now),
        None
    );

    let wrong_source = Flow {
        source: APP,
        destination: translated.source,
    };
    assert!(tcp(wrong_source, TCP_ACK, &mut table, now).is_none());
    let unknown_port = Flow {
        source: LISTENER,
        destination: SocketAddrV4::new(PEER, 61000),
    };
    assert!(tcp(unknown_port, TCP_ACK, &mut table, now).is_none());
}

#[test]
fn keeps_half_closed_flows_and_retires_completed_or_reset_flows() {
    let mut table = TcpRewrite::new(LISTENER, PEER);
    let start = Instant::now();
    let mapped = tcp(ORIGINAL, TCP_SYN, &mut table, start).unwrap().source;
    let reverse = Flow {
        source: LISTENER,
        destination: mapped,
    };
    assert!(tcp(ORIGINAL, TCP_FIN | TCP_ACK, &mut table, start).is_some());
    let closed = start + TCP_CLOSING * 2;
    assert!(tcp(reverse, TCP_ACK, &mut table, closed).is_some());
    assert!(tcp(reverse, TCP_FIN | TCP_ACK, &mut table, closed).is_some());
    let last_ack = closed + TCP_CLOSING / 2;
    assert!(tcp(ORIGINAL, TCP_ACK, &mut table, last_ack).is_some());
    let expired = closed + TCP_CLOSING;
    assert_eq!(table.original(mapped, expired), None);
    assert!(tcp(reverse, TCP_ACK, &mut table, expired).is_none());
    let new_mapped = tcp(ORIGINAL, TCP_SYN, &mut table, expired).unwrap().source;
    assert_ne!(mapped, new_mapped);
    let reset = Flow {
        source: LISTENER,
        destination: new_mapped,
    };
    assert!(tcp(reset, TCP_RST, &mut table, expired).is_some());
    assert_eq!(table.original(new_mapped, expired + TCP_CLOSING), None);
}

#[test]
fn full_table_refuses_new_flows_and_reclaims_expired_slots() {
    let mut table = TcpRewrite::new(LISTENER, PEER);
    let start = Instant::now();
    let first = tcp(ORIGINAL, TCP_SYN, &mut table, start).unwrap();
    for port in 1..MAX_CONNECTIONS as u16 {
        let flow = Flow {
            source: SocketAddrV4::new(LOCAL, port),
            destination: DESTINATION,
        };
        assert!(tcp(flow, TCP_SYN, &mut table, start).is_some());
    }
    let extra = Flow {
        source: SocketAddrV4::new(LOCAL, 50002),
        destination: DESTINATION,
    };
    assert!(tcp(extra, TCP_SYN, &mut table, start).is_none());
    let mid = start + TCP_IDLE / 2;
    assert_eq!(tcp(ORIGINAL, TCP_ACK, &mut table, mid), Some(first));
    assert!(tcp(extra, TCP_SYN, &mut table, start + TCP_IDLE).is_some());
    assert_eq!(
        table.original(first.source, start + TCP_IDLE),
        Some(ORIGINAL)
    );
    assert_eq!(table.ports.len(), 2);
    assert_eq!(table.mappings.len(), 2);
}
