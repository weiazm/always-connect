//! Which failed connections ask for a network snapshot (DESIGN §98.2): the
//! ones that never got an answer from the proxy server, once per outage.
use super::*;
use crate::network_snapshot::{Reason, REQUESTED};

const SITE: &str = "www.example.test";

fn requested() -> usize {
    REQUESTED.with_borrow_mut(|requested| {
        assert!(requested.iter().all(|reason| *reason == Reason::ProxyUnreachable));
        std::mem::take(requested).len()
    })
}

/// A peer that takes one connection, answers each read with the next of
/// `replies` and hangs up; None: nothing listens on the port.
fn peer(replies: Option<&'static [&'static [u8]]>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    if let Some(replies) = replies {
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            for reply in replies {
                let _ = stream.read(&mut [0u8; 1024]);
                let _ = stream.write_all(reply);
            }
            // Take the request that stays unanswered, so that closing sends no reset.
            if !replies.is_empty() { let _ = stream.read(&mut [0u8; 1024]); }
        });
    }
    port
}

fn server(kind: Kind, port: u16) -> Server {
    Server { kind, host: "127.0.0.1".into(), port, auth: Some(("user".into(), "password".into())), via_cisco: false, bind_interface: None }
}

fn one_proxy() -> Arc<Routing> {
    Routing::new(Table::parse(&["proxy:0 socks5 127.0.0.1 1", "via:0:full:www.example.test"]))
}

/// Snapshots asked for after one TCP connection through this peer failed.
fn after_tcp(kind: Kind, replies: Option<&'static [&'static [u8]]>) -> usize {
    let routing = one_proxy();
    let (_, failure) = open_through_classified(&server(kind, peer(replies)), &Target::Name(SITE.into()), 443).unwrap_err();
    routing.record_failure(0, routing.health_tag(&routing.table(), 0), &failure);
    requested()
}

#[test]
fn a_server_that_never_answers_asks_for_a_snapshot() {
    assert_eq!(after_tcp(Kind::Socks5, None), 1);
    assert_eq!(after_tcp(Kind::Http, None), 1);
    assert_eq!(after_tcp(Kind::Socks5, Some(&[])), 1, "it hangs up on the greeting");
    // What the managed engine reports about its own server.
    assert_eq!(after_tcp(Kind::Socks5, Some(&[&[5, 0], &[5, 0x83, 0, 1]])), 1);
    assert_eq!(after_tcp(Kind::Socks5, Some(&[&[5, 0], &[5, 0x84, 0, 1]])), 1);

    let routing = one_proxy();
    let failure = udp_associate(&server(Kind::Socks5, peer(None))).unwrap_err();
    routing.record_failure(0, routing.health_tag(&routing.table(), 0), &failure);
    assert_eq!(requested(), 1, "UDP");
}

#[test]
fn a_server_that_answers_does_not() {
    assert_eq!(after_tcp(Kind::Socks5, Some(&[&[5, 2], &[1, 1]])), 0, "wrong password");
    assert_eq!(after_tcp(Kind::Socks5, Some(&[&[5, 0xff]])), 0, "no login accepted");
    for code in [&[5u8, 1, 0, 1], &[5, 2, 0, 1], &[5, 3, 0, 1], &[5, 4, 0, 1], &[5, 5, 0, 1], &[5, 6, 0, 1],
                 &[5, 0x81, 0, 1], &[5, 0x82, 0, 1], &[5, 0x85, 0, 1]] {
        let replies: &'static [&'static [u8]] = Box::leak(Box::new([&[5u8, 0][..], &code[..]]));
        assert_eq!(after_tcp(Kind::Socks5, Some(replies)), 0, "SOCKS5 reply {:#x}", code[1]);
    }
    assert_eq!(after_tcp(Kind::Socks5, Some(&[&[5, 0]])), 0, "it hangs up on the site");
    for reply in [&b"HTTP/1.1 407 Login\r\n\r\n"[..], b"HTTP/1.1 502 Bad Gateway\r\n\r\n", b"HTTP/1.1 504 Timeout\r\n\r\n"] {
        let replies: &'static [&'static [u8]] = Box::leak(Box::new([reply]));
        assert_eq!(after_tcp(Kind::Http, Some(replies)), 0, "{}", String::from_utf8_lossy(reply));
    }
}

#[test]
fn one_outage_asks_once() {
    let routing = Routing::new(Table::parse(&[
        "proxyhealth:0 00000000-0000-0000-0000-000000000001", "proxyhealth:1 00000000-0000-0000-0000-000000000002",
        "proxy:0 socks5 127.0.0.1 1", "via:0:full:www.example.test",
        "proxy:1 socks5 127.0.0.1 2", "via:1:full:other.example.test",
    ]));
    let tag = |n| routing.health_tag(&routing.table(), n);
    let unreachable = Failure { reason: "连不上服务器".into(), server_unreachable: true };
    let site = Failure::from("代理那边找不到这个网站");
    let fail = |n, failure: &Failure| { routing.record_failure(n, tag(n), failure); requested() };

    assert_eq!(fail(0, &site), 0);
    assert_eq!(fail(0, &unreachable), 1, "also right after a site failed");
    assert_eq!(fail(0, &unreachable), 0);
    assert_eq!(fail(0, &site), 0);
    assert_eq!(fail(0, &unreachable), 0);
    assert_eq!(fail(1, &unreachable), 1, "each proxy on its own");
    routing.record_for(0, tag(0), None);
    assert_eq!(fail(0, &unreachable), 1, "it worked in between");

    let old = tag(0);
    routing.reset_health();
    routing.record_failure(0, old, &unreachable);
    assert_eq!(requested(), 0, "a result from the previous network");
}

/// The relay's threads report what they saw: the flag that asks for a snapshot.
#[test]
fn the_relay_reports_servers_out_of_reach() {
    let dead = [peer(None), peer(None), peer(None), peer(None)];
    let rig = rig(&[
        format!("proxy:0 socks5 127.0.0.1 {}", dead[0]), "via:0:full:socks.example.test".into(),
        format!("proxy:1 http 127.0.0.1 {}", dead[1]), "via:1:full:http.example.test".into(),
        // Tried after proxy 0 for the same site.
        format!("proxy:2 socks5 127.0.0.1 {}", dead[2]), "via:2:full:socks.example.test".into(),
        format!("proxy:3 socks5 127.0.0.1 {}", dead[3]), "via:3:full:udp.example.test".into(),
    ]);
    refused(rig.try_open("socks.example.test", 443));
    refused(rig.try_open("http.example.test", 443));
    let address = rig.routing.answer("udp.example.test").unwrap();
    let _ = udp_tries(&rig.udp(SocketAddrV4::new(address, 443)), b"hello", 2);
    let deadline = Instant::now() + Duration::from_secs(5);
    let reported = || {
        let health = rig.routing.health.lock().unwrap();
        (0..4).map(|n| health.get(&n).is_some_and(|entry| entry.unreachable)).collect::<Vec<_>>()
    };
    while reported() != [true; 4] && Instant::now() < deadline { std::thread::sleep(Duration::from_millis(20)); }
    assert_eq!(reported(), [true; 4]);
}
