use super::*;
use crate::egress_gate::{Gate, GateConfig, Out, Step, Verdict};
use serde_json::{json, Value};
use std::time::Instant;

// Example names, documentation addresses and user-assigned country codes
// (ZZ, YY) only.

fn resp(status: u16, body: &str) -> Response {
    Response { status, headers: Vec::new(), body: body.as_bytes().to_vec() }
}

fn rule(id: u32, sites: &[&str], expect: &[&str]) -> Group {
    Group {
        id, name: format!("Rule {id}"), enabled: true,
        sites: sites.iter().map(|s| s.to_string()).collect(),
        expect: expect.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    }
}

fn cfg() -> EgressConfig {
    // No background refresh here: these tests count probes (§66.31 has its own).
    EgressConfig { enabled: true, prefetch: Some(0), groups: vec![Group { unverified: Unverified::Allow, ..rule(1, &["a.example"], &["ZZ"]) }, Group { enabled: false, ..rule(2, &["d.example"], &["ZZ"]) }], ..Default::default() }
}

#[test]
fn relay_exceptions_leave_other_protection_rules_and_remaining_addresses_eligible() {
    let cfg: EgressConfig = serde_json::from_str(r#"{"enabled":true,"groups":[
        {"id":1,"name":"broad","enabled":true,"sites":["example.test","198.51.100.0/24"],
         "exceptions":["full:login.example.test","198.51.100.7/32"],"expect":["ZZ"]},
        {"id":2,"name":"login","enabled":true,"sites":["full:login.example.test"],"expect":["ZZ"]}
    ]}"#).unwrap();
    assert!(cfg.valid());
    let sites = cfg.protected_sites();
    let skip = "198.51.100.7".parse().unwrap();
    let keep = "198.51.100.8".parse().unwrap();
    assert_eq!(sites.group_for_target("login.example.test", keep), Some(2));
    assert_eq!(sites.group_for_target("main.example.test", skip), None);
    assert_eq!(sites.group_for_target("main.example.test", keep), Some(1));
    assert_eq!(sites.group_for_target("unknown.test", skip), None);
    let ctl = Controller::in_process(cfg, Arc::new(|_, _| None)).unwrap();
    let gate = ctl.relay_gate();
    assert_eq!(gate.protects_target("login.example.test", &[keep]), Some(2));
    assert_eq!(gate.protects_target("main.example.test", &[skip]), None);
    assert_eq!(gate.protects_target("main.example.test", &[skip, keep]), Some(1));
}

#[test]
fn trace_answers_give_country_and_address() {
    assert_eq!(read_trace(&resp(200, "fl=1\nip=198.51.100.7\nloc=zz\ncolo=XYZ\n")), Ok(("ZZ".into(), Some("198.51.100.7".into()))));
    assert_eq!(read_trace(&resp(200, "loc=ZZ\nip=not-an-address\n")), Ok(("ZZ".into(), None)));
    assert!(read_trace(&resp(404, "not found")).is_err());
    assert!(read_trace(&resp(200, "<html>")).is_err());
    assert!(read_trace(&resp(200, "loc=ZZZ\n")).is_err());
    assert!(trace_request("a.example").starts_with("GET /cdn-cgi/trace HTTP/1.1\r\nHost: a.example\r\n"));
}

#[test]
fn chunked_bodies_are_joined() {
    let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nloc=\r\n2\r\nZZ\r\n0\r\n\r\n";
    let r = parse_response(raw).unwrap();
    assert_eq!(r.body, b"loc=ZZ");
}

#[test]
fn rules_are_sites_and_countries() {
    assert!(cfg().valid());
    assert!(cfg().active());
    let mut no_country = cfg();
    no_country.groups[0].expect.clear();
    assert!(!no_country.valid(), "an enabled rule with sites needs a country");
    no_country.groups[0].enabled = false;
    assert!(no_country.valid(), "a paused rule may be unfinished");
    for bad in [&["not a host"][..], &["localhost"], &["a..example"]] {
        let mut c = cfg();
        c.groups[0].sites = bad.iter().map(|s| s.to_string()).collect();
        assert!(!c.valid(), "{bad:?}");
    }
    let mut lower = cfg();
    lower.groups[0].expect = vec!["zz".into()];
    assert!(!lower.valid());
    let mut twice = cfg();
    twice.groups[1].id = 1;
    assert!(!twice.valid());
    let mut many = cfg();
    many.groups = (0..17).map(|i| rule(i, &["a.example"], &["ZZ"])).collect();
    assert!(!many.valid());
    let off = EgressConfig { enabled: false, ..cfg() };
    assert!(!off.active() && off.site_groups().is_empty());
    assert_eq!(cfg().site_groups(), vec![SiteGroup { id: 1, sites: vec!["a.example".into()] }]);
}

#[test]
fn rules_saved_with_website_members_become_sites() {
    let old: EgressConfig = serde_json::from_value(json!({
        "enabled": true, "blockUnidentifiedWeb": true, "methods": [],
        "groups": [{"id": 3, "name": "Old", "enabled": true, "expect": ["ZZ"], "cidrs": ["203.0.113.0/24"],
            "members": [{"pattern": "a.example"}, {"pattern": "*.a.example"}, {"pattern": "*.B.example", "method": "trace"},
                        {"pattern": "geosite:example"}]}]
    })).unwrap();
    assert_eq!(old.groups[0].sites, vec!["a.example".to_string(), "b.example".into()]);
    assert!(old.valid());
    let saved = serde_json::to_value(&old).unwrap();
    assert_eq!(saved, json!({"enabled": true, "groups": [{"id": 3, "name": "Old", "enabled": true,
        "sites": ["a.example", "b.example"], "expect": ["ZZ"], "unverified": "whenWrong"}]}));
    let explicit: Group = serde_json::from_value(json!({"id": 4, "sites": ["c.example"], "members": [{"pattern": "a.example"}]})).unwrap();
    assert_eq!(explicit.sites, vec!["c.example".to_string()], "sites win over old members");
}

#[test]
fn records_open_once_close_on_recovery_and_keep_ten() {
    let mut st = Status::default();
    let g = rule(1, &["a.example"], &["ZZ"]);
    let wrong = Observation { host: "a.example".into(), country: Some("YY".into()), ..Default::default() };
    let right = Observation { country: Some("ZZ".into()), ..wrong.clone() };
    st.apply(&g, &wrong, vec![wrong.clone()], 1.0);
    st.apply(&g, &wrong, vec![wrong.clone()], 2.0);
    assert_eq!(st.records.len(), 1);
    assert_eq!(st.groups[0].state, "blocked");
    assert_eq!(serde_json::to_value(&st.groups[0].sites[0]).unwrap()["state"], "blocked");
    st.apply(&g, &right, Vec::new(), 3.0);
    assert_eq!(st.records[0].ended, Some(3.0));
    assert_eq!(st.groups[0].state, "ok");
    for i in 0..12 {
        st.apply(&g, &wrong, vec![wrong.clone()], 10.0 + i as f64);
        st.apply(&g, &right, Vec::new(), 10.5 + i as f64);
    }
    assert_eq!(st.records.len(), MAX_RECORDS);
}

// ------------------------------------------------------------- controller

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!("ac-egress-{}-{}", std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Probes answer with the country set for each server address.
fn exits(map: &[(&str, Option<&str>)]) -> (ProbeHook, Arc<Mutex<Vec<ProbeRequest>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let map: HashMap<IpAddr, Option<String>> = map.iter().map(|(ip, c)| (ip.parse().unwrap(), c.map(str::to_string))).collect();
    let hook: ProbeHook = Arc::new(move |r: &ProbeRequest, peer| {
        log.lock().unwrap().push(r.clone());
        *peer = r.connect_ip;
        let country = map.get(&r.connect_ip?)?.as_ref()?;
        Some(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nip=192.0.2.200\nloc={country}\n").into_bytes())
    });
    (hook, seen)
}

struct Peer {
    stream: UnixStream,
    reader: BufReader<UnixStream>,
}

impl Peer {
    fn connect(sock: &Path) -> (Peer, Value) {
        let stream = UnixStream::connect(sock).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut peer = Peer { reader: BufReader::new(stream.try_clone().unwrap()), stream };
        let first = peer.read();
        peer.send(json!({"up": {"ifname": "utun9"}}));
        (peer, first)
    }

    fn send(&mut self, frame: Value) {
        writeln!(self.stream, "{frame}").unwrap();
    }

    fn read(&mut self) -> Value {
        let mut line = String::new();
        assert_ne!(self.reader.read_line(&mut line).unwrap(), 0);
        serde_json::from_str(&line).unwrap()
    }

    fn check(&mut self, group: u32, host: &str, ip: &str, id: u64) -> Value {
        self.send(json!({"check": {"group": group, "host": host, "ip": ip, "port": 443, "requestId": id}}));
        let answer = self.read();
        assert_eq!(answer["verdict"]["requestId"], id);
        answer["verdict"].clone()
    }
}

fn status(ctl: &Controller) -> Value {
    serde_json::from_str(&ctl.status_json()).unwrap()
}

#[test]
fn the_controller_checks_each_connections_own_server() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let (hook, seen) = exits(&[("192.0.2.1", Some("ZZ")), ("192.0.2.2", Some("YY")), ("192.0.2.3", None)]);
    let ctl = Controller::start(&sock, cfg(), hook).unwrap();
    let (mut gate, first) = Peer::connect(&sock);
    assert_eq!(first, json!({"probe_alpn": ctl.marker(), "groups": [{"id": 1, "sites": ["a.example"]}]}));

    let allowed = gate.check(1, "www.a.example", "192.0.2.1", 1);
    assert_eq!(allowed["result"], "allow");
    assert!(allowed["evidenceAtMs"].as_u64().is_some_and(|at| at > 0));
    {
        let r = &seen.lock().unwrap()[0];
        assert_eq!((r.host.as_str(), r.connect_ip, r.port), ("www.a.example", Some("192.0.2.1".parse().unwrap()), 443));
        assert_eq!(r.alpn, vec!["http/1.1".to_string(), ctl.marker()]);
        assert_eq!(r.interface, "utun9");
        assert!(r.request.starts_with("GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.a.example\r\n"));
    }
    assert_eq!(status(&ctl)["groups"][0]["state"], "ok");

    // Another server of the same site exits elsewhere: only it is blocked.
    assert_eq!(gate.check(1, "a.example", "192.0.2.2", 2)["result"], "block");
    let st = status(&ctl);
    assert_eq!(st["groups"][0]["state"], "blocked");
    assert_eq!(st["groups"][0]["observed"][0]["peerAddress"], "192.0.2.2");
    assert_eq!(st["groups"][0]["observed"][0]["country"], "YY");
    assert!(st["groups"][0]["observed"][0]["approvalId"].is_string());
    assert_eq!(st["records"][0]["host"], "a.example");
    assert!(st["records"][0]["ended"].is_null());
    assert_eq!(gate.check(1, "a.example", "192.0.2.1", 3)["result"], "allow");
    assert_eq!(status(&ctl)["groups"][0]["state"], "blocked", "the wrong server is still known");
    assert_eq!(gate.check(1, "b.a.example", "192.0.2.2", 31)["result"], "block");
    let st = status(&ctl);
    assert_eq!(st["records"].as_array().unwrap().len(), 1, "one record per block episode");
    assert_eq!(st["records"][0]["observed"], st["groups"][0]["observed"], "the record lists the current wrong exits");
    assert_eq!(st["records"][0]["observed"].as_array().unwrap().len(), 2);

    // Unreadable exit: best effort, let through and counted.
    assert_eq!(gate.check(1, "a.example", "192.0.2.3", 4)["result"], "unverified");
    assert_eq!(status(&ctl)["groups"][0]["unverifiedCount"], 1);

    // Paused, unknown or uncovered: refused without probing.
    let probes = seen.lock().unwrap().len();
    assert_eq!(gate.check(2, "d.example", "192.0.2.1", 5)["result"], "block");
    assert_eq!(gate.check(9, "a.example", "192.0.2.1", 6)["result"], "block");
    assert_eq!(gate.check(1, "b.example", "192.0.2.1", 7)["result"], "block");
    assert_eq!(seen.lock().unwrap().len(), probes);

    // Denial counts from the gate.
    gate.send(json!({"denied": [{"group": 1, "count": 2, "hosts": [{"host": "a.example", "count": 2}], "lastHost": "a.example"}]}));
    gate.send(json!({"denied": [{"group": 1, "count": 2, "hosts": [{"host": "a.example", "count": 2}], "lastHost": "a.example"}]}));
    assert_eq!(gate.check(1, "a.example", "192.0.2.1", 8)["result"], "allow");
    let st = status(&ctl);
    assert_eq!(st["groups"][0]["blockedCount"], 2, "cumulative reports are not counted twice");
    assert_eq!(st["groups"][0]["lastBlockedHost"], "a.example");
    assert_eq!(st["groups"][0]["lastBlockedCountry"], "YY");
    drop(ctl);
    assert!(!sock.exists(), "socket removed on stop");
}

#[test]
fn approving_a_country_and_rechecking_clear_a_block() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let (hook, _) = exits(&[("192.0.2.2", Some("YY"))]);
    let ctl = Controller::start(&sock, cfg(), hook).unwrap();
    let (mut gate, _) = Peer::connect(&sock);
    assert_eq!(gate.check(1, "a.example", "192.0.2.2", 1)["result"], "block");
    let st = status(&ctl);
    let record = st["records"][0].clone();
    let evidence: Observation = serde_json::from_value(st["groups"][0]["observed"][0].clone()).unwrap();
    let started = record["started"].as_f64().unwrap();

    // A recheck probes the same server again; still wrong.
    let job = ctl.recheck_job(1).expect("a failing server to recheck");
    assert!(ctl.recheck_job(1).is_none(), "one recheck at a time");
    assert!(job());
    assert_eq!(status(&ctl)["groups"][0]["state"], "blocked");
    assert_eq!(status(&ctl)["groups"][0]["observed"][0]["approvalId"], st["groups"][0]["observed"][0]["approvalId"],
               "the same wrong exit keeps its approval");

    // Only the current observation, record and configuration approve.
    let other = Observation { peer_address: Some("192.0.2.9".parse().unwrap()), ..evidence.clone() };
    assert!(ctl.allow_country(&cfg(), 1, started, "YY", &other).is_none());
    assert!(ctl.allow_country(&cfg(), 1, started + 1.0, "YY", &evidence).is_none());
    assert!(ctl.allow_country(&cfg(), 1, started, "XX", &evidence).is_none());
    assert!(ctl.allow_country(&EgressConfig::default(), 1, started, "YY", &evidence).is_none());
    let updated = ctl.allow_country(&cfg(), 1, started, "YY", &evidence).unwrap();
    assert_eq!(updated.groups[0].expect, vec!["ZZ".to_string(), "YY".into()]);
    assert_eq!(gate.read()["groups"][0]["id"], 1);
    assert_eq!(gate.read(), json!({"invalidate": true}));
    let st = status(&ctl);
    assert_eq!(st["groups"][0]["state"], "ok");
    assert!(st["records"][0]["ended"].is_number());
    assert!(ctl.recheck_job(1).is_none(), "nothing left to recheck");
    assert_eq!(gate.check(1, "a.example", "192.0.2.2", 2)["result"], "allow");
}

#[test]
fn editing_a_rule_drops_failures_it_no_longer_covers_and_retires_running_checks() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let (hook, _) = exits(&[("192.0.2.2", Some("YY"))]);
    let ctl = Controller::start(&sock, cfg(), hook).unwrap();
    let (mut gate, _) = Peer::connect(&sock);
    assert_eq!(gate.check(1, "a.example", "192.0.2.2", 1)["result"], "block");
    let mut edited = cfg();
    edited.groups[0].sites = vec!["c.example".into()];
    ctl.update(edited.clone());
    assert_eq!(gate.read(), json!({"probe_alpn": ctl.marker(), "groups": [{"id": 1, "sites": ["c.example"]}]}));
    assert_eq!(gate.read(), json!({"invalidate": true}));
    assert_eq!(status(&ctl)["groups"][0]["state"], "ok");
    edited.groups[0].enabled = false;
    ctl.update(edited);
    gate.read();
    gate.read();
    assert!(status(&ctl)["groups"].as_array().unwrap().is_empty());
}

#[test]
fn a_probe_started_before_a_rule_change_cannot_release_a_connection() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let (entered_tx, entered) = std::sync::mpsc::channel();
    let (resume, resume_rx) = std::sync::mpsc::channel::<()>();
    let resume_rx = Mutex::new(resume_rx);
    let hook: ProbeHook = Arc::new(move |_: &ProbeRequest, _| {
        let _ = entered_tx.send(());
        let _ = resume_rx.lock().unwrap().recv_timeout(Duration::from_secs(5));
        Some(b"HTTP/1.1 200 OK\r\n\r\nloc=ZZ\n".to_vec())
    });
    let ctl = Controller::start(&sock, cfg(), hook).unwrap();
    let (mut gate, _) = Peer::connect(&sock);
    gate.send(json!({"check": {"group": 1, "host": "a.example", "ip": "192.0.2.1", "port": 443, "requestId": 1}}));
    entered.recv_timeout(Duration::from_secs(5)).unwrap();
    assert_eq!(status(&ctl)["checking"], json!([1]));
    ctl.invalidate();
    resume.send(()).unwrap();
    assert_eq!(gate.read(), json!({"invalidate": true}));
    gate.stream.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    let mut line = String::new();
    assert!(gate.reader.read_line(&mut line).is_err(), "no verdict after the invalidation: {line}");
}

/// The gate and the controller together, over the real socket.
#[test]
fn a_gate_and_its_controller_release_only_allowed_exits() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let (hook, _) = exits(&[("198.51.100.1", Some("ZZ")), ("198.51.100.2", Some("YY")), ("198.51.100.3", None)]);
    let ctl = Controller::start(&sock, cfg(), hook).unwrap();
    let (mut peer, first) = Peer::connect(&sock);
    let groups: Vec<SiteGroup> = serde_json::from_value(first["groups"].clone()).unwrap();
    let mut gate = Gate::new(GateConfig { probe_alpn: ctl.marker().into_bytes(), ..GateConfig::default() }, ProtectedSites::new(&groups));
    let now = Instant::now();
    let connect = |gate: &mut Gate, peer: &mut Peer, last: u8, sport: u16, host: &str| -> Vec<Out> {
        let tcp = |flags: u8, seq: u32, payload: &[u8]| {
            let mut p = vec![0u8; 40];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&((40 + payload.len()) as u16).to_be_bytes());
            p[9] = 6;
            p[12..20].copy_from_slice(&[10, 0, 0, 2, 198, 51, 100, last]);
            p[20..22].copy_from_slice(&sport.to_be_bytes());
            p[22..24].copy_from_slice(&443u16.to_be_bytes());
            p[24..28].copy_from_slice(&seq.to_be_bytes());
            p[32] = 0x50;
            p[33] = flags;
            p.extend_from_slice(payload);
            p
        };
        assert_eq!(gate.outbound(&tcp(0x02, 1, &[]), now), Step::Forward);
        let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(gate.outbound(&tcp(0x18, 2, request.as_bytes()), now), Step::Consumed);
        let out = gate.drain();
        let [Out::Check { group, host, destination, request_id }] = out.as_slice() else { panic!("{out:?}") };
        let (group, request_id) = (*group, *request_id);
        let answer = peer.check(group, host, &destination.ip().to_string(), request_id.get());
        let result = match answer["result"].as_str() {
            Some("allow") => Verdict::Allow { evidence_at_ms: answer["evidenceAtMs"].as_u64().unwrap() },
            Some("unverified") => Verdict::Unverified,
            _ => Verdict::Block,
        };
        gate.verdict(group, request_id, result, now);
        let mut out = Vec::new();
        for action in gate.drain() {
            match action {
                Out::SendChecked(id) => gate.send_checked(id, now, |packets| {
                    out.extend(packets.iter().cloned().map(Out::ToTunnel));
                    true
                }),
                other => out.push(other),
            }
        }
        out
    };
    assert!(matches!(connect(&mut gate, &mut peer, 1, 40001, "a.example").as_slice(), [Out::ToTunnel(_)]));
    assert!(matches!(connect(&mut gate, &mut peer, 2, 40002, "www.a.example").as_slice(), [Out::ToHost(_)]));
    assert!(matches!(connect(&mut gate, &mut peer, 3, 40003, "a.example").as_slice(), [Out::ToTunnel(_)]));
    let st = status(&ctl);
    assert_eq!((st["groups"][0]["state"].as_str(), st["groups"][0]["unverifiedCount"].as_u64()), (Some("blocked"), Some(1)));
}


#[test]
fn unknown_exits_follow_each_rules_policy_and_never_approve_a_nameless_server() {
    let mut config = cfg();
    config.groups[0].sites.push("192.0.2.0/24".into());
    config.groups[0].unverified = Unverified::WhenWrong;
    let allow_wrong = Arc::new(AtomicBool::new(false));
    let probes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hook: ProbeHook = {
        let allow_wrong = allow_wrong.clone();
        let probes = probes.clone();
        Arc::new(move |request, _| {
            probes.fetch_add(1, Ordering::Relaxed);
            match request.host.as_str() {
                "wrong.example" => {
                    let country = if allow_wrong.load(Ordering::Relaxed) { "ZZ" } else { "YY" };
                    Some(format!("HTTP/1.1 200 OK\r\n\r\nloc={country}\n").into_bytes())
                },
                _ => None,
            }
        })
    };
    let dir = TestDirectory::new();
    let path = dir.0.join("control");
    let ctl = Controller::start(&path, config.clone(), hook).unwrap();
    let (mut gate, _) = Peer::connect(&path);
    assert_eq!(gate.check(1, "", "192.0.2.3", 1)["result"], "unverified");
    assert_eq!(probes.load(Ordering::Relaxed), 0);
    assert_eq!(gate.check(1, "wrong.example", "192.0.2.2", 2)["result"], "block");
    assert_eq!(gate.check(1, "", "192.0.2.3", 3)["result"], "block");
    assert_eq!(status(&ctl)["groups"][0]["observed"].as_array().unwrap().len(), 1);
    allow_wrong.store(true, Ordering::Relaxed);
    assert!(ctl.recheck_job(1).unwrap()());
    assert_eq!(gate.check(1, "", "192.0.2.3", 4)["result"], "unverified");
    assert_eq!(status(&ctl)["groups"][0]["unverifiedCount"], 2);
    assert!(status(&ctl)["records"][0]["ended"].is_number());

    config.groups[0].unverified = Unverified::Block;
    ctl.update(config.clone());
    assert!(gate.read()["groups"].is_array());
    assert_eq!(gate.read()["invalidate"], true);
    assert_eq!(gate.check(1, "", "192.0.2.3", 5)["result"], "block");
    let status_before = status(&ctl);
    let observation = &status_before["groups"][0]["observed"][0];
    assert_eq!(observation["host"], "");
    assert_eq!(observation["peerAddress"], "192.0.2.3");
    assert!(observation["country"].is_null() && observation["approvalId"].is_null());
    assert!(ctl.recheck_job(1).unwrap()());
    assert_eq!(probes.load(Ordering::Relaxed), 2);
    assert_eq!(status(&ctl)["groups"][0]["state"], "blocked");

    config.groups[0].unverified = Unverified::Allow;
    ctl.update(config);
    assert!(gate.read()["groups"].is_array());
    assert_eq!(gate.read()["invalidate"], true);
    assert_eq!(gate.check(1, "", "192.0.2.3", 6)["result"], "unverified");
    assert_eq!(gate.check(1, "", "198.51.100.3", 7)["result"], "block", "outside every range");
    assert!(ctl.recheck_job(1).is_none());
    assert_eq!(status(&ctl)["groups"][0]["state"], "ok");
}

#[test]
fn a_wrong_cloudflare_entry_is_bypassed_by_one_verified_for_the_name() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let (hook, seen) = exits(&[("104.16.0.1", Some("ZZ")), ("104.16.0.2", Some("YY"))]);
    let config = EgressConfig { enabled: true, prefetch: Some(0), groups: vec![Group { unverified: Unverified::WhenWrong, ..rule(1, &["a.example"], &["ZZ"]) }], ..Default::default() };
    let ctl = Controller::start(&sock, config.clone(), hook).unwrap();
    let (mut gate, _) = Peer::connect(&sock);
    let right: std::net::Ipv4Addr = "104.16.0.1".parse().unwrap();
    let wrong: std::net::Ipv4Addr = "104.16.0.2".parse().unwrap();
    assert_eq!(gate.check(1, "www.a.example", "104.16.0.1", 1)["result"], "allow");
    assert_eq!(ctl.steer("www.a.example", &[right]), None, "a good answer stays as it is");
    assert_eq!(gate.check(1, "x.a.example", "104.16.0.2", 2)["result"], "block");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while status(&ctl)["groups"][0]["state"] != "ok" {
        assert!(std::time::Instant::now() < deadline, "no verified entry found: {}", ctl.status_json());
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(seen.lock().unwrap().iter().any(|r| r.host == "x.a.example" && r.connect_ip == Some(IpAddr::V4(right))),
            "the search probes the name itself at the other entry");
    assert_eq!(status(&ctl)["groups"][0]["steered"], json!(["x.a.example"]));
    assert!(status(&ctl)["records"][0]["ended"].is_number(), "the bypassed wrong entry no longer holds the block");
    assert_eq!(ctl.steer("x.a.example", &[wrong]), Some(vec![right]));
    assert_eq!(ctl.steer("b.example", &[wrong]), None, "only protected names");
    assert_eq!(gate.check(1, "x.a.example", "104.16.0.2", 3)["result"], "block", "the gate still checks the wrong entry");
    ctl.invalidate();
    assert_eq!(ctl.steer("x.a.example", &[wrong]), Some(vec![right]),
               "a network change, wake-up or reconnect keeps the observed exits (§113)");
    ctl.update(EgressConfig { prefetch: Some(1), ..config });
    // `steer` uses `try_lock` so DNS never blocks; right after `update` wakes
    // the refresh worker, wait briefly for the worker to release `state`.
    let steer_deadline = std::time::Instant::now() + Duration::from_secs(2);
    let steered = loop {
        if let Some(ips) = ctl.steer("x.a.example", &[wrong]) {
            break Some(ips);
        }
        if std::time::Instant::now() >= steer_deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(steered, Some(vec![right]),
               "each tunnel launch sends the configuration again: the observed exits stay");
}

#[test]
fn a_sibling_name_is_steered_before_its_first_connection_without_other_traffic() {
    // §113: x.a.example was refused at the wrong entry and no other site was
    // opened since. y.a.example resolves to the same entry: the search starts
    // from the DNS answer, tries an entry another protected answer carried,
    // and the next answer points there, before any connection of y is refused.
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let (hook, seen) = exits(&[("104.16.0.1", Some("ZZ")), ("104.16.0.2", Some("YY"))]);
    let config = EgressConfig { enabled: true, prefetch: Some(0), groups: vec![Group { unverified: Unverified::WhenWrong, ..rule(1, &["a.example"], &["ZZ"]) }], ..Default::default() };
    let ctl = Controller::start(&sock, config, hook).unwrap();
    let (mut gate, _) = Peer::connect(&sock);
    let right: std::net::Ipv4Addr = "104.16.0.1".parse().unwrap();
    let wrong: std::net::Ipv4Addr = "104.16.0.2".parse().unwrap();
    assert_eq!(gate.check(1, "x.a.example", "104.16.0.2", 1)["result"], "block");
    // steer() never waits: right after the check the controller can still be
    // busy, and an answer it skipped is not remembered.
    while !ctl.shared.state.lock().unwrap().ledger.candidates(&rule(1, &["a.example"], &["ZZ"]), "y.a.example", std::time::Instant::now()).contains(&right) {
        assert_eq!(ctl.steer("www.a.example", &[right]), None, "unknown exit: the answer stays");
    }
    ctl.invalidate();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        if ctl.steer("y.a.example", &[wrong]) == Some(vec![right]) { break; }
        assert!(std::time::Instant::now() < deadline, "no entry found for the sibling: {}", ctl.status_json());
        std::thread::sleep(Duration::from_millis(20));
    }
    let probes = seen.lock().unwrap();
    assert!(probes.iter().any(|r| r.host == "y.a.example" && r.connect_ip == Some(IpAddr::V4(right))));
    assert!(!probes.iter().any(|r| r.host == "y.a.example" && r.connect_ip == Some(IpAddr::V4(wrong))),
            "the entry known wrong is not probed again");
}

#[test]
fn a_rule_whose_site_lists_are_not_downloaded_yet_is_accepted_and_protects_nothing() {
    let cfg: EgressConfig = serde_json::from_str(r#"{"enabled":true,"groups":[{"id":5,"name":"lists","enabled":true,
        "sites":["geosite:example"],"matches":[],"expect":["ZZ"],"unverified":"whenWrong"}]}"#).unwrap();
    assert!(cfg.valid(), "an empty expansion must not refuse the settings (and with them the VPN)");
    assert!(cfg.active(), "the rule stays on, so the lists apply without reconnecting once they arrive");
    let sites = cfg.protected_sites();
    assert_eq!(sites.group_for_target("www.example.com", "192.0.2.1".parse().unwrap()), None);
}

#[test]
fn a_busy_server_is_refreshed_in_the_background_and_new_connections_do_not_wait() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let (hook, seen) = exits(&[("192.0.2.10", Some("ZZ")), ("192.0.2.11", Some("ZZ"))]);
    let config = EgressConfig { enabled: true, prefetch: Some(1), groups: vec![rule(1, &["a.example"], &["ZZ"])], ..Default::default() };
    let ctl = Controller::start(&sock, config, hook).unwrap();
    let (mut gate, _) = Peer::connect(&sock);
    let probes = |host: &str| seen.lock().unwrap().iter().filter(|r| r.host == host).count();
    // Two connections to one server, one to another: the first is busier.
    assert_eq!(gate.check(1, "www.a.example", "192.0.2.10", 1)["result"], "allow");
    assert_eq!(gate.check(1, "www.a.example", "192.0.2.10", 2)["result"], "allow", "a young result is reused");
    assert_eq!(probes("www.a.example"), 1, "the second connection did not wait for another probe");
    assert_eq!(gate.check(1, "b.a.example", "192.0.2.11", 3)["result"], "allow");
    // Only the top server (limit 1) is refreshed in the background.
    let deadline = Instant::now() + Duration::from_secs(5);
    while probes("www.a.example") < 2 {
        assert!(Instant::now() < deadline, "the busy server was not refreshed: {} probes", probes("www.a.example"));
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(probes("b.a.example"), 1, "the less busy server is not refreshed beyond the limit");
    let answered = Instant::now();
    assert_eq!(gate.check(1, "www.a.example", "192.0.2.10", 4)["result"], "allow");
    assert!(answered.elapsed() < Duration::from_millis(200), "answered from the refreshed result");
    let deadline = Instant::now() + Duration::from_secs(5);
    while probes("www.a.example") < 3 {
        assert!(Instant::now() < deadline, "the new connection did not schedule a refresh");
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(probes("www.a.example"), 3, "background probes do not trigger more probes");
    assert_eq!(status(&ctl)["groups"][0]["unverifiedCount"].as_u64().unwrap_or(0), 0);
    // A network change forgets the results; the limit 0 stops refreshing.
    ctl.invalidate();
    let mut off = ctl.shared.state.lock().unwrap().config.clone();
    off.prefetch = Some(0);
    ctl.update(off);
    std::thread::sleep(Duration::from_millis(700));
    let settled = probes("www.a.example");
    std::thread::sleep(Duration::from_millis(1300));
    assert_eq!(probes("www.a.example"), settled, "no background probes with the limit at 0");
}

#[test]
fn concurrent_connections_to_one_server_share_one_probe() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let seen = Arc::new(Mutex::new(0usize));
    let count = seen.clone();
    let hook: ProbeHook = Arc::new(move |r: &ProbeRequest, peer| {
        *count.lock().unwrap() += 1;
        std::thread::sleep(Duration::from_millis(300));
        *peer = r.connect_ip;
        Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nip=192.0.2.200\nloc=ZZ\n".to_vec())
    });
    let config = EgressConfig { enabled: true, prefetch: Some(0), groups: vec![rule(1, &["a.example"], &["ZZ"])], ..Default::default() };
    let _ctl = Controller::start(&sock, config, hook).unwrap();
    let (mut gate, _) = Peer::connect(&sock);
    for id in 1..=3 {
        gate.send(json!({"check": {"group": 1, "host": "www.a.example", "ip": "192.0.2.10", "port": 443, "requestId": id}}));
    }
    let mut answered: Vec<u64> = (0..3).map(|_| {
        let v = gate.read();
        assert_eq!(v["verdict"]["result"], "allow");
        v["verdict"]["requestId"].as_u64().unwrap()
    }).collect();
    answered.sort_unstable();
    assert_eq!(answered, vec![1, 2, 3], "every waiting connection gets the answer");
    assert_eq!(*seen.lock().unwrap(), 1, "one probe for all three");
}

#[test]
fn a_reused_result_reaches_the_gate_young_even_after_a_slow_probe() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let hook: ProbeHook = Arc::new(move |r: &ProbeRequest, peer| {
        std::thread::sleep(Duration::from_millis(700));
        *peer = r.connect_ip;
        Some(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nip=192.0.2.200\nloc=ZZ\n".to_vec())
    });
    let config = EgressConfig { enabled: true, prefetch: Some(0), groups: vec![rule(1, &["a.example"], &["ZZ"])], ..Default::default() };
    let _ctl = Controller::start(&sock, config, hook).unwrap();
    let (mut gate, _) = Peer::connect(&sock);
    assert_eq!(gate.check(1, "www.a.example", "192.0.2.10", 1)["result"], "allow");
    std::thread::sleep(Duration::from_millis(250));
    let reused = gate.check(1, "www.a.example", "192.0.2.10", 2);
    assert_eq!(reused["result"], "allow");
    let age = evidence_clock_ms().unwrap() - reused["evidenceAtMs"].as_u64().unwrap();
    // Stamped at the probe's start this was ~950 ms: the gate (one second)
    // dropped such connections on the real Mac.
    assert!(age < 500, "reused evidence is {age} ms old");
}

#[test]
fn record_start_times_survive_json_exactly() {
    // An approval names its block record by `started`, read back from the
    // status JSON; one bit off and the approval finds no record.
    let base = now();
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..200_000 {
        seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
        let t = base + (seed % 10_000_000) as f64 / 1_000_000.0;
        let text = serde_json::to_string(&json!({"started": t})).unwrap();
        let back: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back["started"].as_f64().unwrap().to_bits(), t.to_bits(), "{text}");
    }
}

#[test]
fn in_process_proxy_gate_checks_caches_blocks_rechecks_and_approves_per_path() {
    let country = Arc::new(Mutex::new(HashMap::<String, Option<String>>::new()));
    country.lock().unwrap().insert("proxy:0".into(), Some("ZZ".into()));
    country.lock().unwrap().insert("proxy:1".into(), Some("YY".into()));
    country.lock().unwrap().insert("local".into(), Some("XX".into()));
    let probes = Arc::new(Mutex::new(0usize));

    let remote = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let remote_addr = remote.local_addr().unwrap();
    std::thread::spawn(move || for _ in remote.incoming() {});

    let seen_path = Arc::new(Mutex::new(String::new()));
    let opener_path = seen_path.clone();
    let opener: RelayOpener = Arc::new(move |path, _host, peer_ip| {
        *opener_path.lock().unwrap() = path.wire();
        let stream = std::net::TcpStream::connect(remote_addr).map_err(|e| e.to_string())?;
        Ok((stream, Vec::new(), peer_ip))
    });

    let c_map = country.clone();
    let p_cnt = probes.clone();
    let hook_path = seen_path.clone();
    let hook: ProbeHook = Arc::new(move |req, peer| {
        *p_cnt.lock().unwrap() += 1;
        assert_eq!(req.connect_ip, Some(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));
        *peer = req.connect_ip;
        let path = hook_path.lock().unwrap().clone();
        let code = c_map.lock().unwrap().get(&path).cloned().flatten()?;
        Some(format!("HTTP/1.1 200 OK\r\n\r\nip=198.51.100.9\nloc={code}\n").into_bytes())
    });

    let config = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        groups: vec![Group { unverified: Unverified::Block, ..rule(1, &["a.example"], &["ZZ"]) }],
        ..Default::default()
    };
    let ctl = Controller::in_process(config.clone(), hook).unwrap();
    let gate = ctl.relay_gate();
    gate.set_relay_opener(Some(opener));

    // Non-protected site returns None immediately without probing.
    assert_eq!(gate.check_connection("other.example", &[], EgressPath::Proxy(0), None), None);
    assert_eq!(*probes.lock().unwrap(), 0);

    // Proxy 0 -> ZZ (allowed), cached on second connection.
    assert_eq!(gate.check_connection("www.a.example", &[], EgressPath::Proxy(0), None), Some(RelayVerdict::Allow));
    assert_eq!(gate.check_connection("www.a.example", &[], EgressPath::Proxy(0), None), Some(RelayVerdict::Allow));
    assert_eq!(*probes.lock().unwrap(), 1, "proxy result reused within half_life");

    // Proxy 1 -> YY (wrong country) is isolated from Proxy 0 and blocked.
    assert_eq!(gate.check_connection("www.a.example", &[], EgressPath::Proxy(1), None), Some(RelayVerdict::Block));
    assert_eq!(*probes.lock().unwrap(), 2);

    let st: Value = serde_json::from_str(&ctl.status_json()).unwrap();
    assert_eq!(st["running"], true);
    assert_eq!(st["groups"][0]["state"], "blocked");
    assert_eq!(st["groups"][0]["blockedCount"], 1);
    assert_eq!(st["records"][0]["path"], "proxy:1");
    let started = st["records"][0]["started"].as_f64().unwrap();
    let evidence: Observation = serde_json::from_value(st["records"][0]["observed"][0].clone()).unwrap();
    assert_eq!(evidence.path.as_deref(), Some("proxy:1"));
    assert!(evidence.peer_address.is_none());
    assert!(evidence.approval_id.is_some());

    // Invalidating Proxy 0 forces a re-probe on Proxy 0 only.
    ctl.invalidate_path(EgressPath::Proxy(0));
    assert_eq!(gate.check_connection("www.a.example", &[], EgressPath::Proxy(0), None), Some(RelayVerdict::Allow));
    assert_eq!(*probes.lock().unwrap(), 3);

    // Manual recheck recovers Proxy 1 when its upstream changes to ZZ.
    country.lock().unwrap().insert("proxy:1".into(), Some("ZZ".into()));
    let job = ctl.recheck_job(1).expect("recheck job for proxy failure");
    assert!(job());
    let st_after: Value = serde_json::from_str(&ctl.status_json()).unwrap();
    assert_eq!(st_after["groups"][0]["state"], "ok");

    // Block again on Proxy 1 and approve YY with peer_address: None.
    country.lock().unwrap().insert("proxy:1".into(), Some("YY".into()));
    ctl.invalidate_path(EgressPath::Proxy(1));
    assert_eq!(gate.check_connection("www.a.example", &[], EgressPath::Proxy(1), None), Some(RelayVerdict::Block));
    let st_block: Value = serde_json::from_str(&ctl.status_json()).unwrap();
    let started2 = st_block["records"][0]["started"].as_f64().unwrap();
    let ev2: Observation = serde_json::from_value(st_block["records"][0]["observed"][0].clone()).unwrap();
    let updated = ctl.allow_country(&config, 1, started2, "YY", &ev2).expect("approve proxy wrong exit");
    assert_eq!(updated.groups[0].expect, vec!["ZZ", "YY"]);
    assert_eq!(gate.check_connection("www.a.example", &[], EgressPath::Proxy(1), None), Some(RelayVerdict::Allow));
    let _ = started;
}

#[test]
fn concurrent_relay_connections_share_one_probe_and_local_block_policy_refuses() {
    let remote = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let remote_addr = remote.local_addr().unwrap();
    std::thread::spawn(move || for _ in remote.incoming() {});

    let opener: RelayOpener = Arc::new(move |_path, _host, peer_ip| {
        Ok((std::net::TcpStream::connect(remote_addr).map_err(|e| e.to_string())?, Vec::new(), peer_ip))
    });
    let probes = Arc::new(Mutex::new(0usize));
    let cnt = probes.clone();
    let hook: ProbeHook = Arc::new(move |req, peer| {
        *cnt.lock().unwrap() += 1;
        std::thread::sleep(Duration::from_millis(250));
        *peer = req.connect_ip;
        Some(b"HTTP/1.1 200 OK\r\n\r\nloc=ZZ\n".to_vec())
    });

    let config = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        local_policy: Some(LocalPolicy::Block),
        groups: vec![rule(1, &["a.example"], &["ZZ"])],
        ..Default::default()
    };
    let ctl = Controller::in_process(config, hook).unwrap();
    let gate = ctl.relay_gate();
    gate.set_relay_opener(Some(opener));

    // Three simultaneous connections share one probe.
    let verdicts: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..3).map(|_| {
            let g = gate.clone();
            s.spawn(move || g.check_connection("www.a.example", &[], EgressPath::Proxy(0), None))
        }).collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(verdicts, vec![Some(RelayVerdict::Allow); 3]);
    assert_eq!(*probes.lock().unwrap(), 1);

    // LocalPolicy::Block refuses local connections without probing.
    let local_ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7));
    assert_eq!(gate.check_connection("www.a.example", &[local_ip], EgressPath::Local, Some(local_ip)), Some(RelayVerdict::Block));
    assert_eq!(*probes.lock().unwrap(), 1, "LocalPolicy::Block never sends a probe");
}

#[test]
fn f27_network_change_clears_local_failures_and_proxy_failures_ignore_target_ip() {
    let remote = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let remote_addr = remote.local_addr().unwrap();
    std::thread::spawn(move || for _ in remote.incoming() {});

    let opener: RelayOpener = Arc::new(move |_path, _host, peer_ip| {
        Ok((std::net::TcpStream::connect(remote_addr).map_err(|e| e.to_string())?, Vec::new(), peer_ip))
    });
    let reply = Arc::new(Mutex::new(HashMap::<String, Option<String>>::from([
        ("a.example".into(), Some("YY".into())),
        ("login.a.example".into(), None),
    ])));
    let reply_hook = reply.clone();
    let hook: ProbeHook = Arc::new(move |req, peer| {
        *peer = req.connect_ip;
        let code = reply_hook.lock().unwrap().get(&req.host).cloned().flatten()?;
        Some(format!("HTTP/1.1 200 OK\r\n\r\nip=198.51.100.9\nloc={code}\n").into_bytes())
    });

    let config = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        local_policy: Some(LocalPolicy::Probe),
        groups: vec![Group { unverified: Unverified::WhenWrong, ..rule(1, &["a.example"], &["ZZ"]) }],
        ..Default::default()
    };
    let ctl = Controller::in_process(config, hook).unwrap();
    let gate = ctl.relay_gate();
    gate.set_relay_opener(Some(opener));

    let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));
    let ip2 = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 2));

    // 1. Local path sees wrong country YY -> rule blocked; unreadable site in same rule is also blocked (WhenWrong).
    assert_eq!(gate.check_connection("a.example", &[ip1], EgressPath::Local, Some(ip1)), Some(RelayVerdict::Block));
    assert_eq!(status(&ctl)["groups"][0]["state"], "blocked");
    assert_eq!(gate.check_connection("login.a.example", &[ip2], EgressPath::Local, Some(ip2)), Some(RelayVerdict::Block));

    // Network changes: old Local failure must be cleared so the rule recovers and no longer blocks login.a.example.
    ctl.invalidate();
    assert_eq!(status(&ctl)["groups"][0]["state"], "ok", "network change must clear stale Local failures");
    assert_eq!(gate.check_connection("login.a.example", &[ip2], EgressPath::Local, Some(ip2)), Some(RelayVerdict::Unverified));

    // 2. Proxy path sees wrong country YY at CDN IP ip1, then later recovers at a different CDN IP ip2:
    // proxy failure records must not be keyed by destination IP.
    assert_eq!(gate.check_connection("a.example", &[ip1], EgressPath::Proxy(0), Some(ip1)), Some(RelayVerdict::Block));
    assert_eq!(status(&ctl)["groups"][0]["state"], "blocked");
    reply.lock().unwrap().insert("a.example".into(), Some("ZZ".into()));
    ctl.invalidate_path(EgressPath::Proxy(0));
    assert_eq!(gate.check_connection("a.example", &[ip2], EgressPath::Proxy(0), Some(ip2)), Some(RelayVerdict::Allow));
    assert_eq!(status(&ctl)["groups"][0]["state"], "ok", "proxy recovery at a new CDN IP must clear the old failure");
}

#[test]
fn f27_unverified_block_still_fails_closed_after_clearing_stale_failures() {
    let remote = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let remote_addr = remote.local_addr().unwrap();
    std::thread::spawn(move || for _ in remote.incoming() {});

    let opener: RelayOpener = Arc::new(move |_path, _host, peer_ip| {
        Ok((std::net::TcpStream::connect(remote_addr).map_err(|e| e.to_string())?, Vec::new(), peer_ip))
    });
    let hook: ProbeHook = Arc::new(|_, _| None);
    let config = EgressConfig {
        enabled: true,
        prefetch: Some(0),
        local_policy: Some(LocalPolicy::Probe),
        groups: vec![Group { unverified: Unverified::Block, ..rule(1, &["a.example"], &["ZZ"]) }],
        ..Default::default()
    };
    let ctl = Controller::in_process(config, hook).unwrap();
    let gate = ctl.relay_gate();
    gate.set_relay_opener(Some(opener));
    let ip1 = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1));
    assert_eq!(gate.check_connection("a.example", &[ip1], EgressPath::Local, Some(ip1)), Some(RelayVerdict::Block));
    ctl.invalidate();
    assert_eq!(gate.check_connection("a.example", &[ip1], EgressPath::Local, Some(ip1)), Some(RelayVerdict::Block),
               "Unverified::Block must still fail closed after network change");
}

#[test]
fn reconcile_proxies_does_not_drop_inflight_cisco_gate_check() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let hook: ProbeHook = Arc::new(move |req, peer| {
        let _ = started_tx.send(req.host.clone());
        let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(2));
        *peer = req.connect_ip;
        Some(b"HTTP/1.1 200 OK\r\n\r\nip=192.0.2.1\nloc=ZZ\n".to_vec())
    });

    let ctl = Controller::start(&sock, cfg(), hook).unwrap();
    let (mut gate, _) = Peer::connect(&sock);
    gate.send(json!({"check": {"group": 1, "host": "a.example", "ip": "192.0.2.1", "requestId": 1}}));
    assert_eq!(started_rx.recv_timeout(Duration::from_secs(2)).unwrap(), "a.example");

    // Adding an unrelated proxy or syncing an empty proxy table must not
    // retire an in-flight Cisco gate check.
    let mut active = std::collections::HashSet::new();
    active.insert(0usize);
    ctl.relay_gate().reconcile_proxies(&active, &[0]);
    ctl.relay_gate().reconcile_proxies(&std::collections::HashSet::new(), &[]);
    release_tx.send(()).unwrap();

    let verdict = gate.read()["verdict"].clone();
    assert_eq!(verdict["requestId"], 1);
    assert_eq!(verdict["result"], "allow");
}

#[test]
fn reverification_matrix_across_all_invalidating_and_preserving_changes() {
    let dir = TestDirectory::new();
    let sock = dir.0.join("egress.sock");
    let remote = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let remote_addr = remote.local_addr().unwrap();
    std::thread::spawn(move || for _ in remote.incoming() {});
    let opener: RelayOpener = Arc::new(move |_path, _host, peer_ip| {
        Ok((std::net::TcpStream::connect(remote_addr).map_err(|e| e.to_string())?, Vec::new(), peer_ip))
    });

    let probes = Arc::new(Mutex::new(0usize));
    let country = Arc::new(Mutex::new(Some("ZZ".to_string())));
    let probes_h = probes.clone();
    let country_h = country.clone();
    let hook: ProbeHook = Arc::new(move |req, peer| {
        *probes_h.lock().unwrap() += 1;
        *peer = req.connect_ip;
        let code = country_h.lock().unwrap().clone()?;
        Some(format!("HTTP/1.1 200 OK\r\n\r\nip=192.0.2.1\nloc={code}\n").into_bytes())
    });

    let ctl = Controller::start(&sock, cfg(), hook).unwrap();
    let relay = ctl.relay_gate();
    relay.set_relay_opener(Some(opener));
    let (mut gate, _) = Peer::connect(&sock);
    let ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

    // Seed cached verdicts on Cisco, Proxy(0), Proxy(1), and Local.
    assert_eq!(gate.check(1, "a.example", "192.0.2.1", 1)["result"], "allow");
    assert_eq!(relay.check_connection("a.example", &[ip], EgressPath::Proxy(0), None), Some(RelayVerdict::Allow));
    assert_eq!(relay.check_connection("a.example", &[ip], EgressPath::Proxy(1), None), Some(RelayVerdict::Allow));
    assert_eq!(relay.check_connection("a.example", &[ip], EgressPath::Local, Some(ip)), Some(RelayVerdict::Allow));
    let seeded = *probes.lock().unwrap();
    assert_eq!(seeded, 4);

    // 1. Adding an unrelated proxy (Proxy(2)) or replacing Proxy(0) invalidates
    // ONLY the affected proxy path; Cisco, Proxy(1), and Local remain cached,
    // and no invalidate frame is sent to the Cisco gate.
    let active: std::collections::HashSet<usize> = [0, 1, 2].into_iter().collect();
    relay.reconcile_proxies(&active, &[0, 2]);
    assert_eq!(relay.check_connection("a.example", &[ip], EgressPath::Proxy(1), None), Some(RelayVerdict::Allow));
    assert_eq!(relay.check_connection("a.example", &[ip], EgressPath::Local, Some(ip)), Some(RelayVerdict::Allow));
    assert_eq!(*probes.lock().unwrap(), seeded, "unchanged Proxy(1) and Local must stay cached");
    assert_eq!(relay.check_connection("a.example", &[ip], EgressPath::Proxy(0), None), Some(RelayVerdict::Allow));
    assert_eq!(*probes.lock().unwrap(), seeded + 1, "replaced Proxy(0) must re-probe");

    // 2. Removing Proxy(0) clears only Proxy(0) failures and cache, keeping Proxy(1).
    let active_no_0: std::collections::HashSet<usize> = [1].into_iter().collect();
    relay.reconcile_proxies(&active_no_0, &[]);
    assert_eq!(relay.check_connection("a.example", &[ip], EgressPath::Proxy(1), None), Some(RelayVerdict::Allow));
    assert_eq!(*probes.lock().unwrap(), seeded + 1, "removing Proxy(0) must not drop Proxy(1) cache");

    // 3. Network change (invalidate) sends {"invalidate":true} to gate and forces re-probe on all paths.
    ctl.invalidate();
    assert_eq!(gate.read(), json!({"invalidate": true}));
    let before_net = *probes.lock().unwrap();
    assert_eq!(gate.check(1, "a.example", "192.0.2.1", 2)["result"], "allow");
    assert_eq!(relay.check_connection("a.example", &[ip], EgressPath::Proxy(1), None), Some(RelayVerdict::Allow));
    assert_eq!(relay.check_connection("a.example", &[ip], EgressPath::Local, Some(ip)), Some(RelayVerdict::Allow));
    assert_eq!(*probes.lock().unwrap(), before_net + 3);

    // 4. Tunnel interface change sends {"invalidate":true} and forces re-probe.
    gate.send(json!({"up": {"ifname": "utun10"}}));
    assert_eq!(gate.read(), json!({"invalidate": true}));
    let before_if = *probes.lock().unwrap();
    assert_eq!(gate.check(1, "a.example", "192.0.2.1", 3)["result"], "allow");
    assert_eq!(*probes.lock().unwrap(), before_if + 1);

    // 5. RelayGate::invalidate_all notifies gate as well.
    relay.invalidate_all();
    assert_eq!(gate.read(), json!({"invalidate": true}));

    // 6. Rule update sends new policy + {"invalidate":true} and enforces Unverified::Block fail-closed.
    let mut strict = cfg();
    strict.groups[0].unverified = Unverified::Block;
    ctl.update(strict);
    let _policy = gate.read();
    assert_eq!(gate.read(), json!({"invalidate": true}));
    *country.lock().unwrap() = None;
    assert_eq!(gate.check(1, "a.example", "192.0.2.1", 4)["result"], "block",
               "Unverified::Block must fail closed when exit cannot be read");
}

#[test]
fn reconcile_proxies_discards_stale_inflight_proxy_probe_via_path_epoch() {
    let remote = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let remote_addr = remote.local_addr().unwrap();
    std::thread::spawn(move || for _ in remote.incoming() {});
    let opener: RelayOpener = Arc::new(move |_path, _host, peer_ip| {
        Ok((std::net::TcpStream::connect(remote_addr).map_err(|e| e.to_string())?, Vec::new(), peer_ip))
    });
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let hook: ProbeHook = Arc::new(move |req, peer| {
        let _ = started_tx.send(());
        let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(2));
        *peer = req.connect_ip;
        Some(b"HTTP/1.1 200 OK\r\n\r\nip=192.0.2.1\nloc=ZZ\n".to_vec())
    });

    let ctl = Controller::in_process(cfg(), hook).unwrap();
    let relay = ctl.relay_gate();
    relay.set_relay_opener(Some(opener));
    let ip = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));

    let relay_bg = relay.clone();
    let handle = std::thread::spawn(move || {
        relay_bg.check_connection("a.example", &[ip], EgressPath::Proxy(0), None)
    });
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    // Proxy(0) is replaced while its probe is in flight: stale probe must not be trusted.
    let active: std::collections::HashSet<usize> = [0usize].into_iter().collect();
    relay.reconcile_proxies(&active, &[0]);
    release_tx.send(()).unwrap();
    assert_eq!(handle.join().unwrap(), Some(RelayVerdict::Block));
}

#[test]
fn relay_check_connection_handles_empty_host_invalid_host_missing_opener_and_coalescing() {
    let mut config = cfg();
    config.groups[0].sites.push("198.51.100.0/24".into());
    config.groups[0].unverified = Unverified::Block;

    let remote = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let remote_addr = remote.local_addr().unwrap();
    std::thread::spawn(move || for _ in remote.incoming() {});
    let opener: RelayOpener = Arc::new(move |_path, _host, peer_ip| {
        Ok((std::net::TcpStream::connect(remote_addr).map_err(|e| e.to_string())?, Vec::new(), peer_ip))
    });

    let probes = Arc::new(Mutex::new(0usize));
    let probes_h = probes.clone();
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let hook: ProbeHook = Arc::new(move |req, peer| {
        *probes_h.lock().unwrap() += 1;
        let _ = started_tx.send(());
        let _ = release_rx.lock().unwrap().recv_timeout(Duration::from_secs(2));
        *peer = req.connect_ip;
        Some(b"HTTP/1.1 200 OK\r\n\r\nip=198.51.100.9\nloc=ZZ\n".to_vec())
    });

    let ctl = Controller::in_process(config, hook).unwrap();
    let relay = ctl.relay_gate();
    let ip = IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 9));

    // 1. Empty host matching IP rule fails closed under Unverified::Block.
    assert_eq!(relay.check_connection("", &[ip], EgressPath::Proxy(0), None), Some(RelayVerdict::Block));

    // 2. Invalid hostname matching IP rule fails closed immediately.
    assert_eq!(relay.check_connection("bad host!", &[ip], EgressPath::Proxy(0), None), Some(RelayVerdict::Block));

    // 3. Valid host with no relay opener installed fails closed immediately.
    assert_eq!(relay.check_connection("a.example", &[ip], EgressPath::Proxy(0), None), Some(RelayVerdict::Block));

    // 4. Two concurrent connections to the same host+path coalesce onto one probe.
    relay.set_relay_opener(Some(opener));
    let r1 = relay.clone();
    let r2 = relay.clone();
    let h1 = std::thread::spawn(move || r1.check_connection("a.example", &[ip], EgressPath::Proxy(0), None));
    started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    let h2 = std::thread::spawn(move || r2.check_connection("a.example", &[ip], EgressPath::Proxy(0), None));
    std::thread::sleep(Duration::from_millis(50));
    release_tx.send(()).unwrap();
    assert_eq!(h1.join().unwrap(), Some(RelayVerdict::Allow));
    assert_eq!(h2.join().unwrap(), Some(RelayVerdict::Allow));
    assert_eq!(*probes.lock().unwrap(), 1, "concurrent relay checks for same target must coalesce");
}

#[test]
fn round3_egress_config_path_and_valid_rule_mutants_killed() {
    // 1. EgressPath::parse round-trip and rejections.
    assert_eq!(EgressPath::parse("cisco"), Some(EgressPath::Cisco));
    assert_eq!(EgressPath::parse("local"), Some(EgressPath::Local));
    assert_eq!(EgressPath::parse("proxy:0"), Some(EgressPath::Proxy(0)));
    assert_eq!(EgressPath::parse("proxy:7"), Some(EgressPath::Proxy(7)));
    assert_eq!(EgressPath::parse("proxy:bad"), None);
    assert_eq!(EgressPath::parse("other"), None);
    assert_eq!(EgressPath::parse(""), None);

    // 2. EgressConfig helper methods: prefetch_limit, half_life, steering, active, protected_sites, enabled_group.
    let base = EgressConfig {
        enabled: true,
        prefetch: None,
        half_life: Some(15),
        steer: Some(false),
        local_policy: None,
        groups: vec![Group {
            id: 1,
            name: "R1".into(),
            enabled: true,
            sites: vec!["a.example".into()],
            expect: vec!["ZZ".into()],
            ..Group::default()
        }],
    };
    assert_eq!(base.prefetch_limit(), DEFAULT_PREFETCH as usize);
    assert_eq!(base.half_life(), Duration::from_secs(15 * 60));
    assert!(!base.steering());
    assert!(base.active());
    assert!(base.enabled_group(1).is_some());
    assert!(base.valid());

    let mut disabled = base.clone();
    disabled.enabled = false;
    assert!(!disabled.active());
    assert!(disabled.enabled_group(1).is_none());
    assert!(disabled.site_groups().is_empty());

    let mut empty_sites = base.clone();
    empty_sites.groups[0].sites.clear();
    assert!(!empty_sites.active());
    assert!(empty_sites.valid(), "enabled group with empty sites is valid without expect");

    // 3. EgressConfig::valid rejection boundaries.
    let mut dup_id = base.clone();
    dup_id.groups.push(dup_id.groups[0].clone());
    assert!(!dup_id.valid(), "duplicate group IDs must fail validation");

    let mut bad_prefetch = base.clone();
    bad_prefetch.prefetch = Some(MAX_PREFETCH + 1);
    assert!(!bad_prefetch.valid());

    let mut zero_hl = base.clone();
    zero_hl.half_life = Some(0);
    assert!(!zero_hl.valid());

    let mut high_hl = base.clone();
    high_hl.half_life = Some(MAX_HALF_LIFE_MIN + 1);
    assert!(!high_hl.valid());

    let mut bad_expect = base.clone();
    bad_expect.groups[0].expect = vec!["zz".into()];
    assert!(!bad_expect.valid());

    let mut empty_expect = base.clone();
    empty_expect.groups[0].expect.clear();
    assert!(!empty_expect.valid(), "enabled group with sites must require non-empty expect");

    let mut bad_exc = base.clone();
    bad_exc.groups[0].exceptions = Some(Arc::new(vec!["bad:rule".into()]));
    assert!(!bad_exc.valid());

    let mut bad_matches = base.clone();
    bad_matches.groups[0].matches = Some(Arc::new(vec!["geoip:cn".into()]));
    assert!(!bad_matches.valid(), "expanded matches must reject unexpanded geoip:cn");

    let mut bad_exc_matches = base.clone();
    bad_exc_matches.groups[0].exception_matches = Some(Arc::new(vec!["geosite:cn".into()]));
    assert!(!bad_exc_matches.valid(), "expanded exception_matches must reject geosite:");

    let mut group_with_dns = base.clone();
    group_with_dns.groups[0].dns = Some(crate::rule_dns::Config {
        primary: "1.1.1.1".into(),
        backup: None,
        doh: false,
        fallback: None,
    });
    assert!(group_with_dns.protected_sites().dns_for_name("a.example").is_some());
    let mut disabled_dns = group_with_dns.clone();
    disabled_dns.enabled = false;
    assert!(disabled_dns.protected_sites().dns_for_name("a.example").is_none());

    // Group::site_group literal_entries skips geosite:/geoip: and wraps bare CIDRs.
    let g_lit = Group {
        id: 2,
        name: "Lit".into(),
        enabled: true,
        sites: vec!["geosite:cn".into(), "geoip:cn".into(), "198.51.100.0/24".into(), "a.example".into()],
        expect: vec!["ZZ".into()],
        ..Group::default()
    };
    let sg = g_lit.site_group();
    assert_eq!(sg.sites, vec!["ipcidr:198.51.100.0/24", "a.example"]);

    // 4. valid_rule exhaustive matrix (both expanded=false and expanded=true).
    assert!(!valid_rule("", false));
    assert!(!valid_rule("   ", false));
    assert!(!valid_rule("a.example\x07", false));
    let exact_300 = format!("keyword:{}", "a".repeat(300 - 8));
    assert_eq!(exact_300.len(), 300);
    assert!(valid_rule(&exact_300, false), "length == 300 must be accepted");
    assert!(!valid_rule(&format!("{exact_300}a"), false), "length == 301 must be rejected");
    assert!(valid_rule("full:a.example", false));
    assert!(valid_rule("domain:a.example", true));
    assert!(!valid_rule("full:bad host", false));
    assert!(valid_rule("keyword:abc", false));
    assert!(!valid_rule("keyword:", false));
    assert!(!valid_rule("keyword:中文", false));
    assert!(valid_rule("regexp:^a\\.example$", false));
    assert!(!valid_rule("regexp:", false));
    assert!(!valid_rule("regexp:[unclosed", false));
    assert!(valid_rule("ipcidr:198.51.100.0/24", true));
    assert!(!valid_rule("ipcidr:198.51.100.0/24", false));
    assert!(!valid_rule("ipcidr:not-a-cidr", true));
    assert!(valid_rule("geoip:cn", false));
    assert!(!valid_rule("geoip:cn", true));
    assert!(!valid_rule("geoip:us", false));
    assert!(valid_rule("geosite:cn", false));
    assert!(valid_rule("geosite:cn@!ads", false));
    assert!(valid_rule("geosite:cn@ads", false));
    assert!(!valid_rule("geosite:cn", true));
    assert!(!valid_rule("geosite:", false));
    assert!(!valid_rule("geosite:cn@", false));
    assert!(!valid_rule("geosite:cn@bad$attr", false));
    assert!(!valid_rule("unknown:foo", false));
    assert!(valid_rule("a.example", false));
    assert!(valid_rule("198.51.100.0/24", false));
    assert!(!valid_rule("198.51.100.0/24", true));
    assert!(!valid_rule("localhost", false));
}
