use super::*;
use std::fs;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

const HOST: &str = "vpn.example";
const FIRST: &str = "192.0.2.1";
const SECOND: &str = "2001:db8::2";

struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(temporary_name().unwrap().to_str().unwrap());
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn connected_peers_are_private_scoped_and_ordered() {
    let dir = Scratch::new();
    assert!(lookup(&dir.0, HOST, 443).is_empty());
    remember(&dir.0, "VPN.EXAMPLE.", 443, FIRST).unwrap();
    remember(&dir.0, HOST, 443, SECOND).unwrap();
    assert_eq!(lookup(&dir.0, HOST, 443), [SECOND, FIRST]);
    assert!(lookup(&dir.0, HOST, 8443).is_empty());
    assert!(lookup(&dir.0, "other.example", 443).is_empty());
    remember(&dir.0, HOST, 443, "::ffff:192.0.2.1").unwrap();
    assert_eq!(lookup(&dir.0, HOST, 443), [FIRST, SECOND]);
    let metadata = fs::metadata(dir.0.join(FILE.to_str().unwrap())).unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o600);
    assert!(remember(&dir.0, HOST, 443, "vpn.example").is_err());
    assert!(remember(&dir.0, HOST, 443, "0.0.0.0").is_err());
    assert!(remember(&dir.0, HOST, 0, FIRST).is_err());
}

#[test]
fn bounded_cache_expires_each_address_and_keeps_recent_gateways() {
    let mut cache = Cache::default();
    let key = Gateway::new(HOST, 443).unwrap();
    let now = ADDRESS_TTL.as_secs() + 100;
    cache.record(key.clone(), parse_address(FIRST).unwrap(), now);
    cache.record(key.clone(), parse_address(SECOND).unwrap(), now + 1);
    assert_eq!(cache.addresses(&key, now), [FIRST]); // Future record is unusable.
    assert_eq!(cache.addresses(&key, now + ADDRESS_TTL.as_secs()), [SECOND]);
    for octet in 2..=12 {
        let peer = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, octet));
        cache.record(key.clone(), peer, now + 2);
    }
    assert_eq!(cache.addresses(&key, now + 2).len(), MAX_ADDRESSES);
    assert_eq!(
        cache.addresses(&key, now + 2).first().unwrap(),
        "192.0.2.12"
    );
    assert!(!cache.addresses(&key, now + 2).contains(&FIRST.to_string()));
    for index in 0..MAX_GATEWAYS {
        let gateway = Gateway::new(&format!("vpn-{index}.example"), 443).unwrap();
        cache.record(gateway, parse_address(FIRST).unwrap(), now + 3);
    }
    assert_eq!(cache.gateways.len(), MAX_GATEWAYS);
    assert!(cache.addresses(&key, now + 3).is_empty());
}

#[test]
fn unsafe_and_corrupt_files_never_supply_addresses() {
    let dir = Scratch::new();
    let cache = dir.0.join(FILE.to_str().unwrap());
    let other = dir.0.join("unrelated");
    fs::write(&other, b"unrelated").unwrap();
    symlink(&other, &cache).unwrap();
    assert!(lookup(&dir.0, HOST, 443).is_empty());
    assert!(remember(&dir.0, HOST, 443, FIRST).is_err());
    assert_eq!(fs::read(&other).unwrap(), b"unrelated");
    fs::remove_file(&cache).unwrap();
    remember(&dir.0, HOST, 443, FIRST).unwrap();
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(lookup(&dir.0, HOST, 443).is_empty());
    assert!(remember(&dir.0, HOST, 443, FIRST).is_err());
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&cache, vec![b' '; MAX_FILE_BYTES + 1]).unwrap();
    assert!(lookup(&dir.0, HOST, 443).is_empty());
    remember(&dir.0, HOST, 443, SECOND).unwrap();
    assert_eq!(lookup(&dir.0, HOST, 443), [SECOND]);
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(lookup(&dir.0, HOST, 443).is_empty());
}

#[test]
fn concurrent_records_preserve_each_successful_peer() {
    let dir = Scratch::new();
    std::thread::scope(|threads| {
        for octet in 1..=MAX_ADDRESSES {
            let path = &dir.0;
            threads.spawn(move || remember(path, HOST, 443, &format!("192.0.2.{octet}")).unwrap());
        }
    });
    assert_eq!(lookup(&dir.0, HOST, 443).len(), MAX_ADDRESSES);
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn intent_consumes_only_fresh_matching_tls_result_and_never_writes_disk() {
    let dir = Scratch::new();
    let now = Instant::now();
    let key = Gateway::new(HOST, 443).unwrap();
    let mut prep = Preparation::default();
    assert!(prep.begin(key.clone(), now).is_none());
    prep.confirm_direct();
    let request = prep.begin(key.clone(), now).unwrap();
    let address = PreparedGateway::Address(parse_address(FIRST).unwrap());
    prep.finish(request, Some(address.clone()), now);
    assert_eq!(prep.take_for_intent(Some(&key), now), Some(address.clone()));
    assert_eq!(prep.take_for_intent(Some(&key), now), None);
    assert!(prep.begin(key.clone(), now).is_none());
    assert!(lookup(&dir.0, HOST, 443).is_empty());

    prep.confirm_direct();
    let request = prep.begin(key.clone(), now).unwrap();
    prep.finish(request, Some(address.clone()), now);
    let other_port = Gateway::new(HOST, 8443).unwrap();
    assert_eq!(prep.take_for_intent(Some(&other_port), now), None);

    prep.confirm_direct();
    let request = prep.begin(key.clone(), now).unwrap();
    prep.finish(request, Some(address), now);
    assert_eq!(
        prep.take_for_intent(Some(&key), now + PREPARATION_TTL),
        None
    );
}

#[test]
fn cancelled_late_timed_out_and_failed_tls_results_are_discarded() {
    let now = Instant::now();
    let key = Gateway::new(HOST, 443).unwrap();
    let mut prep = Preparation::default();
    prep.confirm_direct();
    let old = prep.begin(key.clone(), now).unwrap();
    assert_eq!(prep.take_for_intent(Some(&key), now), None);
    let rejected = Some(PreparedGateway::CertificateRejected);
    prep.finish(old, rejected.clone(), now);
    assert_eq!(prep.take_for_intent(Some(&key), now), None);

    prep.confirm_direct();
    let newer = prep.begin(key.clone(), now).unwrap();
    prep.finish(old, rejected.clone(), now);
    prep.finish(newer, None, now); // Transport failed without a trust rejection.
    assert_eq!(prep.take_for_intent(Some(&key), now), None);

    prep.confirm_direct();
    let timed = prep.begin(key.clone(), now).unwrap();
    prep.finish(timed, rejected, now + PROBE_BUDGET);
    assert_eq!(prep.take_for_intent(Some(&key), now + PROBE_BUDGET), None);
}

#[test]
fn trust_rejection_is_one_use_bound_to_target_and_expires() {
    let dir = Scratch::new();
    let now = Instant::now();
    let key = Gateway::new(HOST, 443).unwrap();
    let other_host = Gateway::new("another.example", 443).unwrap();
    let other_port = Gateway::new(HOST, 8443).unwrap();
    let mut prep = Preparation::default();
    let rejected = Some(PreparedGateway::CertificateRejected);

    prep.confirm_direct();
    let request = prep.begin(key.clone(), now).unwrap();
    prep.finish(request, rejected.clone(), now);
    assert_eq!(prep.take_for_intent(Some(&key), now), rejected);
    assert_eq!(prep.take_for_intent(Some(&key), now), None);
    assert!(lookup(&dir.0, HOST, 443).is_empty());

    for other in [Some(&other_host), Some(&other_port), None] {
        prep.confirm_direct();
        let request = prep.begin(key.clone(), now).unwrap();
        prep.finish(request, rejected.clone(), now);
        assert_eq!(prep.take_for_intent(other, now), None);
        assert_eq!(prep.take_for_intent(Some(&key), now), None);
    }

    prep.confirm_direct();
    let request = prep.begin(key.clone(), now).unwrap();
    prep.finish(request, rejected.clone(), now);
    assert_eq!(
        prep.take_for_intent(Some(&key), now + PREPARATION_TTL),
        None
    );
}

#[test]
fn fresh_preparation_replaces_prior_trust_rejection() {
    let now = Instant::now();
    let key = Gateway::new(HOST, 443).unwrap();
    let mut prep = Preparation::default();
    prep.confirm_direct();
    let old = prep.begin(key.clone(), now).unwrap();
    prep.finish(old, Some(PreparedGateway::CertificateRejected), now);
    let new = prep.begin(key.clone(), now).unwrap();
    prep.finish(old, Some(PreparedGateway::CertificateRejected), now);
    let address = PreparedGateway::Address(parse_address(FIRST).unwrap());
    prep.finish(new, Some(address.clone()), now);
    assert_eq!(prep.take_for_intent(Some(&key), now), Some(address));
}

#[test]
fn preparation_status_observes_the_target_without_consuming_the_result() {
    let now = Instant::now();
    let key = Gateway::new(HOST, 443).unwrap();
    let other = Gateway::new(HOST, 8443).unwrap();
    let mut prep = Preparation::default();
    assert_eq!(prep.status(&key, now), PreparationStatus::Idle);

    prep.confirm_direct();
    let request = prep.begin(key.clone(), now).unwrap();
    assert_eq!(prep.status(&key, now), PreparationStatus::Preparing);
    assert_eq!(prep.status(&other, now), PreparationStatus::Idle);
    let address = PreparedGateway::Address(parse_address(FIRST).unwrap());
    prep.finish(request, Some(address.clone()), now);
    assert_eq!(prep.status(&key, now), PreparationStatus::Ready);
    assert_eq!(
        prep.status(&key, now + PREPARATION_TTL),
        PreparationStatus::Idle
    );
    assert_eq!(prep.take_for_intent(Some(&key), now), Some(address));
    assert_eq!(prep.status(&key, now), PreparationStatus::Idle);
}

#[test]
fn preparation_status_distinguishes_rejection_from_unavailable() {
    let now = Instant::now();
    let key = Gateway::new(HOST, 443).unwrap();
    let mut prep = Preparation::default();
    prep.confirm_direct();
    let request = prep.begin(key.clone(), now).unwrap();
    prep.finish(request, Some(PreparedGateway::CertificateRejected), now);
    assert_eq!(
        prep.status(&key, now),
        PreparationStatus::CertificateRejected
    );
    let retry = prep.begin(key.clone(), now).unwrap();
    assert_eq!(prep.status(&key, now), PreparationStatus::Preparing);
    assert_eq!(
        prep.status(&key, now + PROBE_BUDGET),
        PreparationStatus::TimedOut
    );
    prep.finish(retry, None, now + PROBE_BUDGET);
    assert_eq!(
        prep.status(&key, now + PROBE_BUDGET),
        PreparationStatus::Unavailable
    );
    assert_eq!(prep.take_for_intent(Some(&key), now + PROBE_BUDGET), None);
    assert_eq!(
        prep.status(&key, now + PROBE_BUDGET),
        PreparationStatus::Idle
    );
}

#[test]
fn parse_https_redirect_accepts_same_port_https_and_rejects_unsafe_locations() {
    let current = Gateway::new("vpn.example.test", 443).unwrap();
    let redirected = parse_https_redirect(
        b"HTTP/1.0 302 Temporary moved\r\nLocation: https://node-3.example.test/\r\nContent-Length: 0\r\n\r\n",
        &current,
    )
    .unwrap();
    assert_eq!(redirected, Gateway::new("node-3.example.test", 443).unwrap());
    assert_eq!(redirected.server_string(), "node-3.example.test");

    let custom_port = Gateway::new("vpn.example.test", 8443).unwrap();
    let same_port = parse_https_redirect(
        b"HTTP/1.1 307 Temporary Redirect\r\nlocation: HTTPS://node-2.example.test:8443/login\r\n\r\n",
        &custom_port,
    )
    .unwrap();
    assert_eq!(same_port, Gateway::new("node-2.example.test", 8443).unwrap());
    assert_eq!(same_port.server_string(), "node-2.example.test:8443");

    for rejected in [
        b"HTTP/1.0 404 Not Found\r\nLocation: https://node-3.example.test/\r\n\r\n".as_slice(),
        b"HTTP/1.1 302 Found\r\nLocation: http://node-3.example.test/\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nLocation: https://node-3.example.test:8443/\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nLocation: https://vpn.example.test/login\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nLocation: /+webvpn+/index.html\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nLocation: https://user:pass@node-3.example.test/\r\n\r\n",
    ] {
        assert_eq!(parse_https_redirect(rejected, &current), None);
    }
}

#[test]
fn direct_login_can_finish_a_slow_redirect_without_extending_the_held_login_window() {
    let now = Instant::now();
    let entry = Gateway::new(HOST, 443).unwrap();
    let mut prep = Preparation::default();
    prep.confirm_direct();
    prep.begin(entry.clone(), now).unwrap();
    let later = now + Duration::from_secs(3);
    assert_eq!(prep.status(&entry, later), PreparationStatus::TimedOut);
    let token = prep.begin_with_budget(entry.clone(), later, DIRECT_LOGIN_BUDGET).unwrap();
    assert_eq!(prep.status(&entry, later + PROBE_BUDGET), PreparationStatus::Preparing);
    assert_eq!(prep.status(&entry, later + DIRECT_LOGIN_BUDGET), PreparationStatus::TimedOut);
    prep.finish(token, Some(PreparedGateway::Address(parse_address(FIRST).unwrap())), later + DIRECT_LOGIN_BUDGET);
    assert_eq!(prep.take_for_intent(Some(&entry), later + DIRECT_LOGIN_BUDGET), None);
}

#[test]
fn preparation_preserves_verified_redirect_landing_until_consumed() {
    let now = Instant::now();
    let entry = Gateway::new(HOST, 443).unwrap();
    let landing = Gateway::new("node-3.example.test", 443).unwrap();
    let ip = parse_address(FIRST).unwrap();
    let mut prep = Preparation::default();
    prep.confirm_direct();
    let request = prep.begin(entry.clone(), now).unwrap();
    let expected = PreparedGateway::Redirect { ip, extras: Vec::new(), landing: landing.clone() };
    prep.finish(request, Some(expected.clone()), now);
    assert_eq!(prep.status(&entry, now), PreparationStatus::Ready);
    assert_eq!(prep.take_for_intent(Some(&entry), now), Some(expected));
    assert_eq!(prep.take_for_intent(Some(&entry), now), None);
}

#[test]
fn forget_drops_only_unreachable_peer_and_remember_all_keeps_all_verified_peers() {
    let dir = Scratch::new();
    remember_all(&dir.0, HOST, 443, &["192.0.2.10", "192.0.2.11", "192.0.2.10"]).unwrap();
    assert_eq!(lookup(&dir.0, HOST, 443), ["192.0.2.10", "192.0.2.11"]);
    assert!(forget(&dir.0, HOST, 443, "192.0.2.10").unwrap());
    assert_eq!(lookup(&dir.0, HOST, 443), ["192.0.2.11"]);
    assert!(!forget(&dir.0, HOST, 443, "192.0.2.10").unwrap());
    assert!(forget(&dir.0, HOST, 443, "192.0.2.11").unwrap());
    assert!(lookup(&dir.0, HOST, 443).is_empty());
}

#[test]
fn prepared_gateway_carries_all_verified_peers() {
    let now = Instant::now();
    let entry = Gateway::new(HOST, 443).unwrap();
    let ip1 = parse_address("192.0.2.10").unwrap();
    let ip2 = parse_address("192.0.2.11").unwrap();
    let mut prep = Preparation::default();
    prep.confirm_direct();
    let req = prep.begin(entry.clone(), now).unwrap();
    prep.finish(req, Some(PreparedGateway::Addresses(vec![ip1, ip2])), now);
    assert_eq!(prep.status(&entry, now), PreparationStatus::Ready);
    let taken = prep.take_for_intent(Some(&entry), now).unwrap();
    assert_eq!(taken.peers(), vec![ip1, ip2]);
}

#[test]
fn ipv6_redirects_and_deduped_redirect_peers_and_duplicate_begin_are_handled() {
    let current = Gateway::new("vpn.example.test", 443).unwrap();
    let v6 = parse_https_redirect(
        b"HTTP/1.1 302 Found\r\nLocation: https://[2001:db8::1]/login\r\n\r\n",
        &current,
    )
    .unwrap();
    assert_eq!(v6, Gateway::new("[2001:db8::1]", 443).unwrap());

    let custom = Gateway::new("vpn.example.test", 8443).unwrap();
    let v6_port = parse_https_redirect(
        b"HTTP/1.1 302 Found\r\nLocation: https://[2001:db8::2]:8443/login\r\n\r\n",
        &custom,
    )
    .unwrap();
    assert_eq!(v6_port, Gateway::new("[2001:db8::2]", 8443).unwrap());

    // Unbracketed IPv6 literal in authority must be rejected.
    assert_eq!(
        parse_https_redirect(
            b"HTTP/1.1 302 Found\r\nLocation: https://2001:db8::1/login\r\n\r\n",
            &current,
        ),
        None
    );

    let ip1 = parse_address("192.0.2.10").unwrap();
    let ip2 = parse_address("192.0.2.11").unwrap();
    let redir = PreparedGateway::Redirect {
        ip: ip1,
        extras: vec![ip1, ip2],
        landing: v6,
    };
    assert_eq!(redir.peers(), vec![ip1, ip2]);
    assert!(PreparedGateway::DnsFailed.peers().is_empty());

    // Duplicate begin while Checking or Ready+fresh is coalesced (returns None).
    let now = Instant::now();
    let mut prep = Preparation::default();
    assert_eq!(prep.begin(current.clone(), now), None, "suspended prep must not begin");
    prep.confirm_direct();
    let req = prep.begin(current.clone(), now).unwrap();
    assert_eq!(prep.begin(current.clone(), now), None, "in-flight checking coalesces");
    prep.finish(req, Some(PreparedGateway::Address(ip1)), now);
    assert_eq!(prep.begin(current.clone(), now), None, "fresh ready result coalesces");
}

#[test]
fn cache_validation_usable_address_redirect_authority_and_file_size_bounds() {
    // 1. Broadcast IPv4 and link-local IPv6 must be rejected by usable_address.
    assert_eq!(parse_address("255.255.255.255"), None);
    assert_eq!(parse_address("fe80::1"), None);
    assert_eq!(parse_address("0.0.0.0"), None);
    assert_eq!(parse_address("224.0.0.1"), None);

    // 2. Redirect rejects empty authority, whitespace, and control chars.
    let current = Gateway::new("vpn.example.test", 443).unwrap();
    for bad in [
        b"HTTP/1.1 302 Found\r\nLocation: https:///login\r\n\r\n".as_slice(),
        b"HTTP/1.1 302 Found\r\nLocation: https://bad host/login\r\n\r\n",
        b"HTTP/1.1 302 Found\r\nLocation: https://bad\x01host/login\r\n\r\n",
    ] {
        assert_eq!(parse_https_redirect(bad, &current), None);
    }

    // 3. checked_lookup distinguishes NotFound (Ok([])) from corrupt JSON (Err).
    let dir = Scratch::new();
    assert_eq!(checked_lookup(&dir.0, HOST, 443).unwrap(), Vec::<String>::new());

    let now = unix_time().unwrap();
    assert!(now > 1_600_000_000, "unix_time must return realistic epoch seconds, got {now}");
    let ip_single = parse_address(FIRST).unwrap();
    assert_eq!(PreparedGateway::Address(ip_single).peers(), vec![ip_single]);
    let cache_file = dir.0.join("login-gateway-cache.json");
    let write_raw = |json: &str| {
        std::fs::write(&cache_file, json).unwrap();
        std::fs::set_permissions(&cache_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    };

    // Wrong version, duplicate gateway, duplicate peer, invalid host, broadcast peer -> all rejected.
    let bad_caches = [
        format!(r#"{{"version":2,"gateways":[{{"gateway":{{"host":"{HOST}","port":443}},"peers":[{{"address":"{FIRST}","used_at":{now}}}]}}]}}"#),
        format!(r#"{{"version":1,"gateways":[{{"gateway":{{"host":"{HOST}","port":443}},"peers":[{{"address":"{FIRST}","used_at":{now}}}]}},{{"gateway":{{"host":"{HOST}","port":443}},"peers":[{{"address":"192.0.2.11","used_at":{now}}}]}}]}}"#),
        format!(r#"{{"version":1,"gateways":[{{"gateway":{{"host":"{HOST}","port":443}},"peers":[{{"address":"{FIRST}","used_at":{now}}},{{"address":"{FIRST}","used_at":{now}}}]}}]}}"#),
        format!(r#"{{"version":1,"gateways":[{{"gateway":{{"host":"BAD HOST!","port":443}},"peers":[{{"address":"{FIRST}","used_at":{now}}}]}}]}}"#),
        format!(r#"{{"version":1,"gateways":[{{"gateway":{{"host":"{HOST}","port":443}},"peers":[{{"address":"255.255.255.255","used_at":{now}}}]}}]}}"#),
    ];
    for raw in &bad_caches {
        write_raw(raw);
        assert!(checked_lookup(&dir.0, HOST, 443).is_err(), "tampered cache must fail validation: {raw}");
        assert!(lookup(&dir.0, HOST, 443).is_empty());
    }

    // Too many peers (> MAX_ADDRESSES) and too many gateways (> MAX_GATEWAYS) rejected.
    let peers: Vec<String> = (1..=(MAX_ADDRESSES + 1))
        .map(|i| format!(r#"{{"address":"192.0.2.{i}","used_at":{now}}}"#))
        .collect();
    write_raw(&format!(r#"{{"version":1,"gateways":[{{"gateway":{{"host":"{HOST}","port":443}},"peers":[{}]}}]}}"#, peers.join(",")));
    assert!(checked_lookup(&dir.0, HOST, 443).is_err());

    let gws: Vec<String> = (0..=(MAX_GATEWAYS))
        .map(|i| format!(r#"{{"gateway":{{"host":"gw{i}.example.test","port":443}},"peers":[{{"address":"{FIRST}","used_at":{now}}}]}}"#))
        .collect();
    write_raw(&format!(r#"{{"version":1,"gateways":[{}]}}"#, gws.join(",")));
    assert!(checked_lookup(&dir.0, "gw0.example.test", 443).is_err());

    // 4. Exact MAX_FILE_BYTES accepted; MAX_FILE_BYTES + 1 rejected.
    let valid_base = format!(r#"{{"version":1,"gateways":[{{"gateway":{{"host":"{HOST}","port":443}},"peers":[{{"address":"{FIRST}","used_at":{now}}}]}}]}}"#);
    let exact = format!("{valid_base}{}", " ".repeat(MAX_FILE_BYTES - valid_base.len()));
    assert_eq!(exact.len(), MAX_FILE_BYTES);
    write_raw(&exact);
    assert_eq!(checked_lookup(&dir.0, HOST, 443).unwrap(), vec![FIRST.to_string()]);
    write_raw(&format!("{exact} "));
    assert!(checked_lookup(&dir.0, HOST, 443).is_err(), "MAX_FILE_BYTES + 1 must be rejected");
}

#[test]
fn recent_addresses_filters_fresh_and_caps_at_twelve() {
    let missing = Scratch::new();
    let absent = missing.0.join("does-not-exist");
    assert!(recent_addresses(&absent).is_empty());

    let dir = Scratch::new();
    let g1: Vec<String> = (1..=8).map(|i| format!("192.0.2.{i}")).collect();
    let g1_ref: Vec<&str> = g1.iter().map(String::as_str).collect();
    remember_all(&dir.0, "gw1.example", 443, &g1_ref).unwrap();

    let g2: Vec<String> = (1..=8).map(|i| format!("198.51.100.{i}")).collect();
    let g2_ref: Vec<&str> = g2.iter().map(String::as_str).collect();
    remember_all(&dir.0, "gw2.example", 443, &g2_ref).unwrap();

    let recent = recent_addresses(&dir.0);
    assert_eq!(recent.len(), 12, "recent_addresses must cap at 12 peers");
    assert_eq!(recent[0], "198.51.100.1".parse::<IpAddr>().unwrap());
    assert_eq!(recent[7], "198.51.100.8".parse::<IpAddr>().unwrap());
    assert_eq!(recent[8], "192.0.2.1".parse::<IpAddr>().unwrap());
    assert_eq!(recent[11], "192.0.2.4".parse::<IpAddr>().unwrap());

    // Stale peers must be excluded while fresh peers remain.
    let now = unix_time().unwrap();
    let expired = now.saturating_sub(ADDRESS_TTL.as_secs() + 10);
    let raw = format!(
        r#"{{"version":1,"gateways":[{{"gateway":{{"host":"{HOST}","port":443}},"peers":[{{"address":"192.0.2.50","used_at":{now}}},{{"address":"192.0.2.51","used_at":{expired}}}]}}]}}"#
    );
    let path = dir.0.join(FILE.to_str().unwrap());
    fs::write(&path, raw).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        recent_addresses(&dir.0),
        vec!["192.0.2.50".parse::<IpAddr>().unwrap()]
    );
}

#[test]
fn parse_https_redirect_and_preparation_guards_reject_unsafe_redirects_and_stale_probes() {
    let cur443 = Gateway::new(HOST, 443).unwrap();
    let cur8443 = Gateway::new(HOST, 8443).unwrap();
    assert_eq!(cur443.server_string(), HOST);
    assert_eq!(cur8443.server_string(), format!("{HOST}:8443"));
    assert_eq!(
        Gateway::new("[2001:db8::2]", 8443).unwrap().server_string(),
        "[2001:db8::2]:8443"
    );

    // Valid 302 CRLF redirect on same port.
    assert_eq!(
        parse_https_redirect(
            b"HTTP/1.1 302 Found\r\nLocation: https://gw2.example/login?x=1\r\n\r\n",
            &cur443
        ),
        Gateway::new("gw2.example", 443)
    );
    // Valid 307 LF-only IPv6 redirect on matching non-443 port.
    assert_eq!(
        parse_https_redirect(
            b"HTTP/1.0 307 Temporary Redirect\nlocation: HTTPS://[2001:db8::9]:8443/next\n\n",
            &cur8443
        ),
        Gateway::new("[2001:db8::9]", 8443)
    );
    // Header block without blank line still parses valid redirect.
    assert_eq!(
        parse_https_redirect(
            b"HTTP/1.1 302 Found\r\nLocation: https://gw2.example/without-blank\r\n",
            &cur443
        ),
        Gateway::new("gw2.example", 443)
    );
    // Unsafe / invalid redirects must all be rejected.
    for bad in [
        &b"HTTP/1.1 302 Found\r\nLocation: http://gw2.example/login\r\n\r\n"[..],
        &b"HTTP/1.1 302 Found\r\nLocation: https://gw2.example:8443/login\r\n\r\n"[..],
        &b"HTTP/1.1 302 Found\r\nLocation: https://vpn.example/login\r\n\r\n"[..],
        &b"HTTP/1.1 302 Found\r\nLocation: https://user@gw2.example/login\r\n\r\n"[..],
        &b"HTTP/1.1 200 OK\r\nLocation: https://gw2.example/login\r\n\r\n"[..],
        &b"HTTP/2 302 Found\r\nLocation: https://gw2.example/login\r\n\r\n"[..],
        &b"HTTP/1.1 302 Found\r\nLocation: https://gw 2.example/\r\n\r\n"[..],
        &b"HTTP/1.1 302 Found\r\nLocation: https://2001:db8::9:443/\r\n\r\n"[..],
    ] {
        assert_eq!(
            parse_https_redirect(bad, &cur443),
            None,
            "must reject: {:?}",
            String::from_utf8_lossy(bad)
        );
    }

    // usable_address rejections and IPv4-mapped IPv6 canonicalization.
    for bad_ip in ["255.255.255.255", "0.0.0.0", "224.0.0.1", "fe80::1", "::", "ff02::1"] {
        assert_eq!(parse_address(bad_ip), None, "{bad_ip} must be rejected");
    }
    assert_eq!(
        parse_address("::ffff:192.0.2.1"),
        Some("192.0.2.1".parse::<IpAddr>().unwrap())
    );

    // Preparation state machine transitions and guards.
    let mut prep = Preparation::default();
    let t0 = Instant::now();
    assert_eq!(prep.begin(cur443.clone(), t0), None, "Suspended must refuse begin");
    assert_eq!(prep.status(&cur443, t0), PreparationStatus::Idle);

    prep.confirm_direct();
    let req1 = prep.begin(cur443.clone(), t0).expect("Direct allows begin");
    assert_eq!(prep.status(&cur443, t0), PreparationStatus::Preparing);
    assert_eq!(prep.status(&cur443, t0 + PROBE_BUDGET), PreparationStatus::TimedOut);
    assert_eq!(prep.begin(cur443.clone(), t0 + Duration::from_millis(100)), None, "in-flight duplicate rejected");

    // Stale request id is ignored.
    prep.finish(req1 + 99, Some(PreparedGateway::CertificateRejected), t0);
    assert_eq!(prep.status(&cur443, t0), PreparationStatus::Preparing);

    let ip1: IpAddr = FIRST.parse().unwrap();
    let ip2: IpAddr = SECOND.parse().unwrap();
    let redir = PreparedGateway::Redirect {
        ip: ip1,
        extras: vec![ip1, ip2],
        landing: Gateway::new("gw2.example", 443).unwrap(),
    };
    assert_eq!(redir.peers(), vec![ip1, ip2]);
    prep.finish(req1, Some(redir), t0 + Duration::from_millis(100));
    assert_eq!(prep.status(&cur443, t0 + Duration::from_millis(100)), PreparationStatus::Ready);
    assert_eq!(prep.status(&cur443, t0 + PREPARATION_TTL + Duration::from_secs(1)), PreparationStatus::Idle);
    // Active fresh usable result suppresses duplicate begin.
    assert_eq!(prep.begin(cur443.clone(), t0 + Duration::from_millis(200)), None);
    // Wrong target consumes state and returns None.
    assert_eq!(prep.take_for_intent(Some(&cur8443), t0 + Duration::from_millis(200)), None);
    assert_eq!(prep.status(&cur443, t0 + Duration::from_millis(200)), PreparationStatus::Idle);

    // Non-usable failure statuses map accurately (re-arm after take_for_intent suspended state).
    prep.confirm_direct();
    for (res, expected) in [
        (Some(PreparedGateway::CertificateRejected), PreparationStatus::CertificateRejected),
        (Some(PreparedGateway::DnsFailed), PreparationStatus::DnsFailed),
        (Some(PreparedGateway::TimedOut), PreparationStatus::TimedOut),
        (None, PreparationStatus::Unavailable),
    ] {
        let req = prep.begin(cur443.clone(), t0).unwrap();
        prep.finish(req, res, t0);
        assert_eq!(prep.status(&cur443, t0), expected);
    }
}

#[test]
fn round2_login_cache_boundaries_and_fs_hardening_mutants_killed() {
    // 1. MAX_FILE_BYTES (256*1024 vs 256+1024=1280): a valid cache > 1500 bytes must load.
    let dir_big = Scratch::new();
    for i in 0..24 {
        remember(&dir_big.0, &format!("gateway-{i:02}.example"), 443, FIRST).unwrap();
    }
    let size = fs::metadata(dir_big.0.join(FILE.to_str().unwrap())).unwrap().len();
    assert!(size > 1500, "expected cache file > 1500 bytes, got {size}");
    assert_eq!(lookup(&dir_big.0, "gateway-00.example", 443), vec![FIRST]);

    // 2. ADDRESS_TTL (30d vs any + or / mutation <= 86430s): entry aged 2 days remains valid.
    let mut cache = Cache::default();
    let key = Gateway::new(HOST, 443).unwrap();
    let t_base = 10_000_000u64;
    cache.record(key.clone(), parse_address(FIRST).unwrap(), t_base);
    assert_eq!(cache.addresses(&key, t_base + 2 * 24 * 60 * 60), vec![FIRST]);
    assert_eq!(cache.addresses(&key, t_base + 29 * 24 * 60 * 60), vec![FIRST]);
    assert!(cache.addresses(&key, t_base + 30 * 24 * 60 * 60).is_empty());

    // 3. open_private_directory rejects a symlink to a valid 0700 directory (kills O_DIRECTORY|O_NOFOLLOW -> &).
    let parent = Scratch::new();
    let real_dir = parent.0.join("real");
    fs::DirBuilder::new().mode(0o700).create(&real_dir).unwrap();
    remember(&real_dir, HOST, 443, FIRST).unwrap();
    let link_dir = parent.0.join("link");
    symlink(&real_dir, &link_dir).unwrap();
    assert!(lookup(&link_dir, HOST, 443).is_empty());
    assert!(remember(&link_dir, HOST, 443, SECOND).is_err());

    // 4. open_at rejects a symlink to a 0600 valid cache JSON file (kills O_NOFOLLOW|O_CLOEXEC -> &).
    let dir_sym = Scratch::new();
    let target = dir_sym.0.join("valid-target.json");
    fs::copy(real_dir.join(FILE.to_str().unwrap()), &target).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&target, dir_sym.0.join(FILE.to_str().unwrap())).unwrap();
    assert!(lookup(&dir_sym.0, HOST, 443).is_empty());

    // 5. read_cache rejects a 0600 FIFO immediately with PermissionDenied (kills O_RDONLY|O_NONBLOCK -> & and !is_file()|| -> &&).
    let dir_fifo = Scratch::new();
    let fifo = dir_fifo.0.join(FILE.to_str().unwrap());
    let c_fifo = CString::new(fifo.to_str().unwrap()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) }, 0);
    assert!(lookup(&dir_fifo.0, HOST, 443).is_empty());
    let fifo_dir_handle = open_private_directory(&dir_fifo.0).unwrap();
    assert_eq!(
        read_cache(&fifo_dir_handle).err().expect("FIFO cache file must fail").kind(),
        io::ErrorKind::PermissionDenied,
        "FIFO cache file must fail with PermissionDenied (not WouldBlock)"
    );

    // 5b. parse_https_redirect rejects empty authority, userinfo '@', whitespace, and control chars independently.
    let cur443 = Gateway::new(HOST, 443).unwrap();
    for bad in [
        &b"HTTP/1.1 302 Found\r\nLocation: https:///only-path\r\n\r\n"[..],
        &b"HTTP/1.1 302 Found\r\nLocation: https://user@gw2.example/path\r\n\r\n"[..],
        &b"HTTP/1.1 302 Found\r\nLocation: https://gw2\x07.example/path\r\n\r\n"[..],
        &b"HTTP/1.1 302 Found\r\nLocation: https://gw2\texample/path\r\n\r\n"[..],
    ] {
        assert_eq!(parse_https_redirect(bad, &cur443), None);
    }

    // 6. read_cache rejects a 0600 valid cache with nlink > 1 (kills nlink() > 1 -> <).
    let dir_hl = Scratch::new();
    remember(&dir_hl.0, HOST, 443, FIRST).unwrap();
    fs::hard_link(dir_hl.0.join(FILE.to_str().unwrap()), dir_hl.0.join("alias")).unwrap();
    assert!(lookup(&dir_hl.0, HOST, 443).is_empty());

    // 7. Preparation::begin_with_budget at exact deadline allows a new request (kills now < *deadline -> <=).
    let mut prep = Preparation::default();
    prep.confirm_direct();
    let t0 = Instant::now();
    let _req1 = prep.begin_with_budget(key.clone(), t0, PROBE_BUDGET).unwrap();
    assert!(
        prep.begin_with_budget(key.clone(), t0 + PROBE_BUDGET, PROBE_BUDGET).is_some(),
        "begin_with_budget at exact deadline must start a fresh request"
    );
}
