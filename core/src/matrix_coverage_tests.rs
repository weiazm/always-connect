//! Runtime coverage tests closing remaining matrix registration gaps
//! (`spec/test-matrix.toml`, DESIGN §147): persisted-file corruption/truncation
//! recovery, external `ps` execution, and `oc_engine::Event::Datagram`.

use std::ffi::CStr;
use std::fs;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::Duration;

use crate::network_guard::{Guard, Settings};
use crate::oc_engine::{Config, Engine, Hooks};

#[test]
fn guard_json_and_last_release_json_recover_from_corruption_and_foreign_boot() {
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path();

    // 1. Corrupt / truncated / empty guard.json & last-release.json
    for bad in [&b""[..], b"{", b"not json", b"{\"boot\":123}"] {
        fs::write(support.join("guard.json"), bad).unwrap();
        fs::write(support.join("last-release.json"), bad).unwrap();
        let guard = Arc::new(Guard::new(Settings {
            support_dir: support.to_path_buf(),
            boot: Some("boot-current".into()),
            grace: Duration::from_secs(120),
            pfctl: None,
        }));
        guard.adopt_at_start();
        assert!(!guard.is_holding_locked(), "corrupt guard.json must fail open on startup");
        assert!(guard.last_release().is_none(), "corrupt last-release.json must return None");
    }

    // 2. Foreign-boot guard.json must be discarded at start (DESIGN §23.12)
    let foreign = serde_json::json!({
        "holder": "own:1",
        "connected": false,
        "boot": "boot-previous",
        "inputs": {
            "physicalIf": "en0",
            "tunnelIf": "utun0",
            "gatewayIps": ["198.51.100.1"],
            "allowNetworks": [],
            "localDns": [],
            "directTable": false
        }
    });
    fs::write(support.join("guard.json"), serde_json::to_vec(&foreign).unwrap()).unwrap();
    let guard = Arc::new(Guard::new(Settings {
        support_dir: support.to_path_buf(),
        boot: Some("boot-current".into()),
        grace: Duration::from_secs(120),
        pfctl: None,
    }));
    guard.adopt_at_start();
    assert!(!guard.is_holding_locked(), "foreign-boot guard.json must not hold network");
    assert!(!support.join("guard.json").exists(), "foreign-boot guard.json should be cleaned up");

    // 3. Valid last-release.json round-trip
    let valid_release = serde_json::json!({
        "reason": "user",
        "at": "2026-12-30T00:00:00Z"
    });
    fs::write(support.join("last-release.json"), serde_json::to_vec(&valid_release).unwrap()).unwrap();
    let loaded = guard.last_release().expect("valid last-release.json must parse");
    assert_eq!(loaded.reason, "user");
}

#[test]
fn login_gateway_cache_json_recovers_from_corruption_and_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path();
    fs::set_permissions(support, fs::Permissions::from_mode(0o700)).unwrap();
    let cache = support.join("login-gateway-cache.json");

    for bad in [&b""[..], b"{", b"{\"version\":999}", b"[]", b"\x00\xff\xfe"] {
        fs::write(&cache, bad).unwrap();
        fs::set_permissions(&cache, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            crate::login_cache::lookup(support, "vpn.example", 443).is_empty(),
            "corrupt login-gateway-cache.json must return empty"
        );
    }

    // Subsequent valid remember() overwrites cleanly and round-trips.
    crate::login_cache::remember(support, "vpn.example", 443, "198.51.100.7").unwrap();
    assert_eq!(
        crate::login_cache::lookup(support, "vpn.example", 443),
        vec!["198.51.100.7".to_string()]
    );
}

#[test]
fn proxy_routes_and_route_ledger_recover_from_corruption_truncation_and_foreign_boot() {
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path();

    for (proxy_body, ledger_body) in [
        ("", ""),
        ("garbage-header\nnot-a-route\n", "garbage-header\nbad row\n"),
        ("boot old-boot\nproxy-routes-v2\ntun 198.19.0.0/17 utun9 15\n", "boot old-boot\nv2\nadd -net 203.0.113.0/24 192.0.2.1\n"),
        ("boot cur-boot\nproxy-routes-v2\ntun broken\n", "boot cur-boot\nv2\n"),
    ] {
        fs::write(support.join("proxy-routes"), proxy_body).unwrap();
        fs::write(support.join("route-ledger"), ledger_body).unwrap();

        let summary = crate::route_owner::sanitized_summary(support, "cur-boot");
        assert!(summary.pending_cleanup <= 3);
        let rows = crate::route_owner::current_rows(&support.join("route-ledger"), "cur-boot").unwrap_or_default();
        assert_eq!(rows.first().map(String::as_str), Some("boot cur-boot"));
        let restored = crate::route_owner::restore_at_start(support, Some("cur-boot"), true);
        assert!(!restored.is_empty());
    }
}

#[test]
fn ps_external_command_and_neighbor_daemon_detection() {
    // Executes real `/bin/ps -axo comm=` through ac_neighbor_daemons FFI entry.
    let ptr = crate::ffi::ac_neighbor_daemons();
    if !ptr.is_null() {
        let csv = unsafe { CStr::from_ptr(ptr) }.to_str().expect("valid UTF-8 CSV").to_owned();
        crate::ffi::ac_string_free(ptr);
        for item in csv.split(',').filter(|s| !s.is_empty()) {
            assert!(!item.contains('\n') && item.len() < 128);
        }
    }
    // Edge inputs: empty, malformed, and matching daemon names.
    assert!(crate::network_neighbors::external_daemons("").is_empty());
    assert!(crate::network_neighbors::external_daemons("///\n\0\nnot-a-known-daemon\n").is_empty());
    let detected = crate::network_neighbors::external_daemons(
        "/usr/local/bin/mihomo\n/opt/tools/sing-box\n/bin/zsh\n",
    );
    assert!(detected.contains("mihomo") && detected.contains("sing-box"), "known proxy daemons must be detected");
}

#[test]
fn engine_handles_datagram_event_without_stall_or_panic() {
    let dir = tempfile::tempdir().unwrap();
    let support = dir.path().to_path_buf();
    let guard = Arc::new(Guard::new(Settings {
        support_dir: support.clone(),
        boot: Some("test-boot".into()),
        grace: Duration::from_secs(120),
        pfctl: None,
    }));
    let hooks = Hooks {
        state: Box::new(|_, _| {}),
        terminal: Box::new(|_| {}),
        network_available: Box::new(|| true),
        physical_network: Box::new(|_| None),
        local_dns: Box::new(|_| vec![]),
        system_roots: Box::new(|| None),
        verify_bundled_code: Box::new(|_| false),
        stopped: Box::new(|| {}),
    };
    let engine = Engine::new(
        Config {
            no_routes: true,
            test_active: true,
            support_dir: support.to_string_lossy().into_owned(),
            boot_session: "test-boot".into(),
            script_path: "/usr/bin/true".into(),
            ..Config::default()
        },
        hooks,
        guard,
    );

    // Deliver Event::Datagram both while idle and with duplicate flow; engine must
    // process the event cleanly and respond to subsequent shutdown without stalling.
    let flow = crate::relay::DatagramFlow {
        listener: 4464,
        source: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 50000),
        peer: SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 443),
        interface: "en0".into(),
    };
    engine.note_datagram(flow.clone());
    engine.note_datagram(flow);
    engine.stop(false, false);
}
