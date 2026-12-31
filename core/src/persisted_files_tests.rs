//! Table-driven fault-injection tests for all persisted files (C-05, DESIGN §146.2).
//!
//! Exercises 7 fault modes across persisted state files:
//!   1. Corrupt (invalid bytes / malformed JSON / malformed rows)
//!   2. Truncated (half-written file)
//!   3. Empty (0-byte file)
//!   4. LegacyFormat (earlier schema / legacy filename)
//!   5. FutureVersion (unknown extra JSON fields / higher header version)
//!   6. NoWritePermission (0500 read-only parent directory)
//!   7. PowerLossHalfWrite (dangling `.tmp` alongside valid or 0-byte main file)
//!
//! Invariants verified: never leaks under drop protection, never traps the user
//! offline, reports clear errors where writes cannot succeed, and rebuilds
//! corrupt caches automatically on next write.

use crate::{geodata, login_cache, network_guard, network_snapshot, oc_engine, route_owner};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, Debug)]
enum FileFault {
    Corrupt,
    Truncated,
    Empty,
    LegacyFormat,
    FutureVersion,
    NoWritePermission,
    PowerLossHalfWrite,
}

const SEVEN_FAULTS: &[FileFault] = &[
    FileFault::Corrupt,
    FileFault::Truncated,
    FileFault::Empty,
    FileFault::LegacyFormat,
    FileFault::FutureVersion,
    FileFault::NoWritePermission,
    FileFault::PowerLossHalfWrite,
];

fn fresh_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "ac-c05-{tag}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn install_template(tpl_name: &str, body: &str, dest: &Path) {
    static INIT: Mutex<()> = Mutex::new(());
    let tpl = {
        let _g = INIT.lock().unwrap();
        let base = std::env::temp_dir().join(format!("ac-c05-tpl-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&base);
        let path = base.join(tpl_name);
        if !path.exists() {
            let tmp = base.join(format!(".{tpl_name}.{}.tmp", std::process::id()));
            std::fs::write(&tmp, body).unwrap();
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
            let _ = std::fs::rename(&tmp, &path);
            let _ = std::fs::remove_file(&tmp);
        }
        path
    };
    let _ = std::fs::remove_file(dest);
    if std::fs::hard_link(&tpl, dest).is_err() {
        let tmp = dest.with_extension("copy.tmp");
        std::fs::copy(&tpl, &tmp).unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&tmp, dest).unwrap();
    }
}

fn install_pfctl(dest: &Path) {
    install_template(
        "fake-pfctl.sh",
        "#!/bin/sh\n\
         D=$(dirname \"$0\")\n\
         echo \"$*\" >> \"$D/pfctl.log\"\n\
         case \"$*\" in\n\
           -E) echo 'Token : 2001' >&2 ;;\n\
           '-s info') echo 'Status: Enabled' ;;\n\
           '-s rules') echo 'anchor \"com.apple/300.AlwaysConnect\" all' ;;\n\
           '-s Interfaces -v') echo 'en0' ;;\n\
           '-a com.apple -s Anchors') echo '  com.apple/300.AlwaysConnect' ;;\n\
           *'-s rules') cat \"$D/current.rules\" 2>/dev/null || true ;;\n\
           *'-F rules') : > \"$D/current.rules\" ;;\n\
           *'-f -') cat > \"$D/current.rules.tmp.$$\" && mv -f \"$D/current.rules.tmp.$$\" \"$D/current.rules\" ;;\n\
         esac\n",
        dest,
    );
}

fn is_non_root() -> bool {
    unsafe { libc::geteuid() != 0 }
}

/// 1. `guard.json` (+ legacy `pf-state.json` & `proxy-pf-token`) across all 7 faults.
#[test]
fn persisted_file_guard_json_seven_faults() {
    let valid_guard = |boot: &str| {
        format!(
            r#"{{"bootSession":"{boot}","token":"1001","holder":"own:5","connected":true,"inputs":{{"tunnelIf":"utun9","gatewayIps":["198.51.100.7"],"physicalIf":"en0","allowNetworks":["192.168.1.0/24"]}}}}"#
        )
    };

    for &fault in SEVEN_FAULTS {
        let dir = fresh_dir(&format!("guard-{fault:?}"));
        let pfctl = dir.join("pfctl");
        install_pfctl(&pfctl);
        let support = dir.join("support");
        std::fs::create_dir_all(&support).unwrap();
        std::fs::set_permissions(&support, std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard_path = support.join("guard.json");

        match fault {
            FileFault::Corrupt => {
                std::fs::write(&guard_path, b"\xff\xfe{not-valid-json").unwrap();
            }
            FileFault::Truncated => {
                let s = valid_guard("boot-1");
                std::fs::write(&guard_path, &s[..s.len() / 2]).unwrap();
            }
            FileFault::Empty => {
                std::fs::write(&guard_path, b"").unwrap();
            }
            FileFault::LegacyFormat => {
                std::fs::write(support.join("pf-state.json"), b"{\"legacy\":true}").unwrap();
                std::fs::write(support.join("proxy-pf-token"), b"9988\n").unwrap();
                // Legacy pre-§124 Swift record format with allowDNS field.
                let old_swift = r#"{"bootSession":"boot-1","token":"1001","holder":"cisco","connected":true,"inputs":{"tunnelIf":"utun9","gatewayIps":["198.51.100.7"],"physicalIf":"en0","allowNetworks":[],"allowDNS":true}}"#;
                std::fs::write(&guard_path, old_swift).unwrap();
            }
            FileFault::FutureVersion => {
                let future = r#"{"bootSession":"boot-1","token":"1001","holder":"own:9","connected":true,"futureFlag":true,"futureObj":{"ver":99},"inputs":{"tunnelIf":"utun9","gatewayIps":["198.51.100.7"],"physicalIf":"en0","allowNetworks":["192.168.1.0/24"],"futureInput":123}}"#;
                std::fs::write(&guard_path, future).unwrap();
            }
            FileFault::NoWritePermission => {
                if is_non_root() {
                    std::fs::set_permissions(&support, std::fs::Permissions::from_mode(0o500)).unwrap();
                }
            }
            FileFault::PowerLossHalfWrite => {
                // Valid main guard.json + half-written guard.json.tmp left by a power cut.
                std::fs::write(&guard_path, valid_guard("boot-1")).unwrap();
                std::fs::write(support.join("guard.json.tmp"), b"{\"bootSession\":\"bo").unwrap();
            }
        }

        let guard = Arc::new(network_guard::Guard::new(network_guard::Settings {
            support_dir: support.clone(),
            boot: Some("boot-1".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into_owned()),
        }));
        guard.adopt_at_start();

        match fault {
            FileFault::Corrupt | FileFault::Truncated | FileFault::Empty => {
                // Must release pf (never trap the user offline) and remove unreadable file.
                assert!(!guard.is_holding_locked(), "{fault:?}: corrupt/empty guard.json must not trap offline");
                assert!(!guard_path.exists(), "{fault:?}: unreadable guard.json must be removed");
                let log = std::fs::read_to_string(dir.join("pfctl.log")).unwrap_or_default();
                assert!(log.contains("-F rules"), "{fault:?}: must flush anchor on unreadable guard.json");
            }
            FileFault::LegacyFormat => {
                assert!(!support.join("pf-state.json").exists(), "legacy pf-state.json removed");
                assert!(!support.join("proxy-pf-token").exists(), "legacy proxy-pf-token removed");
                assert!(guard.is_holding_locked(), "same-boot legacy guard record still adopted without leaking");
                guard.release(None, network_guard::reason::USER);
            }
            FileFault::FutureVersion | FileFault::PowerLossHalfWrite => {
                // Same-boot valid/future record must be adopted without leaking.
                assert!(guard.is_holding_locked(), "{fault:?}: same-boot guard must stay held");
                assert!(guard.release(None, network_guard::reason::USER) == false, "{fault:?}: manual release clears hold");
            }
            FileFault::NoWritePermission => {
                // Even if guard.json cannot be written, in-memory pf apply must still enforce protection (fail-closed).
                let holder = guard.new_own_holder();
                let inputs = network_guard::Inputs {
                    tunnel_if: "utun9".into(),
                    gateway_ips: vec!["198.51.100.7".into()],
                    physical_if: "en0".into(),
                    ..network_guard::Inputs::default()
                };
                assert!(guard.apply(&holder, false, &inputs).is_none(), "read-only support dir must not disable pf");
                assert!(guard.is_holding_locked(), "protection must still hold in memory");
                guard.release(Some(&holder), network_guard::reason::USER);
                let _ = std::fs::set_permissions(&support, std::fs::Permissions::from_mode(0o700));
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 2. `last-release.json` across all 7 faults.
#[test]
fn persisted_file_last_release_json_seven_faults() {
    for &fault in SEVEN_FAULTS {
        let dir = fresh_dir(&format!("release-{fault:?}"));
        let support = dir.join("support");
        std::fs::create_dir_all(&support).unwrap();
        let path = support.join("last-release.json");

        match fault {
            FileFault::Corrupt => std::fs::write(&path, b"not-json!!!").unwrap(),
            FileFault::Truncated => std::fs::write(&path, b"{\"reason\":\"reb").unwrap(),
            FileFault::Empty => std::fs::write(&path, b"").unwrap(),
            FileFault::LegacyFormat => {
                std::fs::write(&path, b"{\"reason\":\"reboot\",\"at\":\"2026-12-30T00:00:00Z\"}").unwrap()
            }
            FileFault::FutureVersion => {
                std::fs::write(
                    &path,
                    b"{\"reason\":\"upgrade\",\"at\":\"2026-12-30T00:00:01Z\",\"futureDetail\":\"v2\"}",
                )
                .unwrap()
            }
            FileFault::NoWritePermission => {
                if is_non_root() {
                    std::fs::set_permissions(&support, std::fs::Permissions::from_mode(0o500)).unwrap();
                }
            }
            FileFault::PowerLossHalfWrite => {
                std::fs::write(&path, b"{\"reason\":\"app-gone\",\"at\":\"2026-12-30T00:00:02Z\"}").unwrap();
                std::fs::write(support.join("last-release.json.tmp"), b"{\"reason\":").unwrap();
            }
        }

        let guard = network_guard::Guard::new(network_guard::Settings {
            support_dir: support.clone(),
            boot: Some("boot-1".into()),
            grace: Duration::from_secs(120),
            pfctl: None,
        });
        let got = guard.last_release();
        match fault {
            FileFault::Corrupt | FileFault::Truncated | FileFault::Empty | FileFault::NoWritePermission => {
                assert!(got.is_none(), "{fault:?}: unreadable/missing last-release returns None without panic");
            }
            FileFault::LegacyFormat => assert_eq!(got.unwrap().reason, "reboot"),
            FileFault::FutureVersion => assert_eq!(got.unwrap().reason, "upgrade"),
            FileFault::PowerLossHalfWrite => assert_eq!(got.unwrap().reason, "app-gone"),
        }
        let _ = std::fs::set_permissions(&support, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 3. `route-ledger` (+ legacy `route-state` & `direct-routes`) across all 7 faults.
#[test]
fn persisted_file_route_ledger_seven_faults() {
    for &fault in SEVEN_FAULTS {
        let dir = fresh_dir(&format!("ledger-{fault:?}"));
        let ledger = dir.join("route-ledger");

        match fault {
            FileFault::Corrupt => std::fs::write(&ledger, b"boot boot-1\ntunnel {broken-json\n").unwrap(),
            FileFault::Truncated => std::fs::write(&ledger, b"boot boot-1\ntunnel {\"tunn").unwrap(),
            FileFault::Empty => std::fs::write(&ledger, b"").unwrap(),
            FileFault::LegacyFormat => {
                std::fs::write(dir.join("route-state"), b"boot boot-old\n").unwrap();
                std::fs::write(dir.join("direct-routes"), b"boot boot-old\n192.0.2.1\n").unwrap();
            }
            FileFault::FutureVersion => {
                std::fs::write(
                    &ledger,
                    b"boot boot-1\ntunnel {\"tunnel_if\":\"utun9\",\"futureField\":123}\n",
                )
                .unwrap();
            }
            FileFault::NoWritePermission => {
                std::fs::write(&ledger, b"boot boot-old\n").unwrap();
                if is_non_root() {
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
                }
            }
            FileFault::PowerLossHalfWrite => {
                std::fs::write(&ledger, b"boot boot-1\n192.0.2.9/32\n").unwrap();
                std::fs::write(dir.join(".route-ledger.tmp.12345"), b"boot boot-1\ntunnel {").unwrap();
            }
        }

        // Must never panic on observation or startup restore (no_routes=true).
        let _summary = route_owner::sanitized_summary(&dir, "boot-1");
        #[cfg(target_os = "macos")]
        let _rows = route_owner::observation_rows(&dir);
        let outcome = route_owner::restore_at_start(&dir, Some("boot-1"), true);
        assert!(!outcome.is_empty(), "{fault:?}: restore_at_start returns a status string");

        if matches!(fault, FileFault::LegacyFormat) {
            assert!(!dir.join("route-state").exists() || outcome == "none" || outcome == "dropped");
        }
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 4. `proxy-routes` across all 7 faults.
#[test]
fn persisted_file_proxy_routes_seven_faults() {
    for &fault in SEVEN_FAULTS {
        let dir = fresh_dir(&format!("proxy-routes-{fault:?}"));
        let path = dir.join("proxy-routes");

        match fault {
            FileFault::Corrupt => std::fs::write(&path, b"boot boot-1\nproxy-routes-v2\n??? garbage line\n").unwrap(),
            FileFault::Truncated => std::fs::write(&path, b"boot boot-1\nproxy-routes-v2\nreject 198.18").unwrap(),
            FileFault::Empty => std::fs::write(&path, b"").unwrap(),
            FileFault::LegacyFormat => std::fs::write(&path, b"boot boot-old\n198.18.0.0/15\n").unwrap(),
            FileFault::FutureVersion => {
                std::fs::write(&path, b"boot boot-1\nproxy-routes-v99\nfuture 198.18.0.0/15\n").unwrap();
            }
            FileFault::NoWritePermission => {
                std::fs::write(&path, b"boot boot-old\nproxy-routes-v2\n").unwrap();
                if is_non_root() {
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
                }
            }
            FileFault::PowerLossHalfWrite => {
                std::fs::write(&path, b"boot boot-1\nproxy-routes-v2\n").unwrap();
                std::fs::write(dir.join(".proxy-routes.tmp.999"), b"boot boot-1\nproxy-rou").unwrap();
            }
        }

        let (status, held) = route_owner::proxy::restore_at_start(&path, Some("boot-1"), true);
        assert!(!status.is_empty(), "{fault:?}: proxy restore_at_start returns status");
        match fault {
            FileFault::Empty => assert_eq!(status, "none"),
            FileFault::NoWritePermission if is_non_root() => {
                assert_eq!(status, "unconfirmed", "read-only dir must report unconfirmed instead of silently passing");
                assert!(!held);
            }
            _ => {}
        }
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 5. `login-gateway-cache.json` across all 7 faults.
#[test]
fn persisted_file_login_gateway_cache_seven_faults() {
    for &fault in SEVEN_FAULTS {
        let dir = fresh_dir(&format!("login-cache-{fault:?}"));
        let path = dir.join("login-gateway-cache.json");

        match fault {
            FileFault::Corrupt => {
                std::fs::write(&path, b"{{not-json").unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            FileFault::Truncated => {
                login_cache::remember(&dir, "vpn.example", 443, "198.51.100.7").unwrap();
                let raw = std::fs::read(&path).unwrap();
                std::fs::write(&path, &raw[..raw.len().min(25)]).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            FileFault::Empty => {
                std::fs::write(&path, b"").unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            FileFault::LegacyFormat => {
                // Pre-v1 / legacy schema version: fail-closed miss, rebuilds cleanly on next remember().
                std::fs::write(&path, r#"{"version":0,"gateways":[]}"#).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            FileFault::FutureVersion => {
                let future = r#"{"version":99,"gateways":[],"futureField":"x"}"#;
                std::fs::write(&path, future).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            }
            FileFault::NoWritePermission => {
                if is_non_root() {
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
                }
            }
            FileFault::PowerLossHalfWrite => {
                login_cache::remember(&dir, "vpn.example", 443, "198.51.100.7").unwrap();
                std::fs::write(dir.join(".login-gateway-cache.tmp.123"), b"{\"version\":1,\"gateways\":[").unwrap();
            }
        }

        let ips = login_cache::lookup(&dir, "vpn.example", 443);
        match fault {
            FileFault::Corrupt | FileFault::Truncated | FileFault::Empty => {
                assert!(ips.is_empty(), "{fault:?}: fail-closed must return empty peers");
                // Must automatically rebuild on next remember().
                login_cache::remember(&dir, "vpn.example", 443, "198.51.100.8").unwrap();
                assert_eq!(login_cache::lookup(&dir, "vpn.example", 443), vec!["198.51.100.8"]);
            }
            FileFault::LegacyFormat => {
                assert!(ips.is_empty());
                login_cache::remember(&dir, "vpn.example", 443, "198.51.100.9").unwrap();
                assert_eq!(login_cache::lookup(&dir, "vpn.example", 443), vec!["198.51.100.9"]);
            }
            FileFault::FutureVersion => {
                // Unknown future fields either fail closed or decode safely; never panic and allow rebuild.
                if ips.is_empty() {
                    login_cache::remember(&dir, "vpn.example", 443, "198.51.100.10").unwrap();
                    assert_eq!(login_cache::lookup(&dir, "vpn.example", 443), vec!["198.51.100.10"]);
                } else {
                    assert_eq!(ips, vec!["198.51.100.7"]);
                }
            }
            FileFault::NoWritePermission => {
                assert!(ips.is_empty());
                if is_non_root() {
                    assert!(
                        login_cache::remember(&dir, "vpn.example", 443, "198.51.100.7").is_err(),
                        "read-only dir must return error instead of pretending success"
                    );
                }
            }
            FileFault::PowerLossHalfWrite => {
                assert_eq!(ips, vec!["198.51.100.7"], "dangling tmp file must not break valid cache");
            }
        }
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 6. `GeoData/{geosite.txt, version}` across all 7 faults.
#[test]
fn persisted_file_geodata_seven_faults() {
    let valid_text = b"[cn]\nexample.cn\n";
    for &fault in SEVEN_FAULTS {
        let dir = fresh_dir(&format!("geodata-{fault:?}"));
        let site = dir.join("geosite.txt");
        let ver = dir.join("version");

        match fault {
            FileFault::Corrupt => {
                std::fs::write(&site, b"\xff\xfe\x00\x01corrupt").unwrap();
                assert!(geodata::list_range(&std::fs::read(&site).unwrap(), "cn").is_none());
                // Installing corrupt dat must refuse and leave existing good file untouched.
                std::fs::write(&site, valid_text).unwrap();
                let (err, changed) = geodata::install(b"not-a-protobuf-dat", "v1", "abc", &dir, &[]);
                assert!(err.is_some() && !changed);
                assert_eq!(std::fs::read(&site).unwrap(), valid_text);
            }
            FileFault::Truncated => {
                std::fs::write(&site, b"[cn]\nexam").unwrap();
                let _ = geodata::list_range(&std::fs::read(&site).unwrap(), "cn");
                let (err, changed) = geodata::install(&[0x0a, 0x05, 0x01], "v1", "abc", &dir, &[]);
                assert!(err.is_some() && !changed);
            }
            FileFault::Empty => {
                std::fs::write(&site, b"").unwrap();
                assert!(geodata::list_range(&std::fs::read(&site).unwrap(), "cn").is_none());
                let (err, changed) = geodata::install(b"", "v1", "abc", &dir, &[]);
                assert!(err.is_some() && !changed);
            }
            FileFault::LegacyFormat => {
                std::fs::write(&ver, b"20250101\n").unwrap();
                std::fs::write(&site, valid_text).unwrap();
                assert!(geodata::list_range(&std::fs::read(&site).unwrap(), "cn").is_some());
            }
            FileFault::FutureVersion => {
                std::fs::write(&ver, b"20990101\nhash\nextra-future-line\n").unwrap();
                std::fs::write(&site, b"[future-meta]\nv=99\n[cn]\nexample.cn\n").unwrap();
                assert!(geodata::list_range(&std::fs::read(&site).unwrap(), "cn").is_some());
            }
            FileFault::NoWritePermission => {
                if is_non_root() {
                    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
                    let (err, changed) = geodata::install(b"bad", "v1", "abc", &dir, &[]);
                    assert!(err.is_some() && !changed);
                }
            }
            FileFault::PowerLossHalfWrite => {
                std::fs::write(&site, valid_text).unwrap();
                std::fs::write(dir.join(".geosite.txt.tmp"), b"[cn]\nhalf").unwrap();
                assert!(geodata::list_range(&std::fs::read(&site).unwrap(), "cn").is_some());
            }
        }
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// 7. `service-update.pending` marker validation faults.
#[test]
fn persisted_file_service_update_pending_faults() {
    let dir = fresh_dir("update-pending");
    let marker = dir.join("service-update.pending");

    // Missing -> false.
    assert!(!network_snapshot::service_update_pending(&dir));
    // Valid empty 0600 file -> true.
    std::fs::write(&marker, b"").unwrap();
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(network_snapshot::service_update_pending(&dir));
    // World-readable 0644 -> rejected (security boundary).
    std::fs::set_permissions(&marker, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(!network_snapshot::service_update_pending(&dir));
    // Symlink -> rejected.
    let target = dir.join("real-target");
    std::fs::write(&target, b"").unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    let _ = std::fs::remove_file(&marker);
    std::os::unix::fs::symlink(&target, &marker).unwrap();
    assert!(!network_snapshot::service_update_pending(&dir));

    let _ = std::fs::remove_dir_all(&dir);
}

/// 8. `session.json` (cookie cache) across all 7 faults via real `oc_engine`.
#[test]
fn persisted_file_session_cookie_seven_faults() {
    let valid_cookie = r#"{"cookie":"savedcookie77","gateway":"https://vpn.example","serverFingerprint":"","savedAtUnix":1700000000}"#;

    for &fault in SEVEN_FAULTS {
        let dir = fresh_dir(&format!("session-cookie-{fault:?}"));
        let support = dir.join("support");
        std::fs::create_dir_all(&support).unwrap();
        let cookie_dir = dir.join("cookie-dir");
        std::fs::create_dir_all(&cookie_dir).unwrap();
        let cookie_path = cookie_dir.join("session.json");
        let cred_log = dir.join("cred.log");

        // Stand-in openconnect prints whether --cookie-on-stdin was used and connects.
        let cli = dir.join("openconnect");
        install_template(
            "fake-oc-cookie.sh",
            "#!/bin/sh\n\
             D=$(dirname \"$0\")\n\
             mode=password\n\
             for a in \"$@\"; do [ \"$a\" = \"--cookie-on-stdin\" ] && mode=cookie; done\n\
             read -r val || true\n\
             printf '%s|%s\\n' \"$mode\" \"$val\" >> \"$D/cred.log\"\n\
             echo 'Cookie: webvpn=rebuiltcookie99; webvpncontext=ok'\n\
             echo 'AC_HOOK connect tun=utun9 gateway=198.51.100.7'\n\
             trap 'exit 0' TERM HUP\n\
             while :; do sleep 0.05; done\n",
            &cli,
        );

        match fault {
            FileFault::Corrupt => std::fs::write(&cookie_path, b"not-json").unwrap(),
            FileFault::Truncated => std::fs::write(&cookie_path, &valid_cookie[..30]).unwrap(),
            FileFault::Empty => std::fs::write(&cookie_path, b"").unwrap(),
            FileFault::LegacyFormat => {
                // Missing savedAtUnix/serverFingerprint -> falls back cleanly to password auth.
                std::fs::write(&cookie_path, r#"{"cookie":"old","gateway":"https://vpn.example"}"#).unwrap();
            }
            FileFault::FutureVersion => {
                let future = r#"{"cookie":"futurecookie88","gateway":"https://vpn.example","serverFingerprint":"","savedAtUnix":1700000000,"futureTag":"v2"}"#;
                std::fs::write(&cookie_path, future).unwrap();
            }
            FileFault::NoWritePermission => {
                if is_non_root() {
                    std::fs::set_permissions(&cookie_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
                }
            }
            FileFault::PowerLossHalfWrite => {
                std::fs::write(&cookie_path, valid_cookie).unwrap();
                std::fs::write(cookie_dir.join("session.json.tmp"), b"{\"cookie\":\"half").unwrap();
            }
        }

        let connected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let conn_c = Arc::clone(&connected);
        let guard = Arc::new(network_guard::Guard::new(network_guard::Settings {
            support_dir: support.clone(),
            boot: Some("boot-1".into()),
            grace: Duration::from_secs(120),
            pfctl: None,
        }));
        let engine = oc_engine::Engine::new(
            oc_engine::Config {
                no_routes: true,
                test_active: true,
                test_openconnect: Some(cli.to_string_lossy().into_owned()),
                script_path: "/usr/bin/true".into(),
                support_dir: support.to_string_lossy().into_owned(),
                cookie_store_path: cookie_path.to_string_lossy().into_owned(),
                physical_if: "en0".into(),
                drop_protection: false,
                password: "fallback-password".into(),
                username: "staff".into(),
                server: "https://vpn.example".into(),
                boot_session: "boot-1".into(),
                ..oc_engine::Config::default()
            },
            oc_engine::Hooks {
                state: Box::new(move |code, _| {
                    if code == 4 {
                        conn_c.store(true, Ordering::SeqCst);
                    }
                }),
                terminal: Box::new(|_| {}),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| None),
                local_dns: Box::new(|_| vec![]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| true),
                stopped: Box::new(|| {}),
            },
            guard,
        );
        engine.start();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !connected.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(connected.load(Ordering::SeqCst), "{fault:?}: engine must still connect");
        let log = std::fs::read_to_string(&cred_log).unwrap_or_default();
        match fault {
            FileFault::FutureVersion => {
                assert!(log.contains("cookie|futurecookie88"), "future session.json must reuse cookie without extra phone prompt");
            }
            FileFault::PowerLossHalfWrite => {
                assert!(log.contains("cookie|savedcookie77"), "dangling .tmp must not discard valid session.json");
            }
            _ => {
                assert!(log.contains("password|fallback-password"), "{fault:?}: must cleanly fall back to password auth");
                if !matches!(fault, FileFault::NoWritePermission) {
                    // Must automatically rebuild session.json with the new cookie.
                    let rebuilt = std::fs::read_to_string(&cookie_path).unwrap_or_default();
                    assert!(rebuilt.contains("rebuiltcookie99"), "{fault:?}: session.json must rebuild after connect");
                }
            }
        }
        engine.stop(false, false);
        drop(engine);
        std::thread::sleep(Duration::from_millis(50));
        let _ = std::fs::set_permissions(&cookie_dir, std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
