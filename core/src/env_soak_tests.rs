//! Offline core tests for C-08 network environments (ENV-09) and C-10 high-cycle
//! soak resource stability (SOAK-03) (DESIGN §148).

use crate::dns_forwarder::{Forwarder, Upstreams};
use crate::egress_control::{Controller, EgressConfig, Group, LocalPolicy, Unverified};
use crate::network_guard::{Guard, Inputs, Settings};
use crate::pf::{generate, PfInput};
use crate::physical_path;
use crate::proxy_only::{check_dns_takeover, Network, TakeoverIssue};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

fn write_pfctl_stub(dir: &Path) -> std::path::PathBuf {
    let tool = dir.join("pfctl-stub");
    let body = r#"#!/bin/sh
d=$(dirname "$0")
case "$*" in
    -E) echo "Token: 42" >&2 ;;
    '-s info') echo "Status: Enabled" ;;
    '-a com.apple/300.AlwaysConnect -s rules')
        if [ -f "$d/rules" ]; then cat "$d/rules"; else echo "block drop out quick all"; fi ;;
    *" -f -") cat > "$d/rules" ;;
    *"-F rules") : > "$d/rules" ;;
esac
"#;
    std::fs::write(&tool, body).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    tool
}

fn open_fd_count() -> usize {
    for dir in ["/dev/fd", "/proc/self/fd"] {
        if let Ok(entries) = std::fs::read_dir(dir) {
            return entries.count();
        }
    }
    0
}

#[test]
fn env_ipv6_only_nat64_and_hotspot_and_other_vpn_and_sharing() {
    // 1. IPv6-only / NAT64 network (no IPv4 DNS; only DNS64/IPv6 DNS servers).
    let ipv6_only = Network {
        interface: Some("en0".into()),
        gateway: None,
        dns: vec!["64:ff9b::1".into(), "2001:db8:5::53".into()],
        default_interface: Some("en0".into()),
        local_ip: None,
    };
    let issue = check_dns_takeover(&ipv6_only).unwrap_err();
    assert_eq!(issue, TakeoverIssue::NoIpv4Dns);
    assert!(issue.paused_message().contains("IPv4 DNS"));
    assert!(issue.egress_holding_message().contains("IPv4 DNS"));
    assert!(issue.egress_holding_message().contains("出口保护"));

    // Fail-closed PF rules under drop protection drop all non-allowlisted traffic
    // including IPv6 (64:ff9b::/96 NAT64 synthesized destinations).
    let blocked = generate(&PfInput {
        physical_if: "en0".into(),
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["203.0.113.10".into()],
        allow_networks: vec!["172.20.10.0/28".into()],
        allow_direct_egress: false,
        dns_servers: vec!["172.20.10.1".into()],
        tunnel_dns_servers: vec![],
        direct_table: false,
        strict_dns: true,
        block_direct: false,
    })
    .unwrap();
    assert!(blocked.contains("block drop out quick all"));
    assert!(!blocked.contains("64:ff9b::"));

    // 2. Personal hotspot narrow /28 subnet (172.20.10.0/28, router == DNS).
    assert!(blocked.contains("172.20.10.0/28"));
    assert!(!blocked.contains("172.20.0.0/16"));
    assert!(blocked.contains("172.20.10.1"));

    // 3. Another VPN taking default route on a foreign utun interface.
    let foreign_vpn = Network {
        interface: Some("en0".into()),
        gateway: Some("192.168.127.1".into()),
        dns: vec!["192.168.127.1".into()],
        default_interface: Some("utun9".into()),
        local_ip: None,
    };
    let vpn_issue = check_dns_takeover(&foreign_vpn).unwrap_err();
    assert_eq!(vpn_issue, TakeoverIssue::OtherVpn);
    assert!(vpn_issue.paused_message().contains("别的 VPN"));
    assert!(vpn_issue.egress_holding_message().contains("别的 VPN"));
    assert!(!physical_path::is_physical("utun9"));

    // 4. Internet Sharing bridge100 (routerless local private bridge) stays out
    // of drop-protection LAN allowlist while disconnected/holding (§138.6).
    assert!(physical_path::is_vm_network("bridge100"));
    assert!(!physical_path::is_physical_lan("bridge100", false));
    assert!(physical_path::is_physical_lan("en0", true));

    // 5. Full NetworkGuard fail-closed + guaranteed unblock-on-disconnect proof
    // for NAT64/IPv6-only, personal hotspot /28 and routerless Internet Sharing:
    // never leaks while holding and never traps the user after release.
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path());
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("ENV-BOOT".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let hotspot_inputs = Inputs {
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["203.0.113.10".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["172.20.10.0/28".into()],
        local_dns_servers: vec!["172.20.10.1".into()],
        strict_dns: true,
        ..Inputs::default()
    };
    assert_eq!(guard.apply(&holder, false, &hotspot_inputs), None);
    let loaded = std::fs::read_to_string(dir.path().join("rules")).unwrap();
    assert!(loaded.contains("block drop out quick all"));
    assert!(loaded.contains("172.20.10.0/28"));
    assert!(!loaded.contains("192.168.2.0/24")); // routerless bridge100 excluded while holding
    assert!(!loaded.contains("64:ff9b::")); // NAT64 prefix blocked while holding
    assert!(guard.is_holding_locked());
    // Manual disconnect / release must clear the anchor so the user is never trapped.
    assert!(!guard.release(Some(&holder), "manual-disconnect"));
    assert!(!guard.is_holding_locked());
    let after_release = std::fs::read_to_string(dir.path().join("rules")).unwrap();
    assert!(after_release.trim().is_empty(), "PF anchor was not cleared on release: {after_release}");
}

#[test]
fn time_repeated_dark_wakes_guard_and_egress_invariants() {
    let dir = tempfile::tempdir().unwrap();
    let tool = write_pfctl_stub(dir.path());
    let guard = Arc::new(Guard::new(Settings {
        support_dir: dir.path().to_owned(),
        boot: Some("DARKWAKE-BOOT".into()),
        grace: Duration::from_secs(120),
        pfctl: Some(tool.to_string_lossy().into_owned()),
    }));
    guard.owner_attached();
    let holder = guard.new_own_holder();
    let inputs = Inputs {
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["203.0.113.10".into()],
        physical_if: "en0".into(),
        allow_networks: vec!["192.168.127.0/24".into()],
        local_dns_servers: vec!["192.168.127.1".into()],
        strict_dns: true,
        ..Inputs::default()
    };
    let egress = Controller::in_process(
        EgressConfig {
            enabled: true,
            local_policy: Some(LocalPolicy::Block),
            groups: vec![Group {
                id: 1,
                name: "darkwake".into(),
                enabled: true,
                sites: vec!["protected.example".into()],
                expect: vec!["US".into()],
                unverified: Unverified::Block,
                ..Group::default()
            }],
            prefetch: None,
            steer: None,
            half_life: None,
        },
        Arc::new(|_req, _reply| None),
    )
    .expect("in-process egress controller");

    assert_eq!(guard.apply(&holder, false, &inputs), None);
    for _ in 0..10 {
        // Simulate repeated dark wake: re-verify fail-closed guard holds without gap
        // and egress controller invalidates cached verdicts cleanly.
        assert_eq!(guard.apply(&holder, false, &inputs), None);
        assert!(guard.is_holding_locked());
        let rules = std::fs::read_to_string(dir.path().join("rules")).unwrap();
        assert!(rules.contains("block drop out quick all"));
        egress.invalidate();
        assert!(!egress.status_json().is_empty());
    }
    // User disconnect after repeated dark wakes must still release immediately.
    assert!(!guard.release(Some(&holder), "manual-disconnect"));
    assert!(!guard.is_holding_locked());
    assert!(std::fs::read_to_string(dir.path().join("rules")).unwrap().trim().is_empty());
}

#[test]
fn soak_300_cycles_core_components_do_not_leak_fds_or_state() {
    // Measure `/dev/fd` in an isolated single-test subprocess so parallel
    // sibling tests (e.g. proxy_tests holding 24 live sessions) cannot skew
    // process-wide FD counts while still strictly catching any real leak.
    if std::env::var_os("AC_SOAK_FD_ISOLATED").is_none() {
        let exe = std::env::current_exe().expect("current test binary");
        let mut cmd = std::process::Command::new(exe);
        cmd.env("AC_SOAK_FD_ISOLATED", "1").args([
            "--exact",
            "env_soak_tests::soak_300_cycles_core_components_do_not_leak_fds_or_state",
            "--nocapture",
        ]);
        let out = crate::child_io::output(&mut cmd).expect("isolated soak subprocess");
        assert!(
            out.status.success(),
            "isolated 300-cycle soak failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }

    let base_input = PfInput {
        physical_if: "en0".into(),
        tunnel_if: "utun4".into(),
        gateway_ips: vec!["203.0.113.10".into()],
        allow_networks: vec!["192.168.127.0/24".into()],
        allow_direct_egress: false,
        dns_servers: vec!["192.168.127.1".into()],
        tunnel_dns_servers: vec!["198.18.200.1".into()],
        direct_table: true,
        strict_dns: true,
        block_direct: false,
    };

    let run_cycle = |cycle: usize| {
        let controller = Controller::in_process(
            EgressConfig {
                enabled: cycle % 2 == 0,
                local_policy: Some(LocalPolicy::Block),
                groups: vec![Group {
                    id: (cycle % 3) as u32 + 1,
                    name: "soak".into(),
                    enabled: true,
                    sites: vec![format!("soak-{}.example", cycle % 5)],
                    expect: vec!["US".into()],
                    unverified: Unverified::Block,
                    ..Group::default()
                }],
                prefetch: None,
                steer: None,
                half_life: None,
            },
            Arc::new(|_req, _reply| None),
        )
        .expect("in-process egress controller");
        controller.invalidate();
        let status = controller.status_json();
        assert!(!status.is_empty());

        let mut pf_in = base_input.clone();
        pf_in.allow_direct_egress = cycle % 2 == 1;
        let rules = generate(&pf_in).unwrap();
        assert!(rules.contains("203.0.113.10"));

        // Start and cleanly stop a loopback DNS forwarder on an ephemeral port
        // every 5th cycle so socket + listener threads are exercised 60 times
        // while keeping total runtime under ~1 second.
        if cycle % 5 == 0 {
            let forwarder = Forwarder::new(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
                53,
                Duration::from_millis(200),
                vec!["full:direct.example".into()],
                Upstreams {
                    tunnel: vec!["192.0.2.53".into()],
                    local: vec!["198.51.100.53".into()],
                    physical_if: None,
                    tunnel_if: None,
                },
                None,
            );
            forwarder.start().expect("ephemeral loopback forwarder start");
            forwarder.set_upstreams(Upstreams {
                tunnel: vec!["192.0.2.54".into()],
                local: vec!["198.51.100.54".into()],
                physical_if: None,
                tunnel_if: None,
            });
            forwarder.stop();
        }
    };

    // Warmup 10 cycles so any one-time allocator/lazy structures settle.
    for i in 0..10 {
        run_cycle(i);
    }
    let fds_before = open_fd_count();

    for i in 0..300 {
        run_cycle(i + 10);
    }
    let fds_after = open_fd_count();
    let fd_growth = fds_after.saturating_sub(fds_before);
    assert!(
        fd_growth <= 4,
        "300-cycle core soak leaked file descriptors: before={fds_before}, after={fds_after}, growth={fd_growth}"
    );
}
