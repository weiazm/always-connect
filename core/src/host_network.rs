//! Host network fingerprint around a guarded test (DESIGN §94.9).
//!
//! A test on the maintainer's Mac can change system network state that
//! AlwaysConnect itself never writes and that outlives the test: a VM with a
//! shared (NAT) network makes Internet Sharing skip loopback in pf, turn on
//! IP forwarding and add its own top-level pf anchors, and leaves them after
//! the VM is gone (2026-12-04: every proxied site failed). `alwaysconnect run`
//! records this fingerprint when it arms the fallback and compares it when the
//! test is over. Safe differences are restored; the rest are reported and make
//! the run fail, so a residue is never left silently.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Fingerprint {
    /// Interfaces pf skips (`pfctl -s Interfaces -v`, "(skip)").
    pub skipped: BTreeSet<String>,
    /// Top-level pf anchors (`pfctl -s Anchors`).
    pub anchors: BTreeSet<String>,
    /// `net.inet.ip.forwarding`.
    pub forwarding: Option<u32>,
    /// `net.inet.ip.check_interface`.
    pub check_interface: Option<u32>,
}

/// What the comparison did, in the maintainer's words.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Report {
    pub restored: Vec<String>,
    pub remaining: Vec<String>,
}

impl Report {
    pub fn is_clean(&self) -> bool {
        self.restored.is_empty() && self.remaining.is_empty()
    }
}

/// The system calls the comparison needs; a fake in tests.
pub trait HostNetwork {
    /// stdout of `pfctl <args>` (root), None when it failed.
    fn pfctl(&mut self, args: &[&str]) -> Option<String>;
    fn sysctl(&mut self, name: &str) -> Option<u32>;
    fn set_sysctl(&mut self, name: &str, value: u32) -> bool;
    /// Interfaces that exist now (`ifconfig -l`).
    fn interfaces(&mut self) -> Vec<String>;
}

pub fn skipped_interfaces(list: &str) -> BTreeSet<String> {
    list.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let name = words.next()?;
            words.any(|word| word == "(skip)").then(|| name.to_owned())
        })
        .collect()
}

pub fn top_level_anchors(list: &str) -> BTreeSet<String> {
    list.lines()
        .map(str::trim)
        .filter(|name| !name.is_empty() && !name.contains('/') && !name.contains(' ') && !name.contains("ALTQ"))
        .map(str::to_owned)
        .collect()
}

const FORWARDING: &str = "net.inet.ip.forwarding";
const CHECK_INTERFACE: &str = "net.inet.ip.check_interface";

pub fn capture(host: &mut impl HostNetwork) -> Fingerprint {
    Fingerprint {
        skipped: host.pfctl(&["-s", "Interfaces", "-v"]).map(|out| skipped_interfaces(&out)).unwrap_or_default(),
        anchors: host.pfctl(&["-s", "Anchors"]).map(|out| top_level_anchors(&out)).unwrap_or_default(),
        forwarding: host.sysctl(FORWARDING),
        check_interface: host.sysctl(CHECK_INTERFACE),
    }
}

/// A VM's shared network still running: its bridge exists. Its state is
/// then current, not a residue, and is left alone.
fn sharing_active(interfaces: &[String]) -> bool {
    interfaces.iter().any(|name| name.strip_prefix("bridge").and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| n >= 100))
}

/// Compare with `before` and restore what is safe to restore.
pub fn restore(before: &Fingerprint, host: &mut impl HostNetwork) -> Report {
    let mut report = Report::default();
    let now = capture(host);
    let sharing = sharing_active(&host.interfaces());

    let new_skips: Vec<_> = now.skipped.difference(&before.skipped).cloned().collect();
    if !new_skips.is_empty() {
        let label = new_skips.join("、");
        // Options only: pfctl clears interface skip flags when it loads
        // options; rules, anchors and states are untouched (§94.8).
        let reloaded = !sharing && host.pfctl(&["-O", "-f", "/etc/pf.conf"]).is_some();
        let after = host.pfctl(&["-s", "Interfaces", "-v"]).map(|out| skipped_interfaces(&out)).unwrap_or_default();
        if reloaded && new_skips.iter().all(|name| !after.contains(name)) {
            report.restored.push(format!("防火墙跳过的接口（{label}）已恢复过滤"));
        } else if sharing {
            report.remaining.push(format!("防火墙仍跳过 {label}：虚拟机共享网络还在运行"));
        } else {
            report.remaining.push(format!("防火墙仍跳过 {label}，未能恢复"));
        }
    }

    for (name, label, was, is) in [
        (FORWARDING, "IP 转发", before.forwarding, now.forwarding),
        (CHECK_INTERFACE, "严格接口检查", before.check_interface, now.check_interface),
    ] {
        let (Some(was), Some(is)) = (was, is) else { continue };
        if was == is { continue; }
        if sharing {
            report.remaining.push(format!("{label}由 {was} 变为 {is}：虚拟机共享网络还在运行"));
        } else if host.set_sysctl(name, was) && host.sysctl(name) == Some(was) {
            report.restored.push(format!("{label}已由 {is} 改回 {was}"));
        } else {
            report.remaining.push(format!("{label}由 {was} 变为 {is}，未能改回"));
        }
    }

    // Anchors are only reported: removing one means reloading the main
    // ruleset, which this service does not do on its own.
    for anchor in now.anchors.difference(&before.anchors) {
        report.remaining.push(format!("新增的防火墙锚点 {anchor} 仍在"));
    }
    report
}

#[cfg(target_os = "macos")]
pub mod system {
    use std::process::{Command, Stdio};

    pub struct System;

    fn output(program: &str, args: &[&str]) -> Option<String> {
        let out = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    impl super::HostNetwork for System {
        fn pfctl(&mut self, args: &[&str]) -> Option<String> {
            output("/sbin/pfctl", args)
        }
        fn sysctl(&mut self, name: &str) -> Option<u32> {
            output("/usr/sbin/sysctl", &["-n", name])?.trim().parse().ok()
        }
        fn set_sysctl(&mut self, name: &str, value: u32) -> bool {
            output("/usr/sbin/sysctl", &["-w", &format!("{name}={value}")]).is_some()
        }
        fn interfaces(&mut self) -> Vec<String> {
            output("/sbin/ifconfig", &["-l"])
                .map(|out| out.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Fake {
        skipped: BTreeSet<String>,
        anchors: Vec<String>,
        sysctls: HashMap<String, u32>,
        interfaces: Vec<String>,
        calls: Vec<String>,
        options_reload_works: bool,
    }

    impl HostNetwork for Fake {
        fn pfctl(&mut self, args: &[&str]) -> Option<String> {
            self.calls.push(args.join(" "));
            match args {
                ["-s", "Interfaces", "-v"] => Some(["all", "en0", "lo0", "utun4"].iter().map(|name| {
                    if self.skipped.contains(*name) { format!("{name} (skip)\n") } else { format!("{name}\n") }
                }).collect()),
                ["-s", "Anchors"] => Some(self.anchors.iter().map(|a| format!("  {a}\n")).collect()),
                ["-O", "-f", "/etc/pf.conf"] => {
                    if self.options_reload_works { self.skipped.clear(); }
                    Some(String::new())
                }
                _ => None,
            }
        }
        fn sysctl(&mut self, name: &str) -> Option<u32> { self.sysctls.get(name).copied() }
        fn set_sysctl(&mut self, name: &str, value: u32) -> bool {
            self.calls.push(format!("sysctl {name}={value}"));
            self.sysctls.insert(name.into(), value);
            true
        }
        fn interfaces(&mut self) -> Vec<String> { self.interfaces.clone() }
    }

    fn host() -> Fake {
        Fake {
            anchors: vec!["cisco.anyconnect.vpn".into(), "com.apple".into()],
            sysctls: HashMap::from([(FORWARDING.into(), 0), (CHECK_INTERFACE.into(), 1)]),
            interfaces: vec!["lo0".into(), "en0".into(), "utun4".into()],
            options_reload_works: true,
            ..Fake::default()
        }
    }

    #[test]
    fn parses_skipped_interfaces_and_top_level_anchors() {
        assert_eq!(skipped_interfaces("all\nen0\nlo0 (skip)\nlo01\n"), BTreeSet::from(["lo0".to_owned()]));
        assert_eq!(top_level_anchors("No ALTQ support in kernel\n  cisco.anyconnect.vpn\n  com.apple\n  com.apple/300.AlwaysConnect\n"),
            BTreeSet::from(["cisco.anyconnect.vpn".to_owned(), "com.apple".to_owned()]));
    }

    #[test]
    fn an_unchanged_host_needs_nothing() {
        let mut fake = host();
        let before = capture(&mut fake);
        let report = restore(&before, &mut fake);
        assert!(report.is_clean(), "{report:?}");
        assert!(!fake.calls.iter().any(|call| call.contains("-O") || call.starts_with("sysctl")));
    }

    #[test]
    fn a_shared_network_residue_is_restored_and_anchors_are_reported() {
        let mut fake = host();
        let before = capture(&mut fake);
        // What a VM with a shared network left on 2026-12-04.
        fake.skipped.insert("lo0".into());
        fake.sysctls.insert(FORWARDING.into(), 1);
        fake.anchors.push("com.apple.internet-sharing".into());
        let report = restore(&before, &mut fake);
        assert_eq!(report.restored.len(), 2, "{report:?}");
        assert!(report.restored[0].contains("lo0"));
        assert!(report.restored[1].contains("IP 转发"));
        assert_eq!(report.remaining, vec!["新增的防火墙锚点 com.apple.internet-sharing 仍在".to_owned()]);
        assert!(fake.skipped.is_empty());
        assert_eq!(fake.sysctls[FORWARDING], 0);
    }

    #[test]
    fn a_running_shared_network_is_reported_not_changed() {
        let mut fake = host();
        let before = capture(&mut fake);
        fake.skipped.insert("lo0".into());
        fake.sysctls.insert(FORWARDING.into(), 1);
        fake.interfaces.push("bridge100".into());
        let report = restore(&before, &mut fake);
        assert!(report.restored.is_empty());
        assert_eq!(report.remaining.len(), 2);
        assert!(report.remaining.iter().all(|line| line.contains("虚拟机共享网络还在运行")));
        assert!(!fake.calls.iter().any(|call| call.contains("-O") || call.starts_with("sysctl")));
    }

    #[test]
    fn a_skip_that_cannot_be_cleared_stays_a_failure() {
        let mut fake = host();
        fake.options_reload_works = false;
        let before = capture(&mut fake);
        fake.skipped.insert("lo0".into());
        let report = restore(&before, &mut fake);
        assert!(report.restored.is_empty());
        assert_eq!(report.remaining, vec!["防火墙仍跳过 lo0，未能恢复".to_owned()]);
    }

    #[test]
    fn a_skip_that_existed_before_the_test_is_left_alone() {
        let mut fake = host();
        fake.skipped.insert("lo0".into());
        let before = capture(&mut fake);
        let report = restore(&before, &mut fake);
        assert!(report.is_clean());
        assert!(fake.skipped.contains("lo0"));
    }
}
