//! AlwaysConnect core: portable decision logic, no Apple frameworks.
//!
//! This crate compiles and tests on Linux. The macOS app links it via the
//! C ABI in [`ffi`] and keeps only thin Swift adapters for NetworkExtension,
//! Keychain, and UI. Mirrors DESIGN.md v0.4 §4-§6.

mod app_notice;
pub mod backoff;
pub(crate) mod child_io;
pub mod cisco_client;
pub mod cisco_import;
pub mod config_share;
pub mod control;
pub mod connections;
pub mod diagnostics;
pub mod direct_routes;
pub mod dns_forwarder;
pub mod egress_control;
pub mod egress_gate;
mod event_history;
pub mod ffi;
pub mod idn;
pub mod leak_probe;
pub(crate) mod lock_order;
pub mod login_cache;
pub(crate) const MAX_NETWORK_FALLBACK_LEASE_SECONDS: i64 = 24 * 60 * 60;
#[cfg(any(target_os = "macos", test))]
mod network_fallback;
pub mod network_guard;
pub mod network_check;
pub mod net_quality;
mod network_events;
mod network_log;
mod network_neighbors;
mod network_snapshot;
pub mod oc_engine;
pub mod offline;
pub mod pf;
pub mod pf_listing;
pub mod pf_verify;
pub mod protected_login;
mod physical_path;
pub mod proxy_only;
pub mod proxy_health;
pub mod relay;
pub mod relay_log;
pub mod reroute;
pub mod route_watch;
pub(crate) mod route_health;
mod route_owner;
pub mod rule_dns;
pub mod rules;
pub mod service_sync;
pub mod session;
pub mod session_handover;
pub mod skywalk_residuals;
pub mod split_policy;
pub mod split_proxy;
pub mod state_machine;
pub mod test_env;
pub(crate) mod threads;
pub mod traffic;
pub mod tun;
pub mod geodata;
pub mod geosite;
pub mod update_check;

#[cfg(feature = "openconnect")]
pub mod openconnect;

/// Children start with every signal at its default and none blocked, as
/// Foundation's Process gave them: the service ignores SIGTERM itself
/// (launchd stops it by message), and an openconnect that inherited that
/// would ignore the user's disconnect; a script cannot even trap a signal
/// it was started with ignored (DESIGN.md §32.13).
pub fn reset_child_signals(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(|| {
            for sig in 1..32 {
                if sig != libc::SIGKILL && sig != libc::SIGSTOP {
                    libc::signal(sig, libc::SIG_DFL);
                }
            }
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
            Ok(())
        });
    }
}

pub mod on_demand;

#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod persisted_files_tests;
#[cfg(test)]
mod boundary_input_tests;
#[cfg(test)]
mod env_soak_tests;
#[cfg(test)]
mod matrix_coverage_tests;
