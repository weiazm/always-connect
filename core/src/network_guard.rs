//! The network gate (DESIGN.md §25.2, §25.8, §30.1; moved from Swift to
//! Rust in §32.12): the only code that writes pf.
//!
//! - Holders (the Cisco kill switch, an own-connection engine) only ask:
//!   `apply` a set, or `release` theirs. A replaced engine is stale: its
//!   late applies and releases are ignored (holder "own:<generation>").
//! - One record on disk (guard.json): this boot's session id, the pf
//!   enable token, the holder and the inputs. A restart in the same boot
//!   adopts it (blocking set, token taken over, nothing leaked); a record
//!   from another boot is dropped and nothing is blocked — never block at
//!   boot (§23.12).
//! - A hold needs an owner: an attached App. When the last App goes the
//!   hold lasts at most the grace period; then the service releases
//!   everything as on a quit and keeps the reason for the App.
//! - The direct-address table `<ac_direct>` (§25.8): addresses the DNS
//!   forwarder sends out the local network, in pf before `add_direct`
//!   returns.
//!
//! pfctl runs as before: `-E` once for a reference-counted enable (its
//! token kept and released with `-X`), `-a com.apple/300.AlwaysConnect
//! -f -` (rules on stdin), `-F rules` / `-F Tables`, `-t ac_direct -T add|delete|flush`.

use crate::pf;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

mod login_deadline;
pub use login_deadline::LoginDeadlineStatus;
use login_deadline::LoginDeadline;

pub const ANCHOR: &str = "com.apple/300.AlwaysConnect";
/// Budget for the whole-table fallback of the pre-login cleanup (§94.2).
const OLD_STATE_FLUSH_LIMIT: Duration = Duration::from_secs(3);
pub const DIRECT_TABLE: &str = "ac_direct";
pub const CISCO_HOLDER: &str = "cisco";

pub mod reason {
    pub const USER: &str = "user";
    pub const APP_GONE: &str = "app-gone";
    pub const REBOOT: &str = "reboot";
    pub const UPGRADE: &str = "upgrade";
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
#[serde(rename_all = "camelCase")]
pub struct Inputs {
    pub tunnel_if: String,
    pub gateway_ips: Vec<String>,
    pub physical_if: String,
    pub allow_networks: Vec<String>,
    #[serde(rename = "allowDNS")]
    pub allow_dns: bool,
    /// Port 53 passes to these only (plan v2, §25.8).
    #[serde(rename = "localDNSServers", default)]
    pub local_dns_servers: Vec<String>,
    #[serde(rename = "tunnelDNSServers", default)]
    pub tunnel_dns_servers: Vec<String>,
    /// Declare and pass `<ac_direct>`.
    #[serde(default)]
    pub direct_table: bool,
    #[serde(rename = "strictDNS", default)]
    pub strict_dns: bool,
    #[serde(default)]
    pub block_direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_port: Option<u16>,
    #[serde(rename = "loginUDP", default)]
    pub login_udp: bool,
    /// Valid only for a live socket. Crash recovery starts with the ordinary login policy.
    #[serde(skip)]
    pub negotiated_flow: Option<crate::relay::DatagramFlow>,
    #[serde(default)]
    pub login_generation: u64,
}

impl Inputs {
    pub fn login(physical: &str, gateways: Vec<String>, port: u16, udp: bool) -> Self {
        let mut lans = Vec::new();
        if !physical.is_empty() {
            for (interface, (lo, hi)) in crate::direct_routes::attached_interfaces() {
                if interface != physical { continue; }
                let (first, last) = (std::net::Ipv4Addr::from(lo), std::net::Ipv4Addr::from(hi));
                let prefix = (lo ^ hi).leading_zeros();
                if first.is_private() && last.is_private() && prefix >= 8 {
                    lans.push(format!("{first}/{prefix}"));
                }
            }
        }
        Self { physical_if: physical.to_owned(), gateway_ips: gateways, allow_networks: lans,
            login_port: Some(port), login_udp: udp, strict_dns: true, ..Self::default() }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Record {
    pub boot_session: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub holder: String,
    /// Connected set (physical egress open) vs blocking set.
    pub connected: bool,
    pub inputs: Inputs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct: Option<Vec<String>>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Release {
    pub reason: String,
    pub at: String,
}

pub struct Settings {
    pub support_dir: PathBuf,
    pub boot: Option<String>,
    pub grace: Duration,
    /// None: no pfctl on this host (every load fails, never a silent pass).
    pub pfctl: Option<String>,
}

pub fn log(line: &str) {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let _ = std::io::stderr().write_all(format!("{} {}\n", crate::relay_log::stamp(now), line).as_bytes());
}

pub fn is_ip(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

/// The anchor text for a set (core/src/pf.rs), or None when refused.
pub fn text(connected: bool, i: &Inputs) -> Option<String> {
    if let Some(port) = i.login_port.filter(|_| !connected && i.tunnel_if.is_empty()) {
        return pf::login_rules_with_datagram(&i.physical_if, &i.gateway_ips, port, i.login_udp, &i.allow_networks, i.negotiated_flow.as_ref());
    }
    // As the comma-separated C call did: entries trimmed, empty ones dropped.
    let clean = |v: &Vec<String>| -> Vec<String> {
        v.iter().map(|x| x.trim().to_string()).filter(|x| !x.is_empty() && !x.contains(',')).collect()
    };
    pf::generate(&pf::PfInput {
        physical_if: i.physical_if.clone(),
        tunnel_if: i.tunnel_if.clone(),
        gateway_ips: clean(&i.gateway_ips),
        allow_networks: clean(&i.allow_networks),
        allow_direct_egress: connected,
        allow_dns: i.allow_dns,
        dns_servers: clean(&i.local_dns_servers),
        tunnel_dns_servers: clean(&i.tunnel_dns_servers),
        direct_table: i.direct_table,
        strict_dns: i.strict_dns,
        block_direct: i.block_direct,
    })
    .ok()
}

// MARK: - pfctl

struct Pfctl {
    path: Option<String>,
    token: Option<String>,
    #[cfg(test)]
    bounded_load_attempts: usize,
    #[cfg(test)]
    audit_child_timed_out: std::cell::Cell<bool>,
}

impl Pfctl {
    fn audit(&self, args: &[&str], deadline: Instant) -> Result<crate::pf_verify::PfOutput, ()> {
        self.audit_input(args, None, deadline)
    }

    fn audit_input(&self, args: &[&str], input: Option<&str>, deadline: Instant) -> Result<crate::pf_verify::PfOutput, ()> {
        use std::io::Read;
        if Instant::now() >= deadline { return Err(()); }
        let mut cmd = Command::new(self.path.as_deref().ok_or(())?);
        let mut child = crate::child_io::spawn(cmd.args(args)
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped()).stderr(Stdio::piped())).map_err(|_| ())?;
        fn read(pipe: impl Read) -> Result<String, ()> {
            let mut bytes = Vec::new();
            pipe.take(512 * 1024 + 1).read_to_end(&mut bytes).map_err(|_| ())?;
            if bytes.len() > 512 * 1024 { return Err(()); }
            String::from_utf8(bytes).map_err(|_| ())
        }
        std::thread::scope(|scope| {
            let writer = child.stdin.take().zip(input).map(|(mut pipe, input)| {
                scope.spawn(move || pipe.write_all(input.as_bytes()).map_err(|_| ()))
            });
            let out = scope.spawn({let pipe=child.stdout.take().unwrap(); move || read(pipe)});
            let err = scope.spawn({let pipe=child.stderr.take().unwrap(); move || read(pipe)});
            let ok = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status.success(),
                    Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(3)),
                    _status => {
                        let _ = child.kill();
                        let _ = child.wait();
                        #[cfg(test)]
                        if matches!(_status, Ok(None)) {
                            self.audit_child_timed_out.set(true);
                        }
                        break false;
                    }
                }
            };
            if !ok { return Err(()); }
            if let Some(writer) = writer { writer.join().map_err(|_| ())??; }
            Ok(crate::pf_verify::PfOutput { stdout: out.join().map_err(|_| ())??, stderr: err.join().map_err(|_| ())?? })
        })
    }

    /// stderr on success, Err(stderr) on failure.
    fn run(&self, args: &[&str]) -> Result<String, String> {
        self.run_input(args, None)
    }

    fn run_input(&self, args: &[&str], input: Option<&str>) -> Result<String, String> {
        let Some(path) = &self.path else { return Err("pfctl not available on this host".into()) };
        let mut command=Command::new(path);
        let mut child = crate::child_io::spawn(command.args(args)
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped()).stderr(Stdio::piped()))
            .map_err(|e| e.to_string())?;
        // Drain output while feeding rules, even if pfctl rejects early or
        // produces more diagnostics than a pipe can hold. Always reap it.
        let stdin = child.stdin.take();
        let out = std::thread::scope(|scope| {
            let writer = scope.spawn(move || -> std::io::Result<()> {
                if let (Some(mut stdin), Some(input)) = (stdin, input) {
                    stdin.write_all(input.as_bytes())?;
                }
                Ok(())
            });
            let out = child.wait_with_output().map_err(|e| e.to_string());
            let written = writer.join().map_err(|_| "pfctl input writer failed".to_string())?;
            let out = out?;
            if out.status.success() { written.map_err(|e| e.to_string())?; }
            Ok::<_, String>(out)
        })?;
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        if out.status.success() { Ok(err) } else { Err(err.trim().to_string()) }
    }

    fn parse_token(text: &str) -> Option<String> {
        text.lines().filter(|l| l.contains("Token")).find_map(|l| {
            let v = l.rsplit(':').next()?.trim();
            (!v.is_empty()).then(|| v.to_string())
        })
    }

    fn acquire_enable(&mut self) -> Result<(), String> {
        if self.token.is_some() {
            return Ok(());
        }
        let out = self.run(&["-E"])?;
        self.token = Self::parse_token(&out);
        if self.token.is_none() {
            log("PfController: pfctl -E gave no token; pf enabled without a releasable reference");
        }
        Ok(())
    }

    fn release_enable(&mut self) {
        if let Some(token) = self.token.take() {
            let _ = self.run(&["-X", &token]);
        }
    }

    fn load(&mut self, anchor_text: &str) -> Result<(), String> {
        self.acquire_enable()?;
        self.run_input(&["-a", ANCHOR, "-f", "-"], Some(anchor_text)).map(|_| ())
    }

    fn load_before(&mut self, anchor_text: &str, deadline: Instant) -> Result<(), ()> {
        #[cfg(test)]
        {
            self.bounded_load_attempts += 1;
        }
        if self.token.is_none() {
            let out = self.audit(&["-E"], deadline)?;
            self.token = Self::parse_token(&out.stderr);
            if self.token.is_none() {
                log("guard: pfctl -E did not return a releasable reference");
                return Err(());
            }
        }
        self.audit_input(&["-a", ANCHOR, "-f", "-"], Some(anchor_text), deadline)?;
        Ok(())
    }

    fn unload(&mut self) -> Result<(), String> {
        self.run(&["-a", ANCHOR, "-F", "rules"])?;
        // The anchor's tables too, scoped to our anchor; never `-F all`.
        let _ = self.run(&["-a", ANCHOR, "-F", "Tables"]);
        self.release_enable();
        Ok(())
    }

    fn table(&self, op: &str, addresses: &[String]) -> Result<(), String> {
        let mut args = vec!["-a", ANCHOR, "-t", DIRECT_TABLE, "-T", op];
        args.extend(addresses.iter().map(String::as_str));
        self.run(&args).map(|_| ())
    }
}

// MARK: - The gate

struct State {
    record: Option<Record>,
    own_generation: u64,
    active_own: Option<String>,
    owner_present: bool,
    /// Grace clock: Some(generation) while one runs.
    grace: Option<u64>,
    grace_generation: u64,
    login_deadline: Option<LoginDeadline>,
    login_deadline_needs_recovery: bool,
    direct: BTreeSet<String>,
    pf: Pfctl,
}

pub struct Guard {
    settings: Settings,
    state: Mutex<State>,
    grace_wake: Condvar,
    login_wake: Condvar,
    on_grace_expired: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// The proxied sites' anchor (§69), with its own enable reference.
    proxy: Mutex<Pfctl>,
    /// Set when old connections could not all be cleared before a login
    /// that went ahead anyway (§94.2); shown on the panel until the next
    /// clean check, a connected tunnel or a release.
    old_state_notice: Mutex<Option<String>>,
    /// Write end that stops the loopback watch (§94.14); Some while the
    /// proxied sites' redirect is loaded.
    loopback_watch: Mutex<Option<std::os::fd::OwnedFd>>,
    /// The redirect text now loaded, so the watch can put it back (§94.14).
    proxy_rules: Mutex<Option<String>>,
}

/// Panel line when the pre-login cleanup could not confirm a clean table.
pub const OLD_STATE_NOTICE: &str = "掉线前的部分旧连接没能清除，已继续登录；断线保护仍在拦截";

static GUARD: OnceLock<Arc<Guard>> = OnceLock::new();

/// The process's gate (set up once by the service at start).
pub fn init(settings: Settings) -> Arc<Guard> {
    GUARD.get_or_init(|| Arc::new(Guard::new(settings))).clone()
}

pub fn shared() -> Option<Arc<Guard>> {
    GUARD.get().cloned()
}

/// After interface news, look again this long after it: Internet Sharing
/// loads its pf options a moment after the bridge comes up (§94.14).
const LOOPBACK_FOLLOW_UPS: [Duration; 3] = [Duration::from_secs(2), Duration::from_secs(8), Duration::from_secs(30)];
/// While a shared network runs, look this often without news.
const LOOPBACK_SHARING_LOOK: Duration = Duration::from_secs(30);
/// Otherwise: another tool disabling pf or flushing the anchor gives no
/// news at all (§94.14).
const LOOPBACK_IDLE_LOOK: Duration = Duration::from_secs(120);

/// How long the loopback watch waits for news before looking anyway.
/// Drops follow-ups already due.
fn next_loopback_look(now: Instant, follow_ups: &mut Vec<Instant>, sharing: bool) -> Duration {
    follow_ups.retain(|at| *at > now);
    let idle = if sharing { LOOPBACK_SHARING_LOOK } else { LOOPBACK_IDLE_LOOK };
    follow_ups.iter().map(|at| *at - now).min().map_or(idle, |soonest| soonest.min(idle))
}

/// One way the proxied sites' redirect stopped working (§94.14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RedirectFault { LoopbackSkipped, Disabled, RulesGone, EntryMissing }

impl RedirectFault {
    fn describe(self, interfaces: Option<&str>) -> String {
        match self {
            RedirectFault::LoopbackSkipped => {
                let skipped: Vec<_> = crate::host_network::skipped_interfaces(interfaces.unwrap_or_default()).into_iter().collect();
                format!("pf skipped {}", skipped.join(","))
            }
            RedirectFault::Disabled => "pf was disabled".into(),
            RedirectFault::RulesGone => "the redirect rules were flushed".into(),
            RedirectFault::EntryMissing => "the main ruleset no longer calls the redirect anchor".into(),
        }
    }
}

/// What is wrong with the redirect, from pf's own answers. An answer that
/// could not be read proves nothing and changes nothing.
pub(crate) fn redirect_faults(interfaces: Option<&str>, info: Option<&str>, anchor_nat: Option<&str>,
                              main_nat: Option<&str>, wants_rdr: bool) -> Vec<RedirectFault> {
    let mut faults = Vec::new();
    if info.is_some_and(|info| !info.contains("Status: Enabled")) { faults.push(RedirectFault::Disabled); }
    if wants_rdr && anchor_nat.is_some_and(|nat| !nat.lines().any(|line| line.trim_start().starts_with("rdr "))) {
        faults.push(RedirectFault::RulesGone);
    }
    if interfaces.is_some_and(pf::loopback_skipped) { faults.push(RedirectFault::LoopbackSkipped); }
    if wants_rdr && main_nat.is_some_and(|nat| !crate::network_check::proxy_entry_called(nat, "rdr-anchor")) {
        faults.push(RedirectFault::EntryMissing);
    }
    faults
}

#[cfg(not(test))]
fn system_pf_conf() -> Option<String> { std::fs::read_to_string("/etc/pf.conf").ok() }
#[cfg(test)]
fn system_pf_conf() -> Option<String> {
    Some("set limit {tables 10000, table-entries 400000}\nanchor \"com.apple/*\"\n".into())
}

fn interface_names() -> Vec<String> {
    let mut names = Vec::new();
    let list = unsafe { libc::if_nameindex() };
    if list.is_null() { return names; }
    let mut entry = list;
    loop {
        let item = unsafe { &*entry };
        if item.if_index == 0 || item.if_name.is_null() { break; }
        names.push(unsafe { std::ffi::CStr::from_ptr(item.if_name) }.to_string_lossy().into_owned());
        entry = unsafe { entry.add(1) };
    }
    unsafe { libc::if_freenameindex(list) };
    names
}

/// The loopback watch (§94.14): blocks on interface and address news from
/// the routing socket (no wakeups while nothing changes), then checks pf
/// right away and a few times after; every 30 s while a shared network
/// runs. Ends when `stop` becomes readable.
fn watch_loopback(stop: std::os::fd::OwnedFd) {
    use crate::route_watch::{RouteWatch, Wake};
    use std::os::fd::AsRawFd;
    let watch = RouteWatch::new();
    let mut follow_ups = Vec::new();
    loop {
        let sharing = crate::host_network::sharing_active(&interface_names());
        let wait = next_loopback_look(Instant::now(), &mut follow_ups, sharing);
        let wake = match &watch {
            Some(watch) => watch.wait_interfaces(wait, Duration::from_millis(300), Some(stop.as_raw_fd())),
            None => {
                let mut fd = libc::pollfd { fd: stop.as_raw_fd(), events: libc::POLLIN, revents: 0 };
                let n = unsafe { libc::poll(&mut fd, 1, wait.as_millis().min(i32::MAX as u128) as i32) };
                if n > 0 { Wake::Stopped } else { Wake::Timeout }
            }
        };
        match wake {
            Wake::Stopped => return,
            Wake::Changed { .. } => {
                let now = Instant::now();
                follow_ups = LOOPBACK_FOLLOW_UPS.iter().map(|after| now + *after).collect();
            }
            Wake::Timeout => {}
        }
        let Some(gate) = shared() else { return };
        gate.recheck_proxy_redirect();
    }
}

impl Guard {
    pub fn new(settings: Settings) -> Guard {
        let proxy_pf = Pfctl {
            path: settings.pfctl.clone(),
            token: None,
            #[cfg(test)]
            bounded_load_attempts: 0,
            #[cfg(test)]
            audit_child_timed_out: std::cell::Cell::new(false),
        };
        let pf = Pfctl {
            path: settings.pfctl.clone(),
            token: None,
            #[cfg(test)]
            bounded_load_attempts: 0,
            #[cfg(test)]
            audit_child_timed_out: std::cell::Cell::new(false),
        };
        Guard {
            settings,
            state: Mutex::new(State {
                record: None,
                own_generation: 0,
                active_own: None,
                owner_present: false,
                grace: None,
                grace_generation: 0,
                login_deadline: None,
                login_deadline_needs_recovery: false,
                direct: BTreeSet::new(),
                pf,
            }),
            grace_wake: Condvar::new(),
            login_wake: Condvar::new(),
            old_state_notice: Mutex::new(None),
            loopback_watch: Mutex::new(None),
            proxy_rules: Mutex::new(None),
            on_grace_expired: Mutex::new(None),
            proxy: Mutex::new(proxy_pf),
        }
    }

    fn proxy_token_path(&self) -> PathBuf { self.settings.support_dir.join("proxy-pf-token") }

    /// The proxied sites' redirect (§69): Some(rules text from
    /// pf::proxy_redirect) loads it, None takes it out. Its pf enable
    /// reference is kept in proxy-pf-token so a crashed service's is
    /// released at the next start.
    pub fn proxy_redirect(&self, rules: Option<&str>) -> Result<(), String> {
        let mut pf = self.proxy.lock().unwrap();
        let path = self.proxy_token_path();
        match rules {
            Some(rules) => {
                pf.acquire_enable()?;
                if let Some(token) = &pf.token { let _ = std::fs::write(&path, token); }
                pf.run_input(&["-a", pf::PROXY_ANCHOR, "-f", "-"], Some(rules))?;
                *self.proxy_rules.lock().unwrap() = Some(rules.to_owned());
                self.keep_redirect_working(&mut pf, rules);
                drop(pf);
                self.start_loopback_watch();
                Ok(())
            }
            None => {
                self.stop_loopback_watch();
                *self.proxy_rules.lock().unwrap() = None;
                let nat = pf.run(&["-a", pf::PROXY_ANCHOR, "-F", "nat"]);
                let rules = pf.run(&["-a", pf::PROXY_ANCHOR, "-F", "rules"]);
                pf.release_enable();
                let _ = std::fs::remove_file(&path);
                nat.and(rules).map(|_| ())
            }
        }
    }

    /// While the proxied sites' redirect is loaded, the whole chain it needs
    /// from pf is read back and put right (§94.8, §94.14): pf must filter
    /// loopback (Internet Sharing sets `set skip on lo0` each time a VM's
    /// shared network starts), pf must stay enabled, our rdr rules must
    /// still be in the anchor and the main ruleset must still call it.
    /// Loading and reroutes alone missed a VM started afterwards (2026-12-05).
    /// Called on every redirect load, on each reroute and by the watch.
    pub fn recheck_proxy_redirect(&self) {
        let mut pf = self.proxy.lock().unwrap();
        if pf.token.is_none() { return; }
        let Some(rules) = self.proxy_rules.lock().unwrap().clone() else { return };
        self.keep_redirect_working(&mut pf, &rules);
    }

    fn keep_redirect_working(&self, pf: &mut Pfctl, rules: &str) {
        // Faults that could not be put right are logged once until they change.
        static UNREPAIRED: Mutex<Vec<RedirectFault>> = Mutex::new(Vec::new());
        let read = |pf: &Pfctl, args: &[&str]| pf.audit(args, Instant::now() + Duration::from_secs(2)).ok().map(|out| out.stdout);
        let wants_rdr = rules.lines().any(|line| line.starts_with("rdr "));
        let interfaces = read(pf, &["-s", "Interfaces", "-v"]);
        let faults = redirect_faults(interfaces.as_deref(), read(pf, &["-s", "info"]).as_deref(),
            read(pf, &["-a", pf::PROXY_ANCHOR, "-s", "nat"]).as_deref(), read(pf, &["-s", "nat"]).as_deref(), wants_rdr);
        let mut unrepaired = Vec::new();
        for fault in faults {
            let repaired = match fault {
                RedirectFault::Disabled => {
                    // Our reference went with whatever disabled pf: take a new one.
                    pf.release_enable();
                    let enabled = pf.acquire_enable().is_ok() && pf.token.is_some()
                        && read(pf, &["-s", "info"]).is_some_and(|info| info.contains("Status: Enabled"));
                    if let Some(token) = &pf.token { let _ = std::fs::write(self.proxy_token_path(), token); }
                    enabled
                }
                RedirectFault::RulesGone => pf.run_input(&["-a", pf::PROXY_ANCHOR, "-f", "-"], Some(rules)).is_ok()
                    && read(pf, &["-a", pf::PROXY_ANCHOR, "-s", "nat"]).is_some_and(|nat| nat.lines().any(|l| l.starts_with("rdr "))),
                RedirectFault::LoopbackSkipped => {
                    let skipped = crate::host_network::skipped_interfaces(interfaces.as_deref().unwrap_or_default());
                    let loaded = match system_pf_conf().and_then(|conf| pf::loopback_options(&conf, &skipped)) {
                        Some(options) => pf.audit_input(&["-O", "-f", "-"], Some(&options), Instant::now() + Duration::from_secs(2)).is_ok(),
                        // No readable system file: its own options, as before.
                        None => pf.audit(&["-O", "-f", "/etc/pf.conf"], Instant::now() + Duration::from_secs(2)).is_ok(),
                    };
                    loaded && read(pf, &["-s", "Interfaces", "-v"]).is_some_and(|out| !pf::loopback_skipped(&out))
                }
                // Putting the entry back means reloading the main ruleset,
                // which would drop what the system added there.
                RedirectFault::EntryMissing => false,
            };
            if repaired {
                log(&format!("proxied sites: {} (shared network or another tool); put right", fault.describe(interfaces.as_deref())));
            } else {
                unrepaired.push(fault);
            }
        }
        let mut last = UNREPAIRED.lock().unwrap();
        if *last != unrepaired {
            for fault in &unrepaired {
                log(&format!("proxied sites: {} and it could not be put right; proxied sites are unreachable", fault.describe(interfaces.as_deref())));
            }
            *last = unrepaired;
        }
    }

    /// Watches for a shared network starting while the redirect is loaded
    /// (§94.14): reloads and reroutes alone miss a VM started afterwards.
    /// Only the service's own gate watches; tests build private ones.
    fn start_loopback_watch(&self) {
        let mut slot = self.loopback_watch.lock().unwrap();
        if slot.is_some() || !shared().is_some_and(|gate| std::ptr::eq(Arc::as_ptr(&gate), self)) { return; }
        let Ok((read, write)) = crate::child_io::pipe() else { return };
        let started = std::thread::Builder::new().name("ac-loopback".into()).stack_size(256 * 1024)
            .spawn(move || watch_loopback(read));
        if started.is_ok() { *slot = Some(write); }
    }

    fn stop_loopback_watch(&self) {
        use std::os::fd::AsRawFd;
        if let Some(stop) = self.loopback_watch.lock().unwrap().take() {
            unsafe { libc::write(stop.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
        }
    }

    /// Service start: whatever an earlier run left in the proxied sites'
    /// anchor goes, with its enable reference.
    fn clear_proxy_at_start(&self) {
        let path = self.proxy_token_path();
        let saved = std::fs::read_to_string(&path).ok().map(|t| t.trim().to_owned()).filter(|t| !t.is_empty());
        let mut pf = self.proxy.lock().unwrap();
        if pf.token.is_none() { pf.token = saved; }
        drop(pf);
        if self.proxy_redirect(None).is_ok() && path.exists() { let _ = std::fs::remove_file(&path); }
    }

    pub fn set_on_grace_expired(&self, f: Arc<dyn Fn() + Send + Sync>) {
        *self.on_grace_expired.lock().unwrap() = Some(f);
    }

    fn record_path(&self) -> PathBuf {
        self.settings.support_dir.join("guard.json")
    }

    fn release_path(&self) -> PathBuf {
        self.settings.support_dir.join("last-release.json")
    }

    /// A new own-connection engine: every earlier one becomes stale.
    pub fn new_own_holder(&self) -> String {
        let mut s = self.state.lock().unwrap();
        self.clear_login_deadline(&mut s);
        s.own_generation += 1;
        format!("own:{}", s.own_generation)
    }

    fn is_stale(s: &State, holder: &str) -> bool {
        match holder.strip_prefix("own:").and_then(|g| g.parse::<u64>().ok()) {
            Some(gen) => gen != s.own_generation,
            None => false,
        }
    }

    pub(crate) fn was_superseded(&self, holder: &str) -> bool {
        Self::is_stale(&self.state.lock().unwrap(), holder)
    }

    pub fn install_login(self: &Arc<Self>, holder: &str, inputs: &Inputs) -> Result<(), String> {
        if inputs.login_port.is_none() || !inputs.tunnel_if.is_empty() { return Err("登录保护规则无效".into()); }
        let mut state = self.state.lock().unwrap();
        if Self::is_stale(&state, holder) { return Err("连接请求已过期".into()); }
        self.clear_login_deadline(&mut state);
        let mut next = inputs.clone();
        next.login_generation = state.own_generation;
        if let Some(error) = self.apply_locked(&mut state, holder, false, &next) { return Err(error); }
        Ok(())
    }

    /// Only amend the narrow login policy of this exact engine. Returning to
    /// TCP-only must never overwrite a newer normal tunnel or another owner.
    pub(crate) fn allow_login_flow(self: &Arc<Self>, holder: &str, flow: &crate::relay::DatagramFlow) -> bool {
        let mut state = self.state.lock().unwrap();
        let Some(record) = state.record.as_ref() else { return false; };
        if !state.owner_present || record.holder != holder || Self::is_stale(&state, holder) || record.connected ||
            !record.inputs.tunnel_if.is_empty() || record.inputs.login_port.is_none() || record.inputs.login_udp {
            return false;
        }
        if record.inputs.negotiated_flow.as_ref() == Some(flow) { return true; }
        let mut next = record.inputs.clone();
        next.negotiated_flow = Some(flow.clone());
        if text(false, &next).is_none() { return false; }
        // Arm the expiry before loading the rule. It also works while the
        // engine queue is busy. A failed withdrawal is retried while the
        // exact socket and owner still hold the login policy.
        let guard = Arc::downgrade(self);
        let expiry_holder = holder.to_owned();
        let flow = flow.clone();
        if std::thread::Builder::new().name("ac-dtls-bootstrap".into()).stack_size(64 * 1024).spawn(move || {
            std::thread::sleep(Duration::from_secs(15));
            while let Some(guard) = guard.upgrade() {
                if guard.expire_login_flow(&expiry_holder, &flow) { break; }
                std::thread::sleep(Duration::from_secs(1));
            }
        }).is_err() { return false; }
        self.apply_locked(&mut state, holder, false, &next).is_none()
    }

    pub(crate) fn expire_login_flow(self: &Arc<Self>, holder: &str, flow: &crate::relay::DatagramFlow) -> bool {
        let mut s = self.state.lock().unwrap();
        let Some(record) = s.record.as_ref() else { return true; };
        if record.holder != holder || record.inputs.negotiated_flow.as_ref() != Some(flow) { return true; }
        let mut inputs = record.inputs.clone();
        inputs.negotiated_flow = None;
        self.apply_locked(&mut s, holder, false, &inputs).is_none()
    }

    pub fn verify_login(&self, holder: &str) -> Result<(), String> {
        let state = self.state.lock().unwrap();
        self.verify_login_locked(&state, holder, Instant::now() + Duration::from_secs(2))
    }

    fn verify_login_locked(&self, state: &State, holder: &str, deadline: Instant) -> Result<(), String> {
        let record = state.record.as_ref().ok_or("登录保护未装载")?;
        let inputs = &record.inputs;
        if record.holder != holder || record.connected || inputs.login_port.is_none()
            || !inputs.tunnel_if.is_empty() || Self::is_stale(&state, holder) {
            return Err("登录保护已变化".into());
        }
        let rules = text(false, inputs).ok_or("登录保护规则无效")?;
        let path = self.settings.pfctl.as_deref().ok_or("系统防火墙不可用")?;
        crate::network_check::confirm_login_rules(path, &rules)?;
        crate::pf_verify::verify_rule_chain(|args| state.pf.audit(args, deadline))
            .map_err(|_| "防火墙调用顺序未确认，已停止登录")?;
        let policy = crate::pf_verify::BlockingPolicy::new(&inputs.physical_if, &inputs.gateway_ips,
            inputs.login_port.unwrap(), inputs.login_udp, &inputs.allow_networks).map_err(|_| "登录保护规则无效")?;
        // Exact cleanup first: it keeps allowed LAN and gateway states. When
        // it cannot finish (unfamiliar rows such as a VM's NAT, ambiguous
        // address pairs, a short deadline), clear the whole table outside
        // loopback. If even that is unconfirmed, the strict rules stay
        // loaded and login goes ahead with a notice: stopping here left the
        // network blocked with no login at all (§94.1).
        let notice = match crate::pf_verify::clear_states(&policy, |args| state.pf.audit(args, deadline)) {
            Ok(()) => None,
            Err(exact) => {
                let flush_deadline = Instant::now() + OLD_STATE_FLUSH_LIMIT;
                match crate::pf_verify::flush_states(|args| state.pf.audit(args, flush_deadline)) {
                    Ok(()) => {
                        log(&format!("guard: old connections cleared as a whole ({exact:?})"));
                        None
                    }
                    Err(flush) => {
                        log(&format!("guard: old connections not all cleared ({exact:?}, {flush:?}); login continues"));
                        Some(OLD_STATE_NOTICE.to_owned())
                    }
                }
            }
        };
        *self.old_state_notice.lock().unwrap() = notice;
        Ok(())
    }

    /// The panel's notice about old connections left by the last pre-login
    /// cleanup, if any (§94.2).
    pub fn old_state_notice(&self) -> Option<String> {
        self.old_state_notice.lock().unwrap().clone()
    }

    fn clear_old_state_notice(&self) {
        *self.old_state_notice.lock().unwrap() = None;
    }

    pub fn apply_cisco_if_held(self: &Arc<Self>, expected: &Inputs, connected: bool, inputs: &Inputs) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        if self.deadline_owns_rules(&state) || !state.record.as_ref().is_some_and(|r| r.holder == CISCO_HOLDER && r.inputs == *expected) {
            return Err("连接请求已过期".into());
        }
        let mut next = inputs.clone();
        next.login_generation = expected.login_generation;
        if let Some(error) = self.apply_locked(&mut state, CISCO_HOLDER, connected, &next) { return Err(error); }
        Ok(())
    }

    /// Load the connected or blocking set for `holder`. None on success
    /// (or when the holder is stale), else the panel's red pf line.
    pub fn apply(self: &Arc<Self>, holder: &str, connected: bool, inputs: &Inputs) -> Option<String> {
        let mut s = self.state.lock().unwrap();
        if Self::is_stale(&s, holder) {
            return None;
        }
        self.clear_login_deadline(&mut s);
        self.apply_locked(&mut s,holder,connected,inputs)
    }

    fn apply_locked(self:&Arc<Self>,s:&mut State,holder:&str,connected:bool,inputs:&Inputs)->Option<String> {
        if connected { self.clear_old_state_notice(); }
        let Some(anchor)=text(connected,inputs) else {return Some("pf 兜底未生效：规则生成被拒".into())};
        if inputs.direct_table && !inputs.block_direct {
            let mut base=inputs.clone();base.block_direct=true;
            let staged=s.record.as_ref().is_some_and(|r|r.holder==holder&&r.connected==connected&&r.inputs==base);
            if !staged {
                let Some(base_text)=text(connected,&base) else {return Some("基础保护规则被拒".into())};
                if s.pf.load(&base_text).is_err(){return Some("基础断线保护未能装载".into());}
                self.record_applied(s,holder,connected,&base);
            }
            let all:Vec<_>=s.direct.iter().cloned().collect();
            let op=if all.is_empty(){"flush"}else{"replace"};
            if s.pf.table(op,&all).is_err(){return Some("基础保护保持，直连表尚未就绪".into());}
        }
        if s.pf.load(&anchor).is_err(){return Some("pf 兜底未生效，断线时无法封网".into());}
        self.record_applied(s,holder,connected,inputs);
        // A persist declaration normally retains its table. Re-establish the
        // exact contents after load too, so either kernel behaviour is safe.
        if inputs.direct_table && !inputs.block_direct {
            let all:Vec<_>=s.direct.iter().cloned().collect();
            let op=if all.is_empty(){"flush"}else{"replace"};
            if s.pf.table(op,&all).is_err() {
                let mut base=inputs.clone();base.block_direct=true;
                if let Some(rules)=text(connected,&base) {
                    if s.pf.load(&rules).is_ok() {self.record_applied(s,holder,connected,&base);}
                }
                return Some("直连表重载未确认；已尝试保留基础保护".into());
            }
        }
        None
    }

    fn record_applied(self: &Arc<Self>, s: &mut State, holder: &str, connected: bool, inputs: &Inputs) {
        s.record=Some(Record {boot_session:self.settings.boot.clone().unwrap_or_default(),token:s.pf.token.clone(),holder:holder.into(),connected,inputs:inputs.clone(),direct:Some(s.direct.iter().cloned().collect())});
        self.persist(s);
        if !s.owner_present {self.start_grace(s);}
    }

    /// Let go of `holder`'s set; None = whatever is held. A stale or
    /// non-matching holder changes nothing.
    pub fn release(self: &Arc<Self>, holder: Option<&str>, why: &str) {
        let mut s = self.state.lock().unwrap();
        if let Some(h) = holder {
            if Self::is_stale(&s, h) {
                return;
            }
            if s.record.as_ref().is_some_and(|r| r.holder != h) {
                return;
            }
            if s.record.is_none() && s.login_deadline.as_ref().is_some_and(|task| task.holder != h) {
                return;
            }
        }
        self.clear_old_state_notice();
        self.release_locked(&mut s, why);
    }

    pub fn is_holding(&self) -> bool {
        self.state.lock().unwrap().record.is_some()
    }

    pub fn held(&self) -> Option<(String, Inputs)> {
        self.state.lock().unwrap().record.as_ref().map(|r| (r.holder.clone(), r.inputs.clone()))
    }

    pub fn expected_rules(&self) -> Option<String> {
        self.state.lock().unwrap().record.as_ref().and_then(|r| text(r.connected, &r.inputs))
    }

    pub fn holder(&self) -> Option<String> {
        self.state.lock().unwrap().record.as_ref().map(|r| r.holder.clone())
    }

    /// An engine is being replaced while a set is held (§30.1): every own
    /// engine so far goes stale; the record stays.
    pub fn supersede_own_holders(&self) {
        let mut state = self.state.lock().unwrap();
        self.clear_login_deadline(&mut state);
        state.own_generation += 1;
    }

    pub fn own_engine_started(&self,holder:&str) {
        let mut s=self.state.lock().unwrap();
        if !Self::is_stale(&s,holder) {
            self.clear_login_deadline(&mut s);
            s.active_own=Some(holder.into());
        }
    }
    pub fn own_engine_finished(&self,holder:&str) {
        let mut s=self.state.lock().unwrap();
        if s.active_own.as_deref()==Some(holder) {s.active_own=None;}
    }
    pub fn bootstrap_context(&self)->Option<Inputs> {
        let s=self.state.lock().unwrap();let current=s.record.as_ref()?;
        (s.active_own.as_deref()==Some(current.holder.as_str())&&!Self::is_stale(&s,&current.holder))
            .then(||current.inputs.clone())
    }

    /// The App's networks changed while a non-Cisco set is held.
    pub fn update_held_allow_networks(self:&Arc<Self>, networks: &[String]) {
        let mut s = self.state.lock().unwrap();
        let Some(mut current) = s.record.clone() else { return };
        if current.holder == CISCO_HOLDER || current.inputs.login_port.is_some() || current.inputs.allow_networks == networks {
            return;
        }
        current.inputs.allow_networks = networks.to_vec();
        let _=self.apply_locked(&mut s,&current.holder,current.connected,&current.inputs);
    }

    /// The gateway resolver runs before a replacement engine exists. Refresh
    /// only its root DNS whitelist from current physical system facts; never
    /// relax the blocking policy or change Cisco's configuration.
    pub fn refresh_bootstrap_dns(self:&Arc<Self>, physical: &str, servers: &[String]) -> bool {
        let mut s = self.state.lock().unwrap();
        let Some(mut current) = s.record.clone() else { return true };
        if current.holder == CISCO_HOLDER || current.inputs.login_port.is_some() || !(current.inputs.strict_dns || current.inputs.direct_table) { return true; }
        if s.active_own.as_deref()==Some(current.holder.as_str())&&!Self::is_stale(&s,&current.holder) {
            return current.inputs.physical_if==physical&&current.inputs.local_dns_servers==servers;
        }
        if current.inputs.physical_if == physical && current.inputs.local_dns_servers == servers { return true; }
        current.inputs.physical_if = physical.into(); current.inputs.local_dns_servers = servers.to_vec();
        self.apply_locked(&mut s,&current.holder,current.connected,&current.inputs).is_none()
    }

    /// Addresses that may leave outside the tunnel. When this returns
    /// true pf already passes them. Invalid entries fail the whole call.
    pub fn add_direct(&self, ips: &[String]) -> bool {
        let mut s = self.state.lock().unwrap();
        if !ips.iter().all(|i| is_ip(i)) {
            return false;
        }
        let new: Vec<String> = ips.iter().filter(|i| !s.direct.contains(*i)).cloned().collect();
        if new.is_empty() {
            return true;
        }
        if s.record.as_ref().is_some_and(|r| r.inputs.direct_table) && s.pf.table("add", &new).is_err() {
            return false;
        }
        s.direct.extend(new);
        let all: Vec<String> = s.direct.iter().cloned().collect();
        if let Some(r) = s.record.as_mut() {
            r.direct = Some(all);
        }
        self.persist(&s);
        true
    }

    pub fn remove_direct(&self, ips: &[String]) -> bool {
        let mut s = self.state.lock().unwrap();
        let gone: Vec<String> = ips.iter().filter(|i| s.direct.contains(*i)).cloned().collect();
        if gone.is_empty() { return true; }
        if s.record.as_ref().is_some_and(|r| r.inputs.direct_table) && s.pf.table("delete", &gone).is_err() {
            log("guard: direct table removal failed");
            return false;
        }
        for g in &gone {
            s.direct.remove(g);
        }
        let all: Vec<String> = s.direct.iter().cloned().collect();
        if let Some(r) = s.record.as_mut() {
            r.direct = Some(all);
        }
        self.persist(&s);
        true
    }

    pub fn flush_direct(&self) {
        let mut s = self.state.lock().unwrap();
        if s.record.as_ref().is_some_and(|r| r.inputs.direct_table) {
            let _ = s.pf.table("flush", &[]);
        }
        s.direct.clear();
        if let Some(r) = s.record.as_mut() {
            r.direct = Some(Vec::new());
        }
        self.persist(&s);
    }

    pub fn direct_addresses(&self) -> Vec<String> {
        self.state.lock().unwrap().direct.iter().cloned().collect()
    }

    pub fn direct_contains(&self,address:&str)->bool {self.state.lock().unwrap().direct.contains(address)}
    pub fn dynamic_direct_enabled(&self,holder:&str)->bool {
        self.state.lock().unwrap().record.as_ref().is_some_and(|r|r.holder==holder&&r.inputs.direct_table&&!r.inputs.block_direct)
    }

    fn reload_direct(s: &State) {
        if s.direct.is_empty() {
            return;
        }
        let all: Vec<String> = s.direct.iter().cloned().collect();
        if s.pf.table("add", &all).is_err() {
            log("guard: direct table reload failed");
        }
    }

    pub fn last_release(&self) -> Option<Release> {
        let data = std::fs::read(self.release_path()).ok()?;
        serde_json::from_slice(&data).ok()
    }

    // MARK: Owner

    pub fn owner_attached(&self) {
        let mut s = self.state.lock().unwrap();
        s.owner_present = true;
        s.grace = None;
        s.grace_generation += 1;
        self.grace_wake.notify_all();
    }

    /// `session_active`: an engine still runs or retries with no pf hold
    /// yet — with no App it gets the grace period too.
    pub fn owner_lost(self: &Arc<Self>, session_active: bool) {
        let mut s = self.state.lock().unwrap();
        if let Some(record) = s.record.as_ref().filter(|r| r.inputs.negotiated_flow.is_some()).cloned() {
            let mut inputs = record.inputs;
            inputs.negotiated_flow = None;
            self.apply_locked(&mut s, &record.holder, false, &inputs);
        }
        s.owner_present = false;
        if s.record.is_some() || session_active {
            self.start_grace(&mut s);
        }
    }

    // MARK: Service start

    /// Same boot: adopt the record (blocking set, token) and start the
    /// grace clock. Another boot: drop it, block nothing. Files of older
    /// builds (pf-state.json) are dropped too.
    pub fn adopt_at_start(self: &Arc<Self>) {
        self.clear_proxy_at_start();
        let mut s = self.state.lock().unwrap();
        let legacy = self.settings.support_dir.join("pf-state.json");
        if legacy.exists() {
            let _ = std::fs::remove_file(&legacy);
            let _ = s.pf.unload();
            self.write_release(reason::UPGRADE);
            log("guard: dropped an older build's pf-state; network direct");
        }
        let saved: Option<Record> = std::fs::read(self.record_path()).ok().and_then(|d| serde_json::from_slice(&d).ok());
        let Some(mut saved) = saved else {
            let _ = std::fs::remove_file(self.record_path());
            // No record, nothing may be held: a crash between a load and
            // its record must not leave an invisible block.
            let _ = s.pf.unload();
            return;
        };
        let current = matches!(&self.settings.boot, Some(b) if *b == saved.boot_session);
        if !current {
            // pf, its references and our routes did not survive the
            // reboot; only the file did.
            let _ = std::fs::remove_file(self.record_path());
            let _ = s.pf.unload();
            self.write_release(reason::REBOOT);
            log("guard: record from an earlier boot dropped; network direct");
            return;
        }
        if s.pf.token.is_none() {
            s.pf.token = saved.token.clone();
        }
        s.direct = saved.direct.clone().unwrap_or_default().into_iter().collect();
        // No owner yet and the tunnel's fate unknown: fail closed.
        if let Some(port) = saved.inputs.login_port {
            s.own_generation = s.own_generation.max(saved.inputs.login_generation);
            saved.inputs = Inputs::login(&saved.inputs.physical_if, saved.inputs.gateway_ips.clone(), port, saved.inputs.login_udp);
            saved.inputs.login_generation = s.own_generation;
            saved.connected = false;
            saved.direct = None;
            s.direct.clear();
            if text(false, &saved.inputs).is_none_or(|rules| s.pf.load(&rules).is_err()) {
                log("guard: restored login policy could not be confirmed");
            }
        } else if saved.connected || saved.inputs.direct_table {
            // A restarted daemon has not reconciled the old session's route
            // ownership or DNS policy. Keep base protection without bypasses.
            if saved.inputs.direct_table { saved.inputs.block_direct=true; }
            if let Some(anchor) = text(false, &saved.inputs) {
                let _ = s.pf.load(&anchor);
                saved.connected = false;
            }
        }
        if saved.inputs.direct_table {
            Self::reload_direct(&s);
        }
        saved.token = s.pf.token.clone();
        let holder = saved.holder.clone();
        s.record = Some(saved);
        self.persist(&s);
        self.start_grace(&mut s);
        log(&format!("guard: adopted {holder} hold after a restart; {} s for an App", self.settings.grace.as_secs()));
    }

    // MARK: Internals

    fn release_locked(self: &Arc<Self>, s: &mut State, why: &str) {
        self.clear_login_deadline(s);
        s.grace = None;
        s.grace_generation += 1;
        self.grace_wake.notify_all();
        if s.record.is_none() && !self.record_path().exists() {
            // Nothing recorded; still make sure our anchor is empty.
            if s.pf.unload().is_ok() { s.login_deadline_needs_recovery = false; }
            return;
        }
        if s.pf.unload().is_err() {
            // Keep the record: never a blocked network that claims to be
            // open. With no App, the grace clock tries again.
            log("guard: pf unload failed, still holding");
            if !s.owner_present {
                self.start_grace(s);
            }
            return;
        }
        s.record = None;
        s.login_deadline_needs_recovery = false;
        s.direct.clear();
        let _ = std::fs::remove_file(self.record_path());
        if why != reason::USER {
            self.write_release(why);
        }
        log(&format!("guard: released ({why})"));
    }

    fn start_grace(self: &Arc<Self>, s: &mut State) {
        if s.grace.is_some() {
            return;
        }
        s.grace_generation += 1;
        let generation = s.grace_generation;
        s.grace = Some(generation);
        let me = Arc::clone(self);
        let grace = self.settings.grace;
        let _ = std::thread::Builder::new().name("ac-guard-grace".into()).stack_size(64 * 1024).spawn(move || {
            let deadline = std::time::Instant::now() + grace;
            let mut st = me.state.lock().unwrap();
            loop {
                if st.grace != Some(generation) {
                    return; // cancelled or replaced
                }
                let left = deadline.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                st = me.grace_wake.wait_timeout(st, left).unwrap().0;
            }
            st.grace = None;
            if st.owner_present {
                return;
            }
            drop(st);
            log(&format!("guard: no App for {} s, releasing", grace.as_secs()));
            let hook = me.on_grace_expired.lock().unwrap().clone();
            if let Some(hook) = hook {
                std::thread::spawn(move || hook());
            }
        });
    }

    fn ensure_dir(&self) {
        let _ = std::fs::create_dir_all(&self.settings.support_dir);
        let _ = std::fs::set_permissions(&self.settings.support_dir, std::fs::Permissions::from_mode(0o700));
    }

    fn persist(&self, s: &State) {
        let Some(record) = &s.record else { return };
        let Ok(data) = serde_json::to_vec(record) else { return };
        self.ensure_dir();
        let path = self.record_path();
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, &data).is_ok() {
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            let _ = std::fs::rename(&tmp, &path);
        }
    }

    fn write_release(&self, why: &str) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let release = Release { reason: why.to_string(), at: crate::relay_log::stamp(now) };
        let Ok(data) = serde_json::to_vec(&release) else { return };
        self.ensure_dir();
        let path = self.release_path();
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, &data).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn loopback_watch_looks_soon_after_news_and_every_30_s_only_while_sharing() {
        let now = Instant::now();
        let mut none = Vec::new();
        assert_eq!(next_loopback_look(now, &mut none, false), LOOPBACK_IDLE_LOOK);
        assert_eq!(next_loopback_look(now, &mut none, true), Duration::from_secs(30));
        let mut follow_ups: Vec<_> = LOOPBACK_FOLLOW_UPS.iter().map(|after| now + *after).collect();
        assert_eq!(next_loopback_look(now, &mut follow_ups, false), Duration::from_secs(2));
        let later = now + Duration::from_secs(3);
        assert_eq!(next_loopback_look(later, &mut follow_ups, false), Duration::from_secs(5));
        assert_eq!(follow_ups.len(), 2);
        let last = now + Duration::from_secs(31);
        assert_eq!(next_loopback_look(last, &mut follow_ups, true), Duration::from_secs(30));
        assert!(follow_ups.is_empty());
    }

    #[test]
    fn redirect_faults_come_only_from_what_pf_answered() {
        use RedirectFault::*;
        let ok = ("all\nen0\nlo0\n", "Status: Enabled", "rdr on lo0 inet proto tcp from any to 198.19.128.0/17 -> 127.0.0.1 port 1", "rdr-anchor \"com.apple/*\" all");
        assert!(redirect_faults(Some(ok.0), Some(ok.1), Some(ok.2), Some(ok.3), true).is_empty());
        assert_eq!(redirect_faults(Some("lo0 (skip)\n"), Some("Status: Disabled"), Some(""), Some("nat-anchor \"com.apple/*\" all"), true),
            vec![Disabled, RulesGone, LoopbackSkipped, EntryMissing]);
        // Unreadable answers prove nothing.
        assert!(redirect_faults(None, None, None, None, true).is_empty());
        // Refusing rules only (no listener): no rdr expected anywhere.
        assert!(redirect_faults(Some(ok.0), Some(ok.1), Some(""), Some(""), false).is_empty());
    }

    #[test]
    fn the_watch_puts_back_a_disabled_pf_flushed_rules_and_a_skipped_loopback_keeping_other_skips() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ac-redirect-{}-{:?}", std::process::id(), std::thread::current().id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("pfctl");
        std::fs::write(&tool, format!(r#"#!/bin/sh
d='{}'
echo "$*" >> "$d/calls"
case "$*" in
  '-s Interfaces -v') if [ -f "$d/skip" ]; then printf 'all\nen0\nlo0 (skip)\nbridge100 (skip)\n'; else printf 'all\nen0\nlo0\nbridge100 (skip)\n'; fi ;;
  '-s info') if [ -f "$d/disabled" ]; then echo 'Status: Disabled'; else echo 'Status: Enabled'; fi ;;
  '-s nat') echo 'rdr-anchor "com.apple/*" all' ;;
  '-a {anchor} -s nat') [ -f "$d/gone" ] || cat "$d/loaded" ;;
  '-a {anchor} -f -') cat > "$d/loaded"; rm -f "$d/gone" ;;
  '-O -f -') cat > "$d/options"; rm -f "$d/skip" ;;
  '-E') echo 'Token : 7' >&2; rm -f "$d/disabled" ;;
  *) cat >/dev/null ;;
esac
"#, dir.display(), anchor = crate::pf::PROXY_ANCHOR)).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let gate = Guard::new(Settings { support_dir: dir.clone(), boot: None, grace: Duration::from_secs(1), pfctl: Some(tool.display().to_string()) });
        let rules = crate::pf::proxy_redirect(Some(50123), None, &[]);
        gate.proxy_redirect(Some(&rules)).unwrap();
        for fault in ["skip", "disabled", "gone"] { std::fs::write(dir.join(fault), "").unwrap(); }
        gate.recheck_proxy_redirect();
        for fault in ["skip", "disabled", "gone"] { assert!(!dir.join(fault).exists(), "{fault} not put right"); }
        let options = std::fs::read_to_string(dir.join("options")).unwrap();
        assert!(options.contains("set limit {tables 10000, table-entries 400000}"), "{options}");
        assert!(options.contains("set skip on { bridge100 }") && !options.contains("lo0"), "{options}");
        assert!(!options.contains("anchor"), "options only: {options}");
        assert_eq!(std::fs::read_to_string(dir.join("loaded")).unwrap(), rules);
        // Nothing wrong: only reads.
        std::fs::write(dir.join("calls"), "").unwrap();
        gate.recheck_proxy_redirect();
        let calls = std::fs::read_to_string(dir.join("calls")).unwrap();
        assert!(calls.lines().all(|call| call.starts_with("-s ") || call.ends_with(" -s nat")), "{calls}");
        // Taken out: the watch has nothing to put back.
        gate.proxy_redirect(None).unwrap();
        std::fs::write(dir.join("gone"), "").unwrap();
        gate.recheck_proxy_redirect();
        assert!(dir.join("gone").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_private_gate_never_starts_the_loopback_watch() {
        let gate = Guard::new(Settings { support_dir: std::env::temp_dir(), boot: None, grace: Duration::from_secs(1), pfctl: None });
        gate.start_loopback_watch();
        assert!(gate.loopback_watch.lock().unwrap().is_none());
        gate.stop_loopback_watch();
    }

    use super::*;

    #[test]
    fn failed_table_removal_is_not_reported_as_clean() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ac-guard-delete-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tool = dir.join("pfctl-stub");
        std::fs::write(&tool, "#!/bin/sh\ncase \"$*\" in *delete*) exit 1;; -E) echo 'Token : 123' >&2;; esac\ncat >/dev/null\n").unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard = Arc::new(Guard::new(Settings { support_dir: dir.clone(), boot: Some("B1".into()),
            grace: Duration::from_secs(120), pfctl: Some(tool.to_string_lossy().into()) }));
        let inputs = Inputs { tunnel_if: "utun5".into(), gateway_ips: vec!["198.51.100.1".into()],
            physical_if: "en0".into(), allow_networks: vec![], allow_dns: false, local_dns_servers: vec![], tunnel_dns_servers:vec![], direct_table: true, strict_dns: false, block_direct: false, ..Inputs::default() };
        let holder = guard.new_own_holder();
        assert!(guard.apply(&holder, false, &inputs).is_none());
        assert!(guard.add_direct(&["203.0.113.9".into()]));
        assert!(guard.refresh_bootstrap_dns("en5", &["192.168.2.1".into()]));
        let (_, refreshed) = guard.held().unwrap();
        assert_eq!(refreshed.physical_if, "en5");
        assert_eq!(refreshed.local_dns_servers, vec!["192.168.2.1"]);
        assert_eq!(guard.direct_addresses(), vec!["203.0.113.9"]);
        assert!(!guard.remove_direct(&["203.0.113.9".into()]));
        assert_eq!(guard.direct_addresses(), vec!["203.0.113.9"]);
        std::fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
        assert!(guard.remove_direct(&["203.0.113.9".into()]));
        assert!(guard.direct_addresses().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn service_restart_keeps_base_protection_without_replaying_dynamic_bypasses() {
        use std::os::unix::fs::PermissionsExt;
        let dir=std::env::temp_dir().join(format!("ac-guard-restart-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();let tool=dir.join("pfctl-stub");
        std::fs::write(&tool,"#!/bin/sh\nif [ \"$1\" = -E ];then echo 'Token : 123' >&2;fi\ncat >/dev/null\nexit 0\n").unwrap();
        std::fs::set_permissions(&tool,std::fs::Permissions::from_mode(0o700)).unwrap();
        let settings=||Settings{support_dir:dir.clone(),boot:Some("B1".into()),grace:Duration::from_secs(120),pfctl:Some(tool.to_string_lossy().into())};
        let guard=Arc::new(Guard::new(settings()));guard.owner_attached();let holder=guard.new_own_holder();
        let inputs=Inputs{tunnel_if:"utun5".into(),gateway_ips:vec!["198.51.100.1".into()],physical_if:"en0".into(),allow_networks:vec![],allow_dns:false,local_dns_servers:vec![],tunnel_dns_servers:vec![],direct_table:true,strict_dns:true,block_direct:false,..Inputs::default()};
        assert!(guard.apply(&holder,false,&inputs).is_none());assert!(guard.add_direct(&["203.0.113.9".into()]));
        let recovered=Arc::new(Guard::new(settings()));recovered.adopt_at_start();recovered.owner_attached();
        assert!(recovered.is_holding());assert!(recovered.held().unwrap().1.block_direct);
        assert!(!recovered.expected_rules().unwrap().contains("pass out quick to <ac_direct>"));
        assert_eq!(recovered.direct_addresses(),vec!["203.0.113.9"]);
        recovered.release(None,reason::USER);std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn swift_records_still_decode() {
        let old = r#"{"bootSession":"B","token":"10088","holder":"cisco","connected":false,
            "inputs":{"tunnelIf":"utun99","gatewayIps":["198.51.100.7"],"physicalIf":"en0","allowNetworks":[],"allowDNS":true}}"#;
        let r: Record = serde_json::from_str(old).unwrap();
        assert_eq!(r.inputs.local_dns_servers, Vec::<String>::new());
        assert!(!r.inputs.direct_table && r.direct.is_none() && r.token.as_deref() == Some("10088"));
        let json = serde_json::to_string(&r).unwrap();
        assert!(json.contains("\"allowDNS\":true") && json.contains("\"localDNSServers\":[]") && json.contains("\"bootSession\":\"B\""));
        assert_eq!(Pfctl::parse_token("No ALTQ support in kernel\nToken : 10093\n").as_deref(), Some("10093"));
        assert!(is_ip("2001:db8::5") && is_ip("203.0.113.1") && !is_ip("not-an-ip"));
    }
    #[test]
    fn full_apply_restores_direct_table_even_when_reload_clears_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir=std::env::temp_dir().join(format!("ac-table-reload-{}",std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();let tool=dir.join("pfctl-stub");
        std::fs::write(&tool,r#"#!/bin/sh
D=$(dirname "$0")
if [ "$1" = -E ];then echo 'Token : 123' >&2;exit 0;fi
if [ "$3" = -f ];then cat > "$D/rules"; : > "$D/table";exit 0;fi
if [ "$5" = -T ];then
  op=$6;shift 6
  case "$op" in
    replace|flush)
      if [ -f "$D/fail-final" ] && /usr/bin/grep -q 'pass out quick to <ac_direct>' "$D/rules";then exit 1;fi
      : > "$D/table";;
  esac
  case "$op" in add|replace) for ip do echo "$ip" >> "$D/table";done;;esac
fi
exit 0
"#).unwrap();
        std::fs::set_permissions(&tool,std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard=Arc::new(Guard::new(Settings{support_dir:dir.clone(),boot:Some("B1".into()),grace:Duration::from_secs(120),pfctl:Some(tool.to_string_lossy().into())}));
        guard.owner_attached();let holder=guard.new_own_holder();
        let inputs=Inputs{tunnel_if:"utun5".into(),gateway_ips:vec!["198.51.100.1".into()],physical_if:"en0".into(),direct_table:true,strict_dns:true,..Inputs::default()};
        assert!(guard.add_direct(&["203.0.113.9".into()]));
        assert!(guard.apply(&holder,false,&inputs).is_none());
        assert_eq!(std::fs::read_to_string(dir.join("table")).unwrap(),"203.0.113.9\n","final rule reload must not leave an empty table");
        std::fs::write(dir.join("fail-final"),"").unwrap();
        assert!(guard.apply(&holder,false,&inputs).is_some());
        assert!(guard.held().unwrap().1.block_direct,"failure after activation must return to the conservative base");
        assert!(!std::fs::read_to_string(dir.join("rules")).unwrap().contains("pass out quick to <ac_direct>"));
        guard.release(None,reason::USER);std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn gateway_bootstrap_does_not_replace_an_active_engines_physical_dns() {
        use std::os::unix::fs::PermissionsExt;
        let dir=std::env::temp_dir().join(format!("ac-active-bootstrap-{}",std::process::id()));std::fs::create_dir_all(&dir).unwrap();
        let tool=dir.join("pfctl-stub");std::fs::write(&tool,"#!/bin/sh\nif [ \"$1\" = -E ];then echo 'Token : 123' >&2;fi\ncat >/dev/null\nexit 0\n").unwrap();std::fs::set_permissions(&tool,std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard=Arc::new(Guard::new(Settings{support_dir:dir.clone(),boot:Some("B1".into()),grace:Duration::from_secs(120),pfctl:Some(tool.to_string_lossy().into())}));guard.owner_attached();
        let engine=crate::oc_engine::Engine::new(crate::oc_engine::Config{no_routes:true,test_active:true,support_dir:dir.to_string_lossy().into(),script_path:"/usr/bin/true".into(),..Default::default()},crate::oc_engine::Hooks{state:Box::new(|_,_|{}),terminal:Box::new(|_|{}),network_available: Box::new(|| true), physical_network:Box::new(|_|None),local_dns:Box::new(|_|vec![]),system_roots:Box::new(||None),stopped:Box::new(||{})},guard.clone());
        let holder=engine.holder();let inputs=Inputs{tunnel_if:"utun5".into(),physical_if:"en7".into(),gateway_ips:vec!["198.51.100.1".into()],local_dns_servers:vec!["192.168.7.1".into()],strict_dns:true,..Default::default()};
        assert!(guard.apply(&holder,false,&inputs).is_none());
        let changed=guard.refresh_bootstrap_dns("en0",&["192.168.1.1".into()]);let held=guard.held().unwrap().1;
        engine.stop(false,false);drop(engine);guard.release(None,reason::USER);
        assert!(!changed,"a resolver call cannot override the active engine's physical path");assert_eq!(held.physical_if,"en7");assert_eq!(held.local_dns_servers,vec!["192.168.7.1"]);
        // The actor's asynchronous stop may still finish its private journals.
    }

}
