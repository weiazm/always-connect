//! The openconnect engine (DESIGN.md §15–§16, §20, §23, §25–§30; moved
//! from Swift to Rust in §32.13): one session's lifecycle. It spawns the
//! openconnect CLI, feeds the credential over stdin, watches its output,
//! classifies the child's exit and drives the session driver
//! (crate::session) for state and retry decisions. It never guesses:
//! classification uses only observed facts — the stop flag, the
//! vpnc-script's `AC_HOOK connect`, which credential was fed, and the
//! measured output lines.
//!
//! Credentials: a usable stored cookie first (--cookie-on-stdin), else
//! the password (--passwd-on-stdin), held in memory only. The tunnel
//! cookie is captured from `--dump-http-traffic`: the CSTP CONNECT's
//! `Cookie: webvpn=` request header (Set-Cookie values are elided by
//! openconnect). A cookie run that ends without a connect hook drops the
//! record and falls back to the password once. "Login failed." soon after
//! the password = rejected: stop, never retry (anti-lockout); long after
//! = the phone approval expired: ask again, slower and slower (§30.9).
//!
//! Fail-closed: pf (through the network gate, the only pf writer) is
//! loaded on the connect hook and reloaded blocking on a drop; only a
//! manual stop releases it, with the script's restore. With drop
//! protection off, a drop gives the local network back while retrying.
//!
//! The child's output is never logged raw: `redact` masks webvpn=,
//! webvpncontext=, the <password> element and every value of a login
//! request, resuming each search after the masked value.
//!
//! A gateway that asks for a one-time code besides the password (§126)
//! gets the user's answer through `answer_challenge`; stdin stays open
//! only for that (challenge.rs).
//!
//! One event thread owns the state; openconnect's two output pipes have
//! reader threads, its exit a waiter thread; a single timer scheduler thread
//! per engine (with engine-loop fallback on spawn failure, §158) posts
//! scheduled events in deadline order and exits immediately on engine stop. Idle between sessions it wakes for nothing
//! but routing changes (the physical-network follow of a split session).

use crate::dns_forwarder::{self, Forwarder, Upstreams};
use crate::direct_routes::{self, DirectRoutes};
use crate::network_guard::{self, Guard, Inputs};
use crate::session::{AuthOutcome, DriverAction, SessionDriver};
use crate::state_machine::SessionStatus;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap,HashSet};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use crate::lock_order::{LockRank, OrderedMutex};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub(crate) mod challenge;
mod check;
mod direct_gate;
mod hand_back;
mod inbox;
mod lifecycle;
mod redact;
mod split;
mod timer;

// MARK: - Configuration and hooks

#[derive(Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct RelayConfig {
    pub gateway_ip: String,
    /// openconnect arguments for a run through the relay.
    pub arguments: Vec<String>,
}

#[derive(Deserialize, Clone, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
    pub server: String,
    pub login_host: String,
    pub login_port: Option<u16>,
    pub login_gateways: Vec<String>,
    pub group: String,
    pub username: String,
    pub password: String,
    pub openconnect_path: Option<String>,
    pub cafile: Option<String>,
    pub script_path: String,
    pub cookie_store_path: String,
    pub physical_if: String,
    pub allow_networks: Vec<String>,
    pub max_attempts: Option<u32>,
    pub allow_direct_egress_when_connected: bool,
    pub no_routes: bool,
    pub support_dir: String,
    pub debug_child_output: bool,
    pub relay: Option<RelayConfig>,
    pub direct_domains: Option<Vec<String>>,
    /// The same list as one newline-joined text (§66.30: the App expands
    /// it in Rust and neither process holds it as separate strings).
    pub direct_domains_text: Option<String>,
    pub drop_protection: bool,
    /// The session harness's scratch root is in use (TestSeam).
    pub test_active: bool,
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) test_dns_port: u16,
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) test_hand_back: Option<f64>,
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) test_challenge_wait: Option<f64>,
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) test_input_limit: Option<f64>,
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) test_transient_max_attempts: Option<u32>,
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) test_transient_window: Option<Duration>,
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) test_transient_password_cooldown: Option<Duration>,
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) test_retry_after_cap: Option<f64>,
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) test_backoff_cap: Option<f64>,
    /// TestSeam's stand-in openconnect, when test_active.
    pub test_openconnect: Option<String>,
    pub boot_session: String,
    pub approval_quiet_secs: f64,
    pub approval_expiry_minimum: f64,
    /// Real time (including sleep) before an unanswered password expires
    /// when the Mac slept during the wait (DESIGN §136.1). Default 180 s.
    pub approval_unanswered_secs: Option<f64>,
    /// Backstop real time before an unanswered password expires while the
    /// Mac stayed continuously awake (DESIGN §136.1). Default 600 s.
    pub approval_unanswered_awake_secs: Option<f64>,
    /// One-shot limit between CSTP tunnel negotiation and AC_HOOK connect
    /// before retrying on the saved session (DESIGN §136.2). Default 30 s.
    pub connect_hook_timeout_secs: Option<f64>,
    /// Minimum tunnel uptime before reconnect backoff and consecutive
    /// server-disconnect counters reset (DESIGN §136.4). Default 60 s.
    pub stable_tunnel_secs: Option<f64>,
    pub push_backoff: Vec<f64>,
    /// Egress protection (DESIGN §66): when on (and drop protection is on),
    /// openconnect runs in --script-tun mode through the gate program.
    /// Test-only captive-portal probe endpoint (DESIGN §138, F-22).
    #[cfg(test)]
    pub captive_probe: Option<std::net::SocketAddrV4>,
    pub egress: Option<crate::egress_control::EgressConfig>,
    /// The platform shell verified the separately signed installed gate.
    pub gate_signature_verified: bool,
    /// TestSeam's stand-in gate program, when test_active.
    pub test_gate: Option<String>,
}

pub const QUIET_AFTER: f64 = 3600.0;
pub const QUIET_INTERVAL: f64 = 900.0;
/// Password sent, gateway silent while the Mac slept (>= 30 s sleep gap):
/// treat as an expired phone approval after this much real time (DESIGN §136.1).
pub const APPROVAL_UNANSWERED_AFTER_SLEEP_SECS: f64 = 180.0;
/// Backstop when the Mac stayed continuously awake: never guess a real
/// gateway's approval timeout, only recover a silently dead connection (DESIGN §136.1).
pub const APPROVAL_UNANSWERED_AWAKE_SECS: f64 = 600.0;
/// Minimum divergence between sleep-inclusive and awake clocks to count as
/// having slept during the approval wait (DESIGN §136.1).
pub const APPROVAL_SLEEP_GAP_SECS: f64 = 30.0;
/// Limit between CSTP tunnel negotiation and the connect script reporting
/// back (`AC_HOOK connect`), after which the attempt retries on the saved
/// session via SIGHUP (DESIGN §136.2).
pub const CONNECT_HOOK_TIMEOUT_SECS: f64 = 30.0;
/// Minimum time a tunnel must stay up before backoff and consecutive
/// server-disconnect counts reset (DESIGN §136.4).
pub const STABLE_TUNNEL_SECS: f64 = 60.0;
/// Consecutive server-initiated disconnects without reaching `STABLE_TUNNEL_SECS`
/// before stopping instead of fighting another session (DESIGN §136.4).
pub const SERVER_DISCONNECT_LIMIT: u32 = 3;
/// After a quick failed phone confirmation, ask once more after this
/// (±20%; the first push backoff when configured) before giving up (§43).
pub const DECLINED_RETRY: f64 = 30.0;

pub(super) fn sleep_clock_ms() -> u64 {
    crate::egress_gate::evidence_clock_ms().unwrap_or_else(|| {
        static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        ORIGIN.get_or_init(Instant::now).elapsed().as_millis() as u64
    })
}

/// Awake-only monotonic clock (pauses during system sleep). Comparing
/// `sleep_clock_ms()` against this tells whether the Mac slept (§136.1).
pub(super) fn awake_clock_ms() -> u64 {
    #[cfg(target_os = "macos")]
    let clock = libc::CLOCK_UPTIME_RAW;
    #[cfg(target_os = "linux")]
    let clock = libc::CLOCK_MONOTONIC;
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let clock = libc::CLOCK_MONOTONIC;
    let mut value = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { libc::clock_gettime(clock, &mut value) } == 0 {
        if let Some(ms) = u64::try_from(value.tv_sec)
            .ok()
            .and_then(|s| s.checked_mul(1_000))
            .and_then(|s| s.checked_add(u64::try_from(value.tv_nsec).ok()? / 1_000_000))
        {
            return ms;
        }
    }
    static ORIGIN: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_millis() as u64
}

pub(super) fn secs_to_ms(secs: f64) -> u64 {
    (secs.max(0.0) * 1000.0).round() as u64
}

/// Remaining seconds before an unanswered password wait expires, or `None`
/// if already due. Uses `after_sleep_secs` (180 s) when real elapsed exceeds
/// awake elapsed by at least 30 s, and `awake_secs` (600 s) otherwise (§136.1).
pub(super) fn approval_wait_remaining(
    real_elapsed_ms: u64,
    awake_elapsed_ms: u64,
    after_sleep_secs: f64,
    awake_secs: f64,
) -> Option<f64> {
    let slept = real_elapsed_ms.saturating_sub(awake_elapsed_ms) >= secs_to_ms(APPROVAL_SLEEP_GAP_SECS);
    let limit_ms = secs_to_ms(if slept { after_sleep_secs } else { awake_secs });
    if real_elapsed_ms >= limit_ms {
        None
    } else {
        Some(limit_ms.saturating_sub(real_elapsed_ms) as f64 / 1000.0)
    }
}

type BundledCodeVerifier = dyn Fn(&Path) -> bool + Send + Sync;

pub struct Hooks {
    /// (state code 0-5, detail).
    pub state: Box<dyn Fn(i32, &str) + Send + Sync>,
    /// 0 = manual stop, 1 = auth failure, 2 = attempts exhausted.
    pub terminal: Box<dyn Fn(i32) + Send + Sync>,
    pub network_available: Box<dyn Fn() -> bool + Send + Sync>,
    /// The physical network now, (router, interface), given the router in
    /// use ("" for none): crate::physical_path's rule on configd's facts.
    pub physical_network: Box<dyn Fn(&str) -> Option<(String, String)> + Send + Sync>,
    /// The local network's DNS servers for an interface (configd).
    pub local_dns: Box<dyn Fn(&str) -> Vec<String> + Send + Sync>,
    /// macOS's root certificates as a PEM path (Security), or None.
    pub system_roots: Box<dyn Fn() -> Option<String> + Send + Sync>,
    /// Strict code signature check against the running service's certificate.
    pub verify_bundled_code: Box<BundledCodeVerifier>,
    /// A stop() asked to be told: openconnect is gone, routes and pf restored.
    pub stopped: Box<dyn Fn() + Send + Sync>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Terminal {
    StoppedManual = 0,
    AuthFailure = 1,
    AttemptsExhausted = 2,
    ComponentMissing = 3,
    /// The gateway took the password and waited for the phone, then the
    /// confirmation failed quickly twice in a row (§43): declined on the
    /// phone, or the phone could not reach its service.
    ApprovalDeclined = 4,
    /// The gateway actively ended the tunnel repeatedly without it staying up
    /// (e.g. second device on the same account or admin disconnect, §136.4).
    ServerDisconnected = 5,
    /// The gateway explicitly refused the username/password (immediate
    /// "Login failed." or repeated password form, §136.3). Distinct from
    /// AuthFailure (group/SSO/challenge/other stops) so only real credential
    /// refusals pause subsequent automatic and on-demand logins.
    CredentialsRejected = 6,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Credential {
    Password,
    Cookie,
}

const LOGIN_NO_TUNNEL: &str = "连接在隧道建立前中断";
const LOGIN_UNREACHABLE: &str = "无法到达 VPN 网关";
const LOGIN_REFUSED: &str = "VPN 网关拒绝连接";
const LOGIN_TIMEOUT: &str = "连接 VPN 网关超时";
const LOGIN_COMPONENT_UNTRUSTED: &str = "内置连接组件缺失或不可信，请重新安装后台服务";
use crate::route_health::CAPTIVE_PORTAL_NOTICE;

/// The gateway probe failed and the router's ARP entry is unresolved: the
/// login never left this Mac, so no phone confirmation can come (§116).
const LOGIN_NO_ROUTER: &str = "这台 Mac 找不到路由器，登录发不出去；网络恢复后自动继续，久了可关开一次 Wi-Fi";
const LOGIN_BAD_GROUP: &str = "网关没有这个登录组（Group），请在账号设置里清空或修改 Group";
const LOGIN_CLIENT_CERT_REQUIRED: &str = "VPN 网关需要客户端证书，请在设置的「账号」页选择证书";
const LOGIN_CLIENT_CERT_FAILED: &str = "网关拒绝了客户端证书，请检查证书是否已过期或联系管理员更新";
const LOGIN_NEED_GROUP: &str = "网关有多个登录组，请在设置的「账号」页填写 Group";
const LOGIN_EXTRA_INPUT: &str = "网关要求额外验证输入，AlwaysConnect 暂不支持";
/// Ways to sign in that need more than the user's answers (§126.4). Each
/// attempt would end the same way, so the login stops and says why.
const LOGIN_SSO: &str = "网关要求在浏览器里完成单点登录（SAML），AlwaysConnect 暂不支持";
const LOGIN_POSTURE: &str = "网关要求先检查这台 Mac 的安全状态（HostScan），AlwaysConnect 暂不支持";
const LOGIN_SECOND_CERT: &str = "网关要求两张客户端证书，AlwaysConnect 暂不支持";
const LOGIN_NEW_PASSWORD: &str = "网关要求先修改密码。改好后在设置的「账号」页更新密码，再重新连接";
const LOGIN_REJECTED_OR_EXTRA: &str = "登录未通过（可能是账号密码错误，或网关要求额外验证）";
/// The answer to the gateway's extra question was refused (§126): stop, the
/// next code needs the user anyway.
const LOGIN_CHALLENGE_REJECTED: &str = "二次验证没有通过，已停止登录。请重新连接再验证一次";
/// The code went out together with the password: the gateway does not say
/// which of the two it refused.
const LOGIN_PASSWORD_OR_CODE_REJECTED: &str = "密码或验证码没有通过，已停止登录。请核对密码后重新连接";
const LOGIN_CHALLENGE_TIMEOUT: &str = "没有及时输入验证码，已停止登录。请重新连接";
const LOGIN_CONFIG_TIMEOUT: &str = "登录已通过，但配置 Cisco 网络超时，正在保留会话重试";
const LOGIN_CONFIG_REPEATED: &str = "登录已通过，但连续配置 Cisco 网络失败（可能有其他 VPN 占用路由或网络不稳定），正在重试";
pub(crate) const LOGIN_SERVER_UNAVAILABLE: &str = "VPN 服务器暂时不可用，正在重试";
/// An engine whose hold on the network went to another connection (§171).
const LOGIN_SUPERSEDED: &str = "这次登录已经失效，请重新连接";
/// Time for the stop of a really replaced engine to arrive.
const SUPERSEDED_RECHECK_SECS: f64 = 2.0;

/// Whom to connect to after an attempt that never reached the tunnel, and
/// whether that is the gateway. With no gateway address known, connecting to
/// the router still makes the kernel ask for the router's address.
fn path_probe_target(gateway: Option<Ipv4Addr>, router: Option<Ipv4Addr>) -> Option<(Ipv4Addr, bool)> {
    gateway.map(|ip| (ip, true)).or(router.map(|ip| (ip, false)))
}

/// What an attempt that ended before the tunnel tells the user (§116, §138): a
/// lost router first, then a detected captive portal, then the transport error.
fn login_exit_detail(router_lost: bool, captive_portal: bool, transport: Option<&'static str>) -> &'static str {
    if router_lost { LOGIN_NO_ROUTER }
    else if captive_portal { CAPTIVE_PORTAL_NOTICE }
    else { transport.unwrap_or(LOGIN_NO_TUNNEL) }
}

pub(crate) fn login_failure_detail(detail: &str) -> Option<&'static str> {
    [
        LOGIN_NO_TUNNEL,
        LOGIN_UNREACHABLE,
        LOGIN_REFUSED,
        LOGIN_TIMEOUT,
        LOGIN_COMPONENT_UNTRUSTED,
        LOGIN_NO_ROUTER,
        CAPTIVE_PORTAL_NOTICE,
        LOGIN_BAD_GROUP,
        LOGIN_CLIENT_CERT_REQUIRED,
        LOGIN_CLIENT_CERT_FAILED,
        LOGIN_NEED_GROUP,
        LOGIN_EXTRA_INPUT,
        LOGIN_SSO,
        LOGIN_POSTURE,
        LOGIN_SECOND_CERT,
        LOGIN_NEW_PASSWORD,
        LOGIN_REJECTED_OR_EXTRA,
        LOGIN_CHALLENGE_REJECTED,
        LOGIN_PASSWORD_OR_CODE_REJECTED,
        LOGIN_CHALLENGE_TIMEOUT,
        LOGIN_CONFIG_TIMEOUT,
        LOGIN_CONFIG_REPEATED,
        LOGIN_SERVER_UNAVAILABLE,
        LOGIN_SUPERSEDED,
    ]
        .into_iter().find(|label| *label == detail)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Timer {
    ForceKill,
    ApprovalProbe,
    ApprovalTimeout,
    /// Real-time limit for an unanswered password (§136.1).
    ApprovalUnanswered,
    /// One-shot limit between CSTP negotiation and AC_HOOK connect (§136.2).
    ConnectHook,
    HandBack,
    /// Bounds a password attempt's open stdin and a pending question (§126).
    Challenge,
}

impl Timer {
    const COUNT: usize = 7;
}

enum Event {
    Start,
    Stop { keep_session: bool, notify: bool },
    Output { generation: u64, stdout: bool, bytes: Vec<u8>, read_at_ms: u64, read_at_awake_ms: u64 },
    Exited { generation: u64 },
    Fire { timer: Timer, token: u64 },
    StopKill { pid: i32, generation: u64 },
    /// The Mac woke from sleep: re-check real-time deadlines (§136.1).
    Woke,
    NetworkChanged,
    NetWatch { gateway_routes: bool },
    Datagram(crate::relay::DatagramFlow),
    DirectDomains(Vec<String>),
    DropProtection(bool),
    AllowNetworks(Vec<String>),
    /// DNS answers changed what should be routed directly (direct_gate).
    Converge,
    /// Work for this thread on behalf of another one (Engine::ask).
    Ask(Box<Errand>),
    /// A scheduled retry: spawn again unless a manual stop landed first
    /// or the user already asked for it (the epoch moved on).
    Respawn(u64),
    /// The user asked for the next attempt now (§30.9, 2026-11-24).
    RetryNow,
    #[cfg(test)]
    Barrier(mpsc::Sender<()>),
    Availability(bool),
    OfflineDeadline(u64),
    OfflineRecheck(u64),
    Release,
    Egress(crate::egress_control::EgressConfig),
    /// The same, already in force in the controller (a country the user allowed).
    EgressAllowed(crate::egress_control::EgressConfig),
    EgressGateLost(u64),
    /// The gateway probe over the physical interface (§81). `reachable` is
    /// None when no gateway address was known and only the router was asked.
    PathProbe { token: u64, reachable: Option<bool>, router_lost: bool, captive_portal: bool },
}

type Errand = dyn FnOnce(&Arc<Shared>, &mut Core) + Send;

// MARK: - Helpers (pure)

/// Masks webvpn=, webvpncontext= values, <password> content and what a login
/// request carries; each search resumes after the mask (the key stays in the
/// string).
pub fn redact(line: &str) -> String {
    redact::redact_single(line)
}

/// The CSTP CONNECT's `Cookie: webvpn=<value>`; never "<elided>".
pub fn capture_cookie(line: &str) -> Option<String> {
    let (_, rest) = line.split_once("Cookie: webvpn=")?;
    let value = rest.split(';').next().unwrap_or("").trim();
    (!value.is_empty() && value != "<elided>").then(|| value.to_string())
}

/// One shell word, for openconnect's --script command line.
pub fn shell_quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn is_ipv4(s: &str) -> bool {
    dns_forwarder::ipv4(s).is_some()
}

pub const BUNDLED_DIR: &str = "/Library/PrivilegedHelperTools/AlwaysConnect-openconnect";
const BUNDLED_OPENCONNECT: &str = "/Library/PrivilegedHelperTools/AlwaysConnect-openconnect/bin/openconnect";

/// Check ownership and mode of an executable and its ancestors. The
/// caller must also check its signature before executing it as root.
pub fn bundled_is_trusted(file: &str) -> bool {
    bundled_private_file(Path::new(file)) && is_executable(file)
}

fn private_file_under(path: &Path, root: &Path, expected_uid: u32, check_above_root: bool) -> bool {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() || !path.starts_with(root) {
        return false;
    }
    for (index, cursor) in path.ancestors().enumerate() {
        let Ok(meta) = std::fs::symlink_metadata(cursor) else { return false };
        let expected_type = if index == 0 { meta.is_file() } else { meta.is_dir() };
        if !expected_type || meta.uid() != expected_uid || meta.mode() & 0o022 != 0 {
            return false;
        }
        if !check_above_root && cursor == root {
            break;
        }
    }
    true
}

fn bundled_private_file(path: &Path) -> bool {
    private_file_under(path, Path::new(BUNDLED_DIR), 0, true)
}

fn verify_openconnect_bundle(verify: &BundledCodeVerifier) -> bool {
    if !bundled_is_trusted(BUNDLED_OPENCONNECT) || !verify(Path::new(BUNDLED_OPENCONNECT)) {
        return false;
    }
    // The packaged executable loads the files in this directory through
    // @loader_path. They execute in the same root process.
    let Ok(libraries) = std::fs::read_dir(Path::new(BUNDLED_DIR).join("lib")) else { return false };
    let mut libraries = libraries.peekable();
    libraries.peek().is_some() && libraries.all(|entry| {
        entry.is_ok_and(|entry| {
            let path = entry.path();
            bundled_private_file(&path) && verify(&path)
        })
    })
}

fn is_executable(path: &str) -> bool {
    std::ffi::CString::new(path).map(|c| unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0).unwrap_or(false)
        && Path::new(path).is_file()
}

fn dns_domains(value: &str) -> Vec<String> {
    value.split(',').filter(|domain| !domain.is_empty() && domain.len() <= 253
        && domain.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
        .take(64).map(str::to_owned).collect()
}

/// Egress protection runs only with drop protection (§66.8) and at least
/// one enabled group.
pub fn egress_active(config: &Config) -> bool {
    config.drop_protection && config.egress.as_ref().is_some_and(|e| e.active())
}

pub fn egress_socket(support: &Path) -> PathBuf {
    support.join("egress.sock")
}

#[cfg(test)]
fn route_state_path(support: &Path) -> PathBuf {
    support.join("route-state")
}

/// Non-blocking snapshot for read-only status XPC (§141, §144).
pub fn local_network_held_snapshot(support: &Path) -> bool {
    network_guard::shared().is_some_and(|g| g.is_holding_snapshot()) || crate::route_owner::held(support)
}

/// Authoritative locked check for Helper decisions (idle exit, proxy-only
/// start): waits for any in-flight `pfctl` load (§144).
pub fn local_network_held_locked(support: &Path) -> bool {
    // Direct host-route cleanup does not close the physical default path.
    // Keep that journal for diagnosis without stranding UI or idle shutdown.
    network_guard::shared().is_some_and(|g| g.is_holding_locked()) || crate::route_owner::held(support)
}

/// Restore routes, tunnel DNS and proxy redirect left by a wedged/killed
/// session WITHOUT releasing PF / NetworkGuard, so drop protection stays armed
/// across an abandoned-engine handover (DESIGN §156, R2-9A).
pub fn restore_routes_keeping_guard(support: &Path, boot: Option<&str>, test_active: bool, proxy_only_active: bool) {
    let result = crate::route_owner::restore_at_start(support, boot, test_active);
    if result != "none" {
        network_guard::log(&format!("route journal on handover: {result}"));
    }
    // A running proxy-only session owns this route and redirect now.
    if proxy_only_active { return; }
    crate::split_proxy::redirect::release_handover();
    let proxied = crate::route_owner::proxy::restore(&support.join(PROXY_ROUTES), boot, test_active);
    if proxied != "none" {
        network_guard::log(&format!("proxy route on handover: {proxied}"));
    }
}

/// Bounded retries when PF is already clear and only `route-ledger` remains
/// after the last App leaves (DESIGN §153.3, R2-11A).
pub const IDLE_LEDGER_RETRY_LIMIT: u32 = 3;

/// Decide one background-service idle-exit tick:
/// - `0`: wait (counters updated)
/// - `1`: exit cleanly (normal idle reached >= 2 ticks)
/// - `2`: retry `undoJournalAtStart` (PF clear, only route-ledger remains)
/// - `3`: exit keeping route-ledger on disk after `IDLE_LEDGER_RETRY_LIMIT` retries
pub fn idle_exit_step(
    session_idle: bool,
    pf_held: bool,
    ledger_held: bool,
    idle_checks: &mut u32,
    ledger_retries: &mut u32,
    allow_ledger_retry: bool,
) -> u32 {
    if !session_idle || pf_held {
        *idle_checks = 0;
        *ledger_retries = 0;
        return 0;
    }
    if !ledger_held {
        *ledger_retries = 0;
        *idle_checks = idle_checks.saturating_add(1);
        return if *idle_checks >= 2 { 1 } else { 0 };
    }
    *idle_checks = 0;
    if !allow_ledger_retry {
        return 0;
    }
    if *ledger_retries < IDLE_LEDGER_RETRY_LIMIT {
        *ledger_retries += 1;
        return 2;
    }
    3
}

/// Release with no engine running (§20.4, §25.2, §30.1): the gate, the
/// split's routes of the session that left the set, and — only when an
/// own session changed routes — the script's restore.
pub fn restore_without_engine(reason: &str, support: &Path, boot: Option<&str>, test_active: bool, proxy_only_active: bool) {
    if let Some(g) = network_guard::shared() {
        g.release(None, reason);
    }
    restore_routes_keeping_guard(support, boot, test_active, proxy_only_active);
}

fn state_code(s: SessionStatus) -> i32 {
    match s {
        SessionStatus::Disconnected => 0,
        SessionStatus::Connecting => 1,
        SessionStatus::Authenticating => 2,
        SessionStatus::AwaitingApproval => 3,
        SessionStatus::Connected => 4,
        SessionStatus::Reconnecting => 5,
    }
}

// MARK: - The engine

/// Read by the service between events (diagnostics, the panel).
#[derive(Serialize, Default, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Info {
    pub tunnel_if: Option<String>,
    pub gateway_ips: Vec<String>,
    pub physical_if: String,
    pub tunnel_dns: Vec<String>,
    pub episode_retries: u32,
    pub last_error: Option<String>,
    pub pf_error: Option<String>,
    pub last_terminal: Option<i32>,
    pub split_running: bool,
    pub split_hits: Vec<String>,
    pub split_addresses: usize,
    pub split_warning: Option<String>,
    #[serde(skip)]
    dns_source: std::sync::Weak<dns_forwarder::Inner>,
    #[serde(skip)]
    proxy_source: std::sync::Weak<crate::split_proxy::Routing>,
    #[serde(skip)]
    proxy_tun: crate::split_proxy::tunnel::StatusChecker,
    /// A tunnel that carries traffic now, and with it the openconnect process.
    #[serde(skip)]
    tunnel_ready: bool,
    #[serde(skip)]
    child_alive: bool,
    /// The certificate incident this verified tunnel came up after.
    #[serde(skip)]
    verified_incident: Option<u64>,
    #[serde(skip)]
    retry_allowed: bool,
    pub direct_networks: Vec<String>,
    pub tail: Vec<String>,
    /// The gateway's extra question waiting for the user (§126).
    pub challenge: Option<String>,
}


struct Child {
    pid: i32,
    generation: u64,
    alive: Arc<AtomicBool>,
}

pub(super) struct LiveChild {
    pub(super) pid: i32,
    pub(super) generation: u64,
    pub(super) alive: Arc<AtomicBool>,
    pub(super) has_tunnel: bool,
    pub(super) stop_signaled: bool,
    /// No thread could start to end this child if it ignores the signal (§169).
    pub(super) kill_unarmed: bool,
}

#[derive(Clone, PartialEq, Eq)]
struct TunnelLease { name: String, index: u32, generation: u64, confirmed_at: Instant }

/// The proxied range's route journal (§69), next to the physical route ledger.
pub const PROXY_ROUTES: &str = "proxy-routes";
const PROXY_START_ERROR: &str = "代理转发没能接通，走代理的网站暂时打不开（不会改走直连）；可重新连接再试";

const TUNNEL_RECONFIRM_ERROR: &str = "VPN 接口已变化，请重新连接；断线保护保持";
const SPLIT_CAPACITY_ERROR: &str = "近一小时访问的网站过多，分流暂时停用，全部走 VPN；约一小时内自动恢复，无需重新连接";
enum SplitSync { Complete, PendingAdditions, Blocked }
struct DirectRetry { until:Instant, delay:Duration }

/// What the network watcher looks at. Only a change of these, or a repair
/// that has come due, makes the engine touch routes or the firewall: our own
/// changes come back as events, and answering those with another try is how
/// a route that would not settle was written four times a second (§134.2).
#[derive(Clone, Debug, PartialEq, Eq)]
struct NetworkFacts {
    path: Option<(String, String)>,
    local_ip: Option<std::net::Ipv4Addr>,
    dns: Vec<String>,
    tunnel_present: bool,
}

/// The one place that says when unfinished work is tried again.
#[derive(Default)]
pub(crate) struct Repair { failures: u32, next: Option<Instant> }
impl Repair {
    /// 1, 2, 4 … 60 s after the n-th try in a row that left something open.
    pub(crate) fn pause(failures: u32) -> Duration {
        Duration::from_secs(1u64.checked_shl(failures.saturating_sub(1)).unwrap_or(60).clamp(1, 60))
    }
}

/// The one backoff for direct routes, host addresses and networks alike
/// (§80): a target that could not be installed waits 1 s, doubling to 30 s
/// per failed attempt. Without it the network family retried on every
/// routing event and fed its own failures back as events.
struct RetryBook<K>(HashMap<K, DirectRetry>);
impl<K> Default for RetryBook<K> { fn default() -> Self { Self(HashMap::new()) } }
impl<K> std::ops::Deref for RetryBook<K> { type Target = HashMap<K, DirectRetry>; fn deref(&self) -> &Self::Target { &self.0 } }
impl<K> std::ops::DerefMut for RetryBook<K> { fn deref_mut(&mut self) -> &mut Self::Target { &mut self.0 } }
impl<K: std::hash::Hash + Eq + Clone> RetryBook<K> {
    fn ready(&self, target: &K, now: Instant) -> bool { self.0.get(target).is_none_or(|retry| now >= retry.until) }
    /// Keep only `pending`; an attempted one waits twice as long as before.
    fn record(&mut self, pending: &HashSet<K>, attempted: &HashSet<K>, now: Instant) {
        if pending.is_empty() { self.clear(); return; }
        self.0.retain(|target, _| pending.contains(target));
        for target in pending {
            self.0.entry(target.clone()).and_modify(|retry| {
                if attempted.contains(target) {
                    retry.delay = retry.delay.saturating_mul(2).min(Duration::from_secs(30));
                    retry.until = now + retry.delay;
                }
            }).or_insert(DirectRetry { until: now + Duration::from_secs(1), delay: Duration::from_secs(1) });
        }
    }
    /// Release the allocation too, not just the entries.
    fn clear(&mut self) { self.0 = HashMap::new(); }
}
fn interface_index(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

// Presentation detail only. The connect hook still owns the connected state.
const TUNNEL_NEGOTIATED: &str = "tunnel negotiation accepted";
mod cstp_dns;

struct Core {
    reroute: Option<crate::reroute::Registration>,
    /// A retry is scheduled and no attempt is running.
    respawn_waiting: bool,
    /// Sleep-inclusive deadline for the scheduled respawn (§136.1).
    respawn_deadline_ms: Option<u64>,
    /// Bumped by RetryNow so the retired backoff timers do nothing.
    respawn_epoch: u64,
    config: Config,
    protected_sites: Option<Arc<crate::egress_gate::ProtectedSites>>,
    driver: SessionDriver,
    child: Option<Child>,
    generation: u64,
    stop_requested: bool,
    network: crate::offline::Gate,
    offline_recheck_epoch: u64,
    offline_recheck_step: u32,
    resume_after_exit: bool,
    hook_fired: bool,
    certificate_incident: u64,
    direct_certificate_error: Option<bool>,
    gate_lost: bool,
    saw_login_failed: bool,
    /// The gateway sent the password form again after credentials went out (§136.3).
    saw_password_reprompt: bool,
    saw_stdin_eof: bool,
    auth_error: Option<&'static str>,
    credential_sent_in_attempt: bool,
    transport_error: Option<&'static str>,
    fed: Credential,
    cookie_fallback_used: bool,
    /// One-shot override: run the next spawn with password while keeping the
    /// old `session.json` intact on disk until a fresh cookie is actually saved.
    force_password_once: bool,
    /// True while the current password attempt was initiated as a transient-503
    /// probe (so if login itself returns 503 we preserve the old session and
    /// enforce the 10-minute cooldown).
    transient_password_in_flight: bool,
    /// True if `capture_cookie` saved a fresh cookie during the current attempt.
    captured_cookie_in_attempt: bool,
    /// Timestamp of the last transient-503 password probe whose login endpoint
    /// itself returned a transient error (enforces 10-minute cooldown).
    transient_password_attempted_at: Option<Instant>,
    /// Classification of the gateway's answer on this attempt (§125.1, §151).
    gateway_reply: hand_back::GatewayReply,
    /// Optional Retry-After delay (seconds, already capped) observed in this attempt (§151).
    gateway_retry_after: Option<f64>,
    /// First of the attempts on the saved session that got no answer.
    silent_since: Option<Instant>,
    /// Consecutive transient gateway-error window & count on the saved session (§151).
    transient_since: Option<Instant>,
    transient_attempts: u32,
    /// Shared flag set while the App waits for the user to allow the client
    /// certificate's private key in the macOS keychain (DESIGN.md §137, F-16).
    key_permission_waiting: Arc<AtomicBool>,
    /// The local network was given back while this child was signing in.
    gave_back_in_login: bool,
    attempts: u32,
    tokens: [u64; Timer::COUNT],
    /// The password attempt's stdin and the gateway's extra question (§126).
    challenge: challenge::State,
    manual_flag_installed: bool,
    out_buffer: Vec<u8>,
    err_buffer: Vec<u8>,
    out_redactor: redact::StreamRedactor,
    err_redactor: redact::StreamRedactor,
    tail: Vec<String>,
    /// The last transport event logged, to keep a retry loop quiet (§114).
    transport_logged: Option<(String, Instant)>,
    credential_sent_at_ms: Option<u64>,
    credential_sent_awake_ms: Option<u64>,
    approval_probe_deadline_ms: Option<u64>,
    approval_unanswered_armed: bool,
    approval_unanswered_expired: bool,
    connect_hook_deadline_ms: Option<u64>,
    connect_hook_timed_out: bool,
    connect_hook_timeouts: u32,
    /// When the current tunnel entered Connected (sleep-inclusive ms, §136.4).
    tunnel_connected_at_ms: Option<u64>,
    /// OpenConnect printed a server-initiated disconnect line in this attempt.
    server_disconnected: bool,
    server_disconnect_reason: Option<String>,
    /// Short-lived tunnels ended by the gateway in a row (§136.4).
    consecutive_server_disconnects: u32,
    last_credential_wait: f64,
    unanswered_since_ms: Option<u64>,
    expired_approvals: usize,
    /// This password attempt was held for the phone (the gateway took
    /// the password: it was right).
    approval_waited: bool,
    /// Quick confirmation failures in a row (§43).
    declined_approvals: usize,
    in_drop_episode: bool,
    episode_retries: u32,
    last_terminal: Option<Terminal>,
    last_error: Option<String>,
    pf_error: Option<String>,
    pf_needs_load: bool,
    forwarder: Option<Forwarder>,
    /// Proxied sites (§69) while the split runs with proxy rules.
    proxy: Option<crate::split_proxy::RedirectSession>,
    physical_gateway: Option<String>,
    physical_local_ip: Option<std::net::Ipv4Addr>,
    addr_refresh_budget: crate::route_owner::local_addr::RouteRefreshBudget,
    stale_route_failures: u8,
    #[cfg(test)]
    pub(super) reroute_log: Arc<Mutex<Vec<&'static str>>>,
    local_dns: Vec<String>,
    routed_networks: HashSet<String>,
    network_routes_error: Option<String>,
    routes_need_repoint: bool,
    last_route_audit: Instant,
    last_pf_audit: Instant,
    route_audit_pending: bool,
    split_addresses: HashSet<String>,
    /// The gate's revision the last sync worked from.
    split_revision: u64,
    network_facts: Option<NetworkFacts>,
    repair: Repair,
    last_pf: Option<(String, Vec<String>)>,
    last_allow_direct_egress: bool,
    tunnel_dns: Vec<String>,
    tunnel_dns_domains: Vec<String>,
    cstp_dns: cstp_dns::CstpDns,
    datagram: Option<crate::relay::DatagramFlow>,
    datagram_started: bool,
    tunnel_if: Option<String>,
    tunnel_lease: Option<TunnelLease>,
    split_needs_sync: bool,
    proxy_routes_ready: bool,
    direct_retries: RetryBook<Ipv4Addr>,
    direct_retry_warning: Option<String>,
    network_retries: RetryBook<String>,
    /// Direct-route problems (host routes of the split), apart from
    /// firewall problems in `pf_error` (§80): a route conflict must not
    /// read as an unconfirmed firewall in the panel or the network check.
    route_error: Option<String>,
    /// Attempts in a row that ended before the connect hook (§81).
    unhooked_attempts: u32,
    /// The previous start found the network hold given away (§171).
    superseded_once: bool,
    path_probe: Option<u64>,
    last_probe_reachable: Option<bool>,
    /// Probes in a row the gateway did not answer through this router, and
    /// the router given up for it while a session looks for a way (§135.1).
    dead_probes: u8,
    dead_router: Option<String>,
    /// The last gateway probe failed with the router's ARP entry unresolved
    /// (§116); cleared by a reachable probe or the connect hook.
    router_lost: bool,
    /// Captive portal sign-in page intercepted a card-bound probe (§138, F-22).
    captive_portal: bool,
    last_path_check: Option<Instant>,
    last_path_sweep: Option<Instant>,
    tunnel_retrying: bool,
    script_tun: bool,
    gateway_lan_excludes: Vec<String>,
    watching: bool,
    /// Writing to this ends the network watcher's thread.
    watch_stop: Option<std::os::fd::OwnedFd>,
    pending_stop_notices: usize,
    finished: bool,
    released: bool,
}

pub struct Shared {
    core: OrderedMutex<Core>,
    hooks: Hooks,
    guard: Arc<Guard>,
    routes: DirectRoutes,
    /// The proxied range's loopback route (§69), in its own journal: never
    /// repointed with the physical network or reconciled with the list.
    proxy_routes: DirectRoutes,
    holder: String,
    inbox: inbox::Inbox,
    timers: timer::TimerScheduler,
    /// Where DNS answers meet the direct routes, without this thread.
    gate: direct_gate::DirectGate,
    /// The running child, for stop/kill_child from another thread (§141).
    child_pid: OrderedMutex<Option<LiveChild>>,
    /// Set atomically by Engine::stop so an in-flight network refresh aborts
    /// before touching routes or PF again (§141).
    stopping: AtomicBool,
    /// Set by Engine::kill_child when stop was already requested (forced timeout
    /// fallback): any late finish_manual_stop only cleans up in-process handles
    /// and never touches shared routes, PF, reroute, or manual-disconnect.
    abandoned: AtomicBool,
    /// Latest requested drop-protection toggle so rapid off->on / on->off->on
    /// sequences skip stale intermediate events (§144.4).
    drop_protection_epoch: AtomicU64,
    drop_protection_desired: AtomicBool,
    manual_flag_path: PathBuf,
    timer_seq: AtomicU64,
    /// The last state and detail handed to the service: an unchanged one is
    /// not handed again (§80; a stuck retry once wrote ~5 lines a second).
    last_report: OrderedMutex<Option<(i32, String, bool)>>,
    /// What the service reads, published before every callback: the
    /// callbacks may read it, and must never wait for the core.
    info: OrderedMutex<Info>,
    /// The gate's controller while egress protection runs (§66.5), outside
    /// the core so status and set-up probes never wait for it.
    egress: OrderedMutex<Option<crate::egress_control::Controller>>,
    egress_probe: Mutex<Option<crate::egress_control::ProbeHook>>,
    key_permission_waiting: Arc<AtomicBool>,
    #[cfg(test)]
    clock: Mutex<Option<Arc<dyn Fn() -> u64 + Send + Sync>>>,
    #[cfg(test)]
    awake_clock: Mutex<Option<Arc<dyn Fn() -> u64 + Send + Sync>>>,
    #[cfg(test)]
    local_ip_hook: Mutex<Option<Arc<dyn Fn(&str) -> Option<std::net::Ipv4Addr> + Send + Sync>>>,
    /// The caller of a stop held up right after the signal (§181).
    #[cfg(test)]
    after_stop_signal: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

pub struct Engine {
    shared: Arc<Shared>,
}

impl Engine {
    pub fn new(config: Config, hooks: Hooks, guard: Arc<Guard>) -> Engine {
        let support = PathBuf::from(&config.support_dir);
        let routes = DirectRoutes::new(support.join(crate::route_owner::LEDGER), config.boot_session.clone(), config.no_routes);
        let proxy_routes = DirectRoutes::new(support.join(PROXY_ROUTES), config.boot_session.clone(), config.no_routes);
        let holder = guard.new_own_holder();
        guard.own_engine_started(&holder);
        let seed = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(1);
        let protected_sites = egress_active(&config)
            .then(|| Arc::new(config.egress.as_ref().expect("active").protected_sites()));
        let key_permission_waiting = Arc::new(AtomicBool::new(false));
        let drop_protection_initial = config.drop_protection;
        let shared = Arc::new(Shared {
            core: OrderedMutex::new(LockRank::OcEngineCore, Core {
                respawn_waiting: false,
                respawn_deadline_ms: None,
                respawn_epoch: 0,
                driver: SessionDriver::new(seed),
                config,
                protected_sites,
                child: None,
                generation: 0,
                stop_requested: false,
                network: crate::offline::Gate::default(),
                offline_recheck_epoch: 0,
                offline_recheck_step: 0,
                resume_after_exit: false,
                hook_fired: false,
                certificate_incident: 0,
                direct_certificate_error: None,
                gate_lost: false,
                saw_login_failed: false,
                saw_password_reprompt: false,
                saw_stdin_eof: false,
                auth_error: None,
                credential_sent_in_attempt: false,
                transport_error: None,
                fed: Credential::Password,
                cookie_fallback_used: false,
                force_password_once: false,
                transient_password_in_flight: false,
                captured_cookie_in_attempt: false,
                transient_password_attempted_at: None,
                gateway_reply: hand_back::GatewayReply::None,
                gateway_retry_after: None,
                silent_since: None,
                transient_since: None,
                transient_attempts: 0,
                key_permission_waiting: Arc::clone(&key_permission_waiting),
                gave_back_in_login: false,
                attempts: 0,
                tokens: [0; Timer::COUNT],
                challenge: Default::default(),
                manual_flag_installed: false,
                out_buffer: Vec::new(),
                err_buffer: Vec::new(),
                out_redactor: redact::StreamRedactor::default(),
                err_redactor: redact::StreamRedactor::default(),
                tail: Vec::new(),
                transport_logged: None,
                credential_sent_at_ms: None,
                credential_sent_awake_ms: None,
                approval_probe_deadline_ms: None,
                approval_unanswered_armed: false,
                approval_unanswered_expired: false,
                connect_hook_deadline_ms: None,
                connect_hook_timed_out: false,
                connect_hook_timeouts: 0,
                tunnel_connected_at_ms: None,
                server_disconnected: false,
                server_disconnect_reason: None,
                consecutive_server_disconnects: 0,
                last_credential_wait: 0.0,
                unanswered_since_ms: None,
                expired_approvals: 0,
                approval_waited: false,
                declined_approvals: 0,
                in_drop_episode: false,
                episode_retries: 0,
                last_terminal: None,
                last_error: None,
                pf_error: None,
                pf_needs_load: false,
                forwarder: None,
                reroute: None,
                proxy: None,
                physical_gateway: None,
                physical_local_ip: None,
                addr_refresh_budget: crate::route_owner::local_addr::RouteRefreshBudget::default(),
                stale_route_failures: 0,
                #[cfg(test)]
                reroute_log: Arc::new(Mutex::new(Vec::new())),
                local_dns: Vec::new(),
                routed_networks: HashSet::new(),
                network_routes_error: None,
                routes_need_repoint: false,
                last_route_audit: Instant::now(),
                last_pf_audit: Instant::now(),
                route_audit_pending: true,
                split_revision: 0,
                network_facts: None,
                repair: Repair::default(),
                split_addresses: HashSet::new(),
                last_pf: None,
                last_allow_direct_egress: false,
                tunnel_dns: Vec::new(),
                tunnel_dns_domains: Vec::new(),
                cstp_dns: Default::default(),
                datagram: None,
                datagram_started: false,
                tunnel_if: None,
                tunnel_lease: None,
                split_needs_sync: false,
                proxy_routes_ready: false,
                direct_retries: RetryBook::default(),
                direct_retry_warning: None,
                network_retries: RetryBook::default(),
                route_error: None,
                unhooked_attempts: 0,
                superseded_once: false,
                path_probe: None,
                last_probe_reachable: None,
                dead_probes: 0,
                dead_router: None,
                router_lost: false,
                captive_portal: false,
                last_path_check: None,
                last_path_sweep: None,
                tunnel_retrying: false,
                script_tun: false,
                gateway_lan_excludes: Vec::new(),
                watching: false,
                watch_stop: None,
                pending_stop_notices: 0,
                finished: false,
                released: false,
            }),
            hooks,
            guard,
            routes,
            proxy_routes,
            holder,
            inbox: inbox::Inbox::default(),
            timers: timer::TimerScheduler::default(),
            gate: direct_gate::DirectGate::default(),
            child_pid: OrderedMutex::new(LockRank::OcEngineChildPid, None),
            stopping: AtomicBool::new(false),
            abandoned: AtomicBool::new(false),
            drop_protection_epoch: AtomicU64::new(0),
            drop_protection_desired: AtomicBool::new(drop_protection_initial),
            manual_flag_path: support.join("manual-disconnect"),
            timer_seq: AtomicU64::new(0),
            last_report: OrderedMutex::new(LockRank::OcEngineLastReport, None),
            info: OrderedMutex::new(LockRank::OcEngineInfo, Info::default()),
            egress: OrderedMutex::new(LockRank::OcEngineEgress, None),
            egress_probe: Mutex::new(None),
            key_permission_waiting,
            #[cfg(test)]
            clock: Mutex::new(None),
            #[cfg(test)]
            awake_clock: Mutex::new(None),
            #[cfg(test)]
            local_ip_hook: Mutex::new(None),
            #[cfg(test)]
            after_stop_signal: Mutex::new(None),
        });
        let s = Arc::clone(&shared);
        std::thread::Builder::new()
            .name("ac-engine".into())
            .stack_size(512 * 1024)
            .spawn(move || s.run())
            .expect("engine thread");
        Engine { shared }
    }

    fn send(&self, e: Event) {
        self.shared.send(e);
    }

    pub fn holder(&self) -> String {
        self.shared.holder.clone()
    }
    pub fn start(&self) {
        self.send(Event::Start);
    }
    /// `notify`: call the `stopped` hook once openconnect is gone and
    /// routes and pf are restored. `keep_session`: SIGHUP (no log-off).
    pub fn stop(&self, keep_session: bool, notify: bool) {
        self.shared.stopping.store(true, Ordering::SeqCst);
        self.shared.gate.stop();
        self.shared.install_manual_flag_file();
        // Queued before the signal: what openconnect says and does because of
        // it then always finds the stop already taken, never a refused login
        // or a drop (§181). Queueing does not wait for the engine, so an
        // in-flight network transition still delays neither openconnect's
        // logout nor its force-kill (§141).
        self.send(Event::Stop { keep_session, notify });
        self.shared.signal_child_stop(keep_session);
        #[cfg(test)]
        if let Some(pause) = self.shared.after_stop_signal.lock().unwrap().clone() { pause(); }
    }

    /// Runs `work` on the engine thread, after what was asked of it before, and waits
    /// for the result. None when the engine did not get to it in time; then
    /// it never runs. Nothing else outside the engine thread sees its state:
    /// reads are served from `info` (§134.3).
    fn ask<T: Send + 'static>(&self, work: impl FnOnce(&Arc<Shared>, &mut Core) -> T + Send + 'static) -> Option<T> {
        const PATIENCE: Duration = Duration::from_millis(2500);
        let (reply, answer) = mpsc::channel();
        let taken = Arc::new(AtomicBool::new(false));
        let ours = taken.clone();
        self.send(Event::Ask(Box::new(move |shared, core| {
            if !ours.swap(true, Ordering::SeqCst) { let _ = reply.send(work(shared, core)); }
        })));
        match answer.recv_timeout(PATIENCE) {
            Ok(result) => Some(result),
            Err(_) if !taken.swap(true, Ordering::SeqCst) => None,
            // It has begun: the caller hears what really came of it.
            Err(_) => answer.recv().ok(),
        }
    }
    pub fn network_changed(&self) { self.send(Event::NetworkChanged); }
    /// The Mac woke from sleep: re-check login deadlines against real time (§136.1).
    pub fn system_woke(&self) { self.send(Event::Woke); }

    #[cfg(test)]
    pub(super) fn set_test_clock(&self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) {
        *self.shared.clock.lock().unwrap() = Some(clock);
    }

    #[cfg(test)]
    pub(super) fn set_test_awake_clock(&self, clock: Arc<dyn Fn() -> u64 + Send + Sync>) {
        *self.shared.awake_clock.lock().unwrap() = Some(clock);
    }

    /// A stop's caller loses the CPU right after the signal, until the engine
    /// is dealing with openconnect's exit (§181).
    #[cfg(test)]
    pub(super) fn hold_stops_until_the_exit_is_handled(&self) {
        let shared = Arc::downgrade(&self.shared);
        *self.shared.after_stop_signal.lock().unwrap() = Some(Arc::new(move || {
            let Some(shared) = shared.upgrade() else { return };
            let deadline = Instant::now() + Duration::from_secs(3);
            while Instant::now() < deadline && shared.child_pid.lock().unwrap().is_some() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }));
    }

    /// The platform's HTTPS-through-the-tunnel probe (§66.4).
    pub fn set_egress_probe(&self, hook: crate::egress_control::ProbeHook) {
        *self.shared.egress_probe.lock().expect("probe") = Some(hook);
    }
    /// New groups/methods; on/off takes effect at the next connect.
    pub fn update_egress(&self, cfg: crate::egress_control::EgressConfig) {
        self.send(Event::Egress(cfg));
    }
    /// Send the next login attempt now instead of waiting out the backoff,
    /// e.g. after an expired phone approval. Only between attempts: never a
    /// second login next to a running one. True when it was taken.
    pub fn retry_now(&self) -> bool {
        let allowed = self.info().retry_allowed;
        if allowed {
            self.send(Event::RetryNow);
        }
        allowed
    }

    pub fn recheck_egress(&self, group: u32) -> bool {
        let info = self.info();
        if !info.tunnel_ready || !info.child_alive { return false; }
        let job = self.shared.egress.lock().expect("egress").as_ref().and_then(|ctl| ctl.recheck_job(group));
        job.is_some_and(|run| run())
    }

    /// The user allowed a wrong exit country for a rule; returns the
    /// rule's new countries.
    pub fn allow_egress_country(&self, expected: &crate::egress_control::EgressConfig, group: u32, started: f64,
                                country: &str, evidence: &crate::egress_control::Observation) -> Option<Vec<String>> {
        let info = self.info();
        if !info.tunnel_ready || !info.child_alive { return None; }
        // The controller checks `expected` against the rules in force; the
        // engine follows with them like with any other change of rules.
        let cfg = self.shared.egress.lock().ok()?.as_ref()?.allow_country(expected, group, started, country, evidence)?;
        let countries = cfg.group(group)?.expect.clone();
        self.send(Event::EgressAllowed(cfg));
        Some(countries)
    }

    /// JSON status for the App; `{"running":false}` when not in use.
    pub fn egress_status(&self) -> String {
        let ctl = self.shared.egress.lock().expect("egress");
        ctl.as_ref().map(|c| c.status_json()).unwrap_or_else(|| "{\"running\":false}".into())
    }
    pub fn note_datagram(&self, flow: crate::relay::DatagramFlow) { self.send(Event::Datagram(flow)); }

    pub fn update_direct_domains(&self, d: Vec<String>) {
        self.send(Event::DirectDomains(d));
    }
    pub fn update_drop_protection(&self, on: bool) {
        self.shared.drop_protection_desired.store(on, Ordering::SeqCst);
        self.shared.drop_protection_epoch.fetch_add(1, Ordering::SeqCst);
        self.send(Event::DropProtection(on));
    }
    pub fn update_allow_networks(&self, n: Vec<String>) {
        self.send(Event::AllowNetworks(n));
    }

    /// Daemon shutdown: the child must not outlive the daemon. SIGHUP (no
    /// log-off, the saved cookie still works), SIGKILL after 2 s.
    pub fn kill_child(&self) {
        if self.shared.stopping.load(Ordering::SeqCst) {
            self.shared.abandoned.store(true, Ordering::SeqCst);
        }
        let Some((pid, alive)) = self.shared.child_pid.lock().unwrap().as_ref().map(|c| (c.pid, Arc::clone(&c.alive))) else { return };
        if !alive.load(Ordering::SeqCst) {
            return;
        }
        unsafe { libc::kill(pid, libc::SIGHUP) };
        for _ in 0..20 {
            if !alive.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        if alive.load(Ordering::SeqCst) {
            Self::kill_child_group(pid);
        }
    }

    /// True once `kill_child()` marked a stopping engine as abandoned so its
    /// late `finish_manual_stop` skips route/DNS cleanup (DESIGN §156, R2-9A).
    pub fn was_abandoned(&self) -> bool {
        self.shared.abandoned.load(Ordering::SeqCst)
    }

    pub(super) fn should_kill_process_group(pid: i32) -> bool {
        pid > 1
    }

    pub(super) fn kill_child_group(pid: i32) {
        if Self::should_kill_process_group(pid) {
            unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }

    pub fn reject_gateway_certificate(&self) -> bool {
        self.record_gateway_rejection(0)
    }

    pub fn record_gateway_rejection(&self, incident: u64) -> bool {
        self.ask(move |shared, c| shared.reject_certificate(c, incident, false)).unwrap_or(false)
    }

    pub fn verified_tunnel(&self, incident: u64) -> bool {
        self.info().verified_incident == Some(incident) && !self.shared.guard.was_superseded_locked(&self.shared.holder)
    }

    pub fn set_key_permission_waiting(&self, waiting: bool) {
        self.shared.key_permission_waiting.store(waiting, Ordering::SeqCst);
    }

    pub fn info(&self) -> Info {
        self.shared.info.lock().unwrap().clone()
    }

    /// The user's answer to the gateway's extra question (§126). True
    /// when it went to the waiting login.
    pub fn answer_challenge(&self, code: &str) -> bool {
        let code = Secret(code.to_owned());
        self.ask(move |shared, c| shared.answer_challenge(c, &code.0)).unwrap_or(false)
    }
}

/// The user's answer on its way to the engine thread, wiped once used.
struct Secret(String);
impl Drop for Secret {
    fn drop(&mut self) {
        for byte in unsafe { self.0.as_bytes_mut() } { unsafe { std::ptr::write_volatile(byte, 0) }; }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // The engine thread finishes what it was doing (a stop in
        // progress above all) and ends once the session is over.
        self.send(Event::Release);
    }
}

#[cfg(test)]
pub(crate) fn fuzz_gateway_reply(xml: &str, line: &str) {
    let mut login = Vec::new();
    let _ = challenge::read_form(xml, false, &mut login);
    let _ = challenge::read_form(xml, true, &mut login);
    let _ = challenge::tag_text(xml, "message");
    let _ = challenge::tag_text(xml, "error");
    let masked = challenge::mask_request(line);
    assert!(masked.len() <= line.len().saturating_add(64));
    let _ = cstp_dns::is_retry_wait(line);
    let _ = cstp_dns::transport_event(line);
    let _ = cstp_dns::server_disconnect(line);
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod login_resilience_tests;
#[cfg(test)]
mod recovery_tests;
#[cfg(test)]
mod storm_tests;
#[cfg(test)]
mod egress_tests;
#[cfg(test)]
mod state_matrix_tests;
#[cfg(test)]
mod state_matrix_rest_tests;
#[cfg(test)]
mod transient_gateway_tests;
#[cfg(test)]
mod local_ip_tests;
#[cfg(test)]
mod r2_core_tests;
