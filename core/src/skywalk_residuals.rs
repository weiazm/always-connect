//! Pre-protection Skywalk user-space flow detector (DESIGN §163).
//!
//! Before AlwaysConnect first touches its pf anchor (`com.apple/300.AlwaysConnect`)
//! after a macOS reboot, `net.filter_state` has no `pf` flag, so macOS allows
//! processes (both system daemons and user apps such as browsers using HTTP/3
//! QUIC) to open user-space Skywalk flowswitch channels (`Port > 1`) that
//! bypass `ip_output()` and `pf_test(PF_OUT)` as well as VPN `utun` tunnels.
//!
//! Once AlwaysConnect touches the anchor, `net.filter_state` flips to include
//! `pf` until reboot and all *new* flows use the kernel BSD stack (`Port = 1`).
//! Already-open user-space flows cannot be revoked non-destructively on release
//! macOS, so per maintainer decision (2026-12-31, "不加开机任务，只提醒") this module:
//!   1. Records `net.filter_state` *before* the Helper's first anchor touch.
//!   2. Runs `/usr/sbin/skywalkctl flow -n` ONLY at explicit on-demand moments
//!      (never on a background polling timer):
//!        - right after Helper startup finishes touching the anchor,
//!        - when blocking starts or the VPN tunnel connects (plus one 15 s
//!          confirmation check before posting a once-per-boot notification),
//!        - when the user opens the panel (re-checking every 5 s while visible
//!          ONLY if user apps have residuals) or runs checkup / CLI status.
//!   3. Parses macOS 15 / 26 / 27 output formats in Rust, uses in-memory PID ->
//!      responsible PID -> executable path lookup to distinguish user apps from
//!      system daemons and obtain accurate app display names (never retaining
//!      PIDs, IPs, or ports in state or logs), and treats any unparseable
//!      physical-NIC row or command failure as `Unknown` (never as `Clear`).
//!   4. Keeps panel and notifications completely quiet for system-only flows,
//!      `Checking`, and `Unknown` (surfacing those only in Checkup, `status
//!      --json`, and redacted diagnostics); panel & notifications fire ONLY
//!      when a user-quittable app has residual pre-protection flows.

use crate::network_check::{read_command, Item, Output};
use serde::Serialize;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const SKYWALKCTL: &str = "/usr/sbin/skywalkctl";
const READ_TIMEOUT: Duration = Duration::from_millis(1500);

fn is_zero(v: &usize) -> bool {
    *v == 0
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterState {
    /// `net.filter_state` had no `pf` token before first anchor touch.
    Empty,
    /// `net.filter_state` already contained `pf` before first anchor touch.
    PfPresent,
    /// `sysctl` unavailable, unreadable, or not yet checked.
    #[default]
    Unknown,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidualStatus {
    /// Startup check has not completed yet — never misreported as `Clear`.
    #[default]
    Checking,
    /// Confirmed zero live user-space flows on physical NICs and zero
    /// unparseable physical-NIC rows.
    Clear,
    /// One or more live user-space flows remain on physical NICs.
    Detected,
    /// Could not verify (`skywalkctl` missing/failed/unrecognized header or
    /// unparseable physical-NIC rows with no user apps detected).
    Unknown,
}

/// Sanitized snapshot safe for XPC status, UI, and diagnostic exports:
/// contains ONLY app/process names and counts, NEVER IP addresses, ports, or PIDs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub status: ResidualStatus,
    pub filter_state_before: FilterState,
    pub user_apps: Vec<String>,
    pub user_display_apps: Vec<String>,
    pub user_flow_count: usize,
    pub system_processes: Vec<String>,
    pub system_flow_count: usize,
    #[serde(skip_serializing_if = "is_zero")]
    pub unparsed_physical_rows: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub boot_session: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub panel_notice: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice_protection: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice_vpn_and_protection: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notice_vpn_only: Option<String>,
}

impl Default for Snapshot {
    fn default() -> Self {
        Self {
            status: ResidualStatus::Checking,
            filter_state_before: FilterState::Unknown,
            user_apps: Vec::new(),
            user_display_apps: Vec::new(),
            user_flow_count: 0,
            system_processes: Vec::new(),
            system_flow_count: 0,
            unparsed_physical_rows: 0,
            boot_session: String::new(),
            panel_notice: None,
            notice_protection: None,
            notice_vpn_and_protection: None,
            notice_vpn_only: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseOutcome {
    Parsed {
        user_apps: Vec<String>,
        user_display_apps: Vec<String>,
        user_flow_count: usize,
        system_processes: Vec<String>,
        system_flow_count: usize,
        unparsed_physical_rows: usize,
    },
    Unrecognized(&'static str),
}

struct State {
    recorded_before_touch: bool,
    filter_state_before: FilterState,
    checked_once: bool,
    snapshot: Snapshot,
}

impl Default for State {
    fn default() -> Self {
        Self {
            recorded_before_touch: false,
            filter_state_before: FilterState::Unknown,
            checked_once: false,
            snapshot: Snapshot::default(),
        }
    }
}

fn store() -> &'static Mutex<State> {
    static STORE: OnceLock<Mutex<State>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(State::default()))
}

static REFRESH_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// Parse raw `net.filter_state` sysctl text.
pub fn parse_filter_state(raw: Option<&str>) -> FilterState {
    let Some(text) = raw else {
        return FilterState::Unknown;
    };
    let has_pf = text
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|tok| tok.eq_ignore_ascii_case("pf"));
    if has_pf {
        FilterState::PfPresent
    } else {
        FilterState::Empty
    }
}

#[cfg(target_os = "macos")]
fn read_sysctl_filter_state() -> Option<String> {
    use std::ffi::CStr;
    let name = CStr::from_bytes_with_nul(b"net.filter_state\0").ok()?;
    let mut len: libc::size_t = 0;
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len > 1024 {
        return None;
    }
    let mut buf = vec![0u8; len.max(1)];
    let mut out_len = buf.len();
    let rc2 = unsafe {
        libc::sysctlbyname(
            name.as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut out_len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc2 != 0 {
        return None;
    }
    let slice = &buf[..out_len.min(buf.len())];
    let trimmed = slice.split(|&b| b == 0).next().unwrap_or(slice);
    std::str::from_utf8(trimmed).ok().map(|s| s.trim().to_owned())
}

#[cfg(not(target_os = "macos"))]
fn read_sysctl_filter_state() -> Option<String> {
    None
}

/// Record `net.filter_state` BEFORE AlwaysConnectHelper first touches its pf
/// anchor in this process lifetime. Idempotent (first call wins).
pub fn record_before_first_anchor_touch() -> FilterState {
    record_before_first_anchor_touch_with(read_sysctl_filter_state)
}

pub(crate) fn record_before_first_anchor_touch_with(
    reader: impl FnOnce() -> Option<String>,
) -> FilterState {
    let mut st = store().lock().unwrap_or_else(|e| e.into_inner());
    if st.recorded_before_touch {
        return st.filter_state_before;
    }
    let raw = reader();
    let fs = parse_filter_state(raw.as_deref());
    st.recorded_before_touch = true;
    st.filter_state_before = fs;
    st.snapshot.filter_state_before = fs;
    fs
}

/// Build the sanitized snapshot from `filter_state_before` and a `skywalkctl`
/// parse result.
pub fn evaluate(filter_state_before: FilterState, outcome: ParseOutcome) -> Snapshot {
    let boot_session = if cfg!(test) {
        String::new()
    } else {
        crate::route_owner::current_boot_session()
    };
    let mut snap = match outcome {
        ParseOutcome::Parsed {
            user_apps,
            user_display_apps,
            user_flow_count,
            system_processes,
            system_flow_count,
            unparsed_physical_rows,
        } => {
            // Any unparseable physical-NIC row when no user apps were detected
            // MUST yield Unknown (never silently pretend Clear, because the
            // unparseable row could be an active user-app QUIC flow).
            let status = if user_flow_count > 0 {
                ResidualStatus::Detected
            } else if unparsed_physical_rows > 0 {
                ResidualStatus::Unknown
            } else if system_flow_count > 0 {
                ResidualStatus::Detected
            } else {
                ResidualStatus::Clear
            };
            Snapshot {
                status,
                filter_state_before,
                user_apps,
                user_display_apps,
                user_flow_count,
                system_processes,
                system_flow_count,
                unparsed_physical_rows,
                boot_session,
                panel_notice: None,
                notice_protection: None,
                notice_vpn_and_protection: None,
                notice_vpn_only: None,
            }
        }
        ParseOutcome::Unrecognized(_) => {
            // Even when `filter_state_before` is `PfPresent`, Helper can restart
            // mid-boot while pre-boot flows are still open, so command/format
            // failure MUST report Unknown (never Clear).
            Snapshot {
                status: ResidualStatus::Unknown,
                filter_state_before,
                user_apps: Vec::new(),
                user_display_apps: Vec::new(),
                user_flow_count: 0,
                system_processes: Vec::new(),
                system_flow_count: 0,
                unparsed_physical_rows: 0,
                boot_session,
                panel_notice: None,
                notice_protection: None,
                notice_vpn_and_protection: None,
                notice_vpn_only: None,
            }
        }
    };
    snap.notice_protection = format_notice(&snap, NoticeContext::ProtectionOnly);
    snap.notice_vpn_and_protection = format_notice(&snap, NoticeContext::VpnAndProtection);
    snap.notice_vpn_only = format_notice(&snap, NoticeContext::VpnOnly);
    snap.panel_notice = snap.notice_protection.clone();
    snap
}

/// Run `/usr/sbin/skywalkctl flow -n` synchronously once, update the cached
/// snapshot, and return it. Intended for on-demand moments — NEVER a polling timer.
pub fn refresh_now() -> Snapshot {
    let args = vec!["flow".to_owned(), "-n".to_owned()];
    let out = read_command(SKYWALKCTL, &args, READ_TIMEOUT);
    refresh_from_output(&out)
}

pub(crate) fn refresh_from_output(out: &Output) -> Snapshot {
    let outcome = if out.ok {
        parse_skywalk_flows(&out.text)
    } else {
        ParseOutcome::Unrecognized("command_failed")
    };
    if let ParseOutcome::Parsed {
        unparsed_physical_rows,
        ..
    } = &outcome
    {
        if *unparsed_physical_rows > 0 && !cfg!(test) {
            crate::network_guard::log(&format!(
                "[skywalk] unrecognized physical-NIC flow rows={unparsed_physical_rows}"
            ));
        }
    } else if let ParseOutcome::Unrecognized(reason) = &outcome {
        if !cfg!(test) {
            crate::network_guard::log(&format!("[skywalk] unable to read flows reason={reason}"));
        }
    }
    let mut st = store().lock().unwrap_or_else(|e| e.into_inner());
    let fs = st.filter_state_before;
    let snap = evaluate(fs, outcome);
    st.checked_once = true;
    st.snapshot = snap.clone();
    snap
}

/// Trigger a single non-blocking background refresh (coalesced so at most one
/// subprocess runs at a time). When `only_if_unresolved` is true, skips work
/// once residuals are confirmed `Clear`.
pub fn refresh_async(only_if_unresolved: bool) {
    if cfg!(test) {
        return;
    }
    if only_if_unresolved {
        let skip = {
            let st = store().lock().unwrap_or_else(|e| e.into_inner());
            st.checked_once && st.snapshot.status == ResidualStatus::Clear
        };
        if skip {
            return;
        }
    }
    if REFRESH_IN_FLIGHT
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("ac-skywalk-check".into())
        .spawn(|| {
            let _guard = InFlightReset;
            let snap = refresh_now();
            if snap.status != ResidualStatus::Clear {
                crate::network_guard::log(&format!(
                    "[skywalk] pre-protection residuals status={:?} filter_before={:?} user_apps={:?} user_flows={} sys_procs={} sys_flows={} unparsed={}",
                    snap.status,
                    snap.filter_state_before,
                    snap.user_display_apps,
                    snap.user_flow_count,
                    snap.system_processes.len(),
                    snap.system_flow_count,
                    snap.unparsed_physical_rows
                ));
            }
        });
}

/// RAII helper created before taking the Guard lock in `adopt_at_start`:
/// guarantees `refresh_async(false)` runs once after the startup anchor touch
/// has completed and the Guard mutex has been released on every return path.
pub(crate) struct AfterStartGuard;
impl Drop for AfterStartGuard {
    fn drop(&mut self) {
        refresh_async(false);
    }
}

struct InFlightReset;
impl Drop for InFlightReset {
    fn drop(&mut self) {
        REFRESH_IN_FLIGHT.store(false, Ordering::Release);
    }
}

/// Read the cached snapshot without spawning any subprocess. Before the first
/// scan completes, `status` is `Checking` (never `Clear`).
pub fn cached_snapshot() -> Snapshot {
    store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .snapshot
        .clone()
}

/// Return serialized cached snapshot for `getSplitStatus` only after at least
/// one real `skywalkctl` scan has completed; while unchecked, returns `None`
/// so callers never mistake an uninitialized default for `Clear`.
pub fn cached_snapshot_json() -> Option<String> {
    let st = store().lock().unwrap_or_else(|e| e.into_inner());
    if !st.checked_once {
        return None;
    }
    serde_json::to_string(&st.snapshot).ok()
}

/// Build the Checkup (`体检`) `Item` from a snapshot.
pub fn checkup_item(snap: &Snapshot) -> Item {
    const TITLE: &str = "开机前旧连接";
    const LAUNCH_TIP: &str = "在「设置 → 通用」打开「开机时自动打开」，能减少这种情况。";
    match snap.status {
        ResidualStatus::Checking => {
            Item::new("protection.pre_flows", TITLE, false, "正在确认有没有开机前的旧连接…").info()
        }
        ResidualStatus::Clear => {
            Item::new("protection.pre_flows", TITLE, true, "未发现开 AlwaysConnect 之前残留的用户态连接")
        }
        ResidualStatus::Detected => {
            let detail = format_checkup_detail(snap);
            if snap.user_flow_count > 0 {
                Item::new("protection.pre_flows", TITLE, false, detail).warn()
            } else {
                // System-only residuals: informational in Checkup, quiet in panel/notifications.
                Item::new("protection.pre_flows", TITLE, false, detail).info()
            }
        }
        ResidualStatus::Unknown => {
            let detail = if snap.unparsed_physical_rows > 0 {
                format!(
                    "没能确认有没有开机前的旧连接（有 {} 条网络记录未能识别）；如需彻底隔离，退出再打开正在联网的程序就好。{LAUNCH_TIP}",
                    snap.unparsed_physical_rows
                )
            } else {
                format!(
                    "没能确认有没有开机前的旧连接，它们可能不走 Cisco VPN，断线保护也拦不住；如需彻底隔离，退出再打开正在联网的程序就好。{LAUNCH_TIP}"
                )
            };
            Item::new("protection.pre_flows", TITLE, false, detail).warn()
        }
    }
}

/// Refresh once on demand and return the Checkup (`体检`) `Item`.
pub fn checkup_item_fresh() -> Item {
    let snap = refresh_now();
    checkup_item(&snap)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeContext {
    /// Drop protection is ON (blocking or standing by), VPN not connected.
    ProtectionOnly,
    /// VPN is connected AND drop protection is ON.
    VpnAndProtection,
    /// VPN is connected AND drop protection is OFF (do NOT mention 断线保护).
    VpnOnly,
}

/// Plain-Chinese compact panel/notification reminder.
///
/// Only emitted when at least one user-quittable app has residual flows:
/// - `Clear`, `Checking`, `Unknown`, and system-only `Detected` ALL return `None`
///   so the panel and notifications never bother the user when there is nothing
///   actionable for them to quit and reopen (DESIGN §163).
pub fn format_notice(snap: &Snapshot, ctx: NoticeContext) -> Option<String> {
    if snap.status != ResidualStatus::Detected || snap.user_flow_count == 0 {
        return None;
    }
    let apps = if snap.user_display_apps.is_empty() {
        &snap.user_apps
    } else {
        &snap.user_display_apps
    };
    let user_n = apps.len();
    if user_n == 0 {
        return None;
    }
    let effect = match ctx {
        NoticeContext::ProtectionOnly => "断线保护拦不住",
        NoticeContext::VpnAndProtection => "不走 Cisco VPN，断线保护也拦不住",
        NoticeContext::VpnOnly => "仍走本地网络，不走 Cisco VPN",
    };
    match user_n {
        1 => Some(format!(
            "{} 还有开 AlwaysConnect 之前的旧连接，{effect}；退出再打开它就好",
            apps[0]
        )),
        2 => Some(format!(
            "{}、{} 还有开 AlwaysConnect 之前的旧连接，{effect}；退出再打开它们就好",
            apps[0], apps[1]
        )),
        3 => Some(format!(
            "{}、{}、{} 还有开 AlwaysConnect 之前的旧连接，{effect}；退出再打开它们就好",
            apps[0], apps[1], apps[2]
        )),
        _ => Some(format!(
            "{}、{}、{} 等 {} 个程序还有开 AlwaysConnect 之前的旧连接，{effect}；退出再打开它们就好",
            apps[0], apps[1], apps[2], user_n
        )),
    }
}

pub fn format_panel_notice(snap: &Snapshot) -> Option<String> {
    format_notice(snap, NoticeContext::ProtectionOnly)
}

fn format_checkup_detail(snap: &Snapshot) -> String {
    const LAUNCH_TIP: &str = "在「设置 → 通用」打开「开机时自动打开」，能减少这种情况。";
    let apps = if snap.user_display_apps.is_empty() {
        &snap.user_apps
    } else {
        &snap.user_display_apps
    };
    let user_n = apps.len();
    let sys_flows = snap.system_flow_count;
    let listed = if user_n == 0 {
        String::new()
    } else {
        let names: Vec<&str> = apps.iter().take(4).map(String::as_str).collect();
        if user_n > 4 {
            format!("{} 等 {} 个程序", names.join("、"), user_n)
        } else {
            names.join("、")
        }
    };
    match (user_n, sys_flows) {
        (0, 0) => "未发现开 AlwaysConnect 之前残留的用户态连接".to_owned(),
        (1, 0) => format!(
            "{listed} 还有开 AlwaysConnect 之前的旧连接（{} 条），不走 Cisco VPN、断线保护也拦不住；退出再打开它就好。{LAUNCH_TIP}",
            snap.user_flow_count
        ),
        (_, 0) => format!(
            "{listed} 还有开 AlwaysConnect 之前的旧连接（共 {} 条），不走 Cisco VPN、断线保护也拦不住；退出再打开它们就好。{LAUNCH_TIP}",
            snap.user_flow_count
        ),
        (0, s) => format!(
            "系统后台另有开机前的旧连接（{s} 条），暂不走 Cisco VPN、断线保护也拦不住；通常几十秒到几分钟内会自行结束，不用手动处理。{LAUNCH_TIP}"
        ),
        (_, s) => format!(
            "{listed} 还有开 AlwaysConnect 之前的旧连接（{} 条），不走 Cisco VPN、断线保护也拦不住，退出再打开就好；另有系统自己的旧连接（{s} 条），通常几十秒到几分钟内会自行结束。{LAUNCH_TIP}",
            snap.user_flow_count
        ),
    }
}

// ---------------------------------------------------------------------------
// In-memory PID -> responsible PID -> executable path -> App identity (§163)
// PIDs are used strictly transiently inside this module and NEVER stored.
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProcessClass {
    System(String),
    UserApp { raw: String, display: String },
}

#[cfg(target_os = "macos")]
fn resolve_responsible_exec_path(pid: u32) -> Option<String> {
    use std::ffi::{CStr, CString};
    type RespFn = unsafe extern "C" fn(libc::pid_t) -> libc::pid_t;
    type ProcPidPathFn = unsafe extern "C" fn(libc::c_int, *mut libc::c_void, u32) -> libc::c_int;

    let raw_pid = i32::try_from(pid).ok()?;
    if raw_pid <= 0 {
        return None;
    }

    let lookup_sym = |name: &str| -> *mut libc::c_void {
        let Ok(c) = CString::new(name) else {
            return std::ptr::null_mut();
        };
        unsafe { libc::dlsym(libc::RTLD_DEFAULT, c.as_ptr()) }
    };

    let pidpath_sym = lookup_sym("proc_pidpath");
    if pidpath_sym.is_null() {
        return None;
    }
    let proc_pidpath: ProcPidPathFn = unsafe { std::mem::transmute(pidpath_sym) };

    let read_path = |target: i32| -> Option<String> {
        let mut buf = [0u8; 4096];
        let n = unsafe { proc_pidpath(target, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        let slice = &buf[..(n as usize).min(buf.len())];
        let cstr = CStr::from_bytes_until_nul(slice).ok();
        let s = match cstr {
            Some(c) => c.to_str().ok()?,
            None => std::str::from_utf8(slice).ok()?,
        };
        let trimmed = s.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    };

    let own_path = read_path(raw_pid);
    let resp_sym = lookup_sym("responsibility_get_pid_responsible_for_pid");
    let resp_path = if !resp_sym.is_null() {
        let get_resp: RespFn = unsafe { std::mem::transmute(resp_sym) };
        let rpid = unsafe { get_resp(raw_pid) };
        if rpid > 1 && rpid != raw_pid {
            read_path(rpid)
        } else {
            None
        }
    } else {
        None
    };
    choose_effective_exec_path(own_path, resp_path)
}

#[cfg(not(target_os = "macos"))]
fn resolve_responsible_exec_path(_pid: u32) -> Option<String> {
    None
}

/// Prefer `resp_path` ONLY when the responsible process is a real user-quittable
/// `.app` bundle (e.g. `Mail.app` or `Safari.app` owning `com.apple.WebKit.Networking`).
/// Generic system launchers like `/sbin/launchd` or `/usr/libexec/sshd-session`
/// must NOT override a user binary's own path.
pub(crate) fn choose_effective_exec_path(
    own_path: Option<String>,
    resp_path: Option<String>,
) -> Option<String> {
    if let Some(ref rp) = resp_path {
        if is_user_app_bundle_path(rp) {
            return resp_path;
        }
    }
    own_path.or(resp_path)
}

fn is_user_app_bundle_path(path: &str) -> bool {
    let trimmed = path.trim();
    !trimmed.contains(".appex/")
        && !trimmed.contains(".xpc/")
        && !trimmed.starts_with("/System/Library/")
        && !trimmed.starts_with("/Library/Apple/")
        && outermost_app_bundle_name(trimmed).is_some()
}

/// Classify a resolved executable path (already mapped via responsible PID) as
/// either a macOS system daemon/extension or a user-quittable application with
/// its display name.
pub(crate) fn classify_exec_path(path: &str, fallback_raw: &str) -> ProcessClass {
    let trimmed = path.trim();
    // 1. User-quittable `.app` bundle (handles responsible GUI apps like
    //    `Mail.app` / `Safari.app` owning `com.apple.WebKit.Networking`, as well
    //    as nested helpers inside `Google Chrome.app`, `Visual Studio Code.app`).
    if is_user_app_bundle_path(trimmed) {
        if let Some(app_name) = outermost_app_bundle_name(trimmed) {
            return ProcessClass::UserApp {
                raw: fallback_raw.to_owned(),
                display: app_name,
            };
        }
    }
    // 2. WebKit networking helper whose responsible GUI app could not be
    //    resolved (e.g. symbol missing, returned self, or host app exiting):
    //    its own path is `/System/Library/.../com.apple.WebKit.Networking.xpc/...`,
    //    so it MUST be checked BEFORE `.xpc/` and `/System/Library/` so it is
    //    NEVER silently swallowed as a system daemon (§163)!
    let lower_path = trimmed.to_ascii_lowercase();
    let lower_raw = fallback_raw.to_ascii_lowercase();
    if lower_path.contains("com.apple.webkit")
        || lower_raw == "com.apple.webkit"
        || lower_raw.starts_with("com.apple.webkit.")
    {
        return ProcessClass::UserApp {
            raw: fallback_raw.to_owned(),
            display: "Safari 或其他显示网页的程序".to_owned(),
        };
    }
    // 3. Standalone app extensions/widgets (`.appex/`) and XPC services (`.xpc/`)
    //    whose responsible process is themselves (not a foreground `.app`) are
    //    background system components the user cannot quit like a normal app.
    if trimmed.contains(".appex/") || trimmed.contains(".xpc/") {
        return ProcessClass::System(basename_or(trimmed, fallback_raw));
    }
    // 4. System directories: daemons, frameworks, CoreServices, Apple-private bins.
    if trimmed.starts_with("/System/Library/")
        || trimmed.starts_with("/Library/Apple/")
        || trimmed.starts_with("/usr/libexec/")
        || trimmed.starts_with("/usr/sbin/")
        || trimmed.starts_with("/sbin/")
        || trimmed.starts_with("/usr/bin/")
        || trimmed.starts_with("/bin/")
    {
        return ProcessClass::System(basename_or(trimmed, fallback_raw));
    }
    let name = basename_or(trimmed, fallback_raw);
    if is_system_process(&name) {
        return ProcessClass::System(name);
    }
    ProcessClass::UserApp {
        raw: fallback_raw.to_owned(),
        display: display_app_name(&name),
    }
}

fn outermost_app_bundle_name(path: &str) -> Option<String> {
    for component in path.split('/') {
        if let Some(stem) = component.strip_suffix(".app") {
            if !stem.is_empty() {
                return Some(stem.to_owned());
            }
        }
    }
    None
}

fn basename_or(path: &str, fallback: &str) -> String {
    path.rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
        .to_owned()
}

/// Fallback display-name mapping used ONLY when PID->responsible->path lookup
/// is unavailable (e.g. process already exited mid-scan or unit test without
/// live PIDs). Never blindly blames Safari for generic `com.apple.WebKit.*`!
pub fn display_app_name(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower == "com.apple.webkit" || lower.starts_with("com.apple.webkit.") {
        return "Safari 或其他显示网页的程序".to_owned();
    }
    if lower == "com.apple.safari"
        || lower.starts_with("com.apple.safari.")
        || lower == "safari"
    {
        return "Safari".to_owned();
    }
    if lower.starts_with("google chrome") {
        return "Google Chrome".to_owned();
    }
    if lower.starts_with("microsoft edge") {
        return "Microsoft Edge".to_owned();
    }
    if lower.starts_with("brave browser") {
        return "Brave Browser".to_owned();
    }
    if lower == "arc helper" || lower.starts_with("arc helper ") {
        return "Arc".to_owned();
    }
    if lower == "slack helper" || lower.starts_with("slack helper ") {
        return "Slack".to_owned();
    }
    if lower.starts_with("firefox") || lower == "plugin-container" {
        return "Firefox".to_owned();
    }
    if lower == "telegram" || lower.starts_with("telegram ") {
        return "Telegram".to_owned();
    }
    if lower.starts_with("discord") {
        return "Discord".to_owned();
    }
    raw.to_owned()
}

// ---------------------------------------------------------------------------
// skywalkctl flow -n parser (macOS 15 / 26 / 27)
// ---------------------------------------------------------------------------

/// Parse `skywalkctl flow -n` output across macOS 15, 26, and 27 layouts,
/// using live in-memory responsible-PID + executable-path resolution on macOS.
pub fn parse_skywalk_flows(text: &str) -> ParseOutcome {
    if cfg!(test) {
        parse_skywalk_flows_with(text, |_| None)
    } else {
        parse_skywalk_flows_with(text, resolve_responsible_exec_path)
    }
}

/// Core parser with injectable PID->executable-path resolver (pure, unit-testable).
pub(crate) fn parse_skywalk_flows_with(
    text: &str,
    resolve_pid: impl Fn(u32) -> Option<String>,
) -> ParseOutcome {
    let mut lines = text.lines();
    let mut header_found = false;
    for line in lines.by_ref() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if is_flow_header(trimmed) {
            header_found = true;
            break;
        }
    }
    if !header_found {
        return ParseOutcome::Unrecognized("missing_header");
    }

    let mut parsed_rows = 0usize;
    let mut unparsed_rows = 0usize;
    let mut unparsed_physical_rows = 0usize;
    let mut user_apps = BTreeSet::new();
    let mut user_display_apps = BTreeSet::new();
    let mut user_flow_count = 0usize;
    let mut system_processes = BTreeSet::new();
    let mut system_flow_count = 0usize;

    for raw_line in lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("Flow flags") || trimmed.starts_with("t:track") {
            break;
        }
        let Some(row) = parse_flow_row(raw_line) else {
            unparsed_rows += 1;
            if unparsed_line_may_be_physical(trimmed) {
                unparsed_physical_rows += 1;
            }
            continue;
        };
        parsed_rows += 1;

        if !is_physical_interface(row.netif) {
            continue;
        }
        // Port 0 = host/control, Port 1 = kernel BSD stack.
        if row.port <= 1 {
            continue;
        }
        if is_kernel_task(row.process) {
            continue;
        }
        if is_listener_or_inactive(row.remote_addr, row.flags, row.local_state, row.remote_state) {
            continue;
        }
        if is_non_routable_local_remote(row.remote_addr) {
            continue;
        }

        let Some(class) = classify_process_field(row.process, &resolve_pid) else {
            continue;
        };
        match class {
            ProcessClass::System(name) => {
                system_processes.insert(name);
                system_flow_count += 1;
            }
            ProcessClass::UserApp { raw, display } => {
                user_apps.insert(raw);
                user_display_apps.insert(display);
                user_flow_count += 1;
            }
        }
    }

    let total_rows = parsed_rows + unparsed_rows;
    if total_rows > 0 && parsed_rows == 0 {
        return ParseOutcome::Unrecognized("unrecognized_rows");
    }

    ParseOutcome::Parsed {
        user_apps: user_apps.into_iter().collect(),
        user_display_apps: user_display_apps.into_iter().collect(),
        user_flow_count,
        system_processes: system_processes.into_iter().collect(),
        system_flow_count,
        unparsed_physical_rows,
    }
}

/// Returns true unless the unparseable line clearly names a non-physical
/// interface (like `lo0` or `utun4`). Any unparseable row mentioning `en<N>`
/// or lacking a recognizable interface token counts as potentially physical.
fn unparsed_line_may_be_physical(line: &str) -> bool {
    let mut saw_non_physical = false;
    for tok in line.split_whitespace() {
        if is_physical_interface(tok) {
            return true;
        }
        if is_non_physical_interface(tok) {
            saw_non_physical = true;
        }
    }
    !saw_non_physical
}

fn is_non_physical_interface(s: &str) -> bool {
    let prefixes = [
        "lo", "utun", "awdl", "llw", "bridge", "anpi", "ap", "ipsec", "stf", "gif", "xhc", "feth",
    ];
    let lower = s.to_ascii_lowercase();
    prefixes.iter().any(|p| {
        lower
            .strip_prefix(p)
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    })
}

fn classify_process_field(
    raw_field: &str,
    resolve_pid: &impl Fn(u32) -> Option<String>,
) -> Option<ProcessClass> {
    let (outer_name, outer_pid, inner_name, inner_pid) = split_process_and_pids(raw_field);
    if outer_name.is_empty() {
        return None;
    }
    // Prefer delegated inner process PID when present (e.g. `trustd.190(appstored.137)`),
    // otherwise resolve the outer PID via responsible-PID -> executable path.
    let candidate_pid = inner_pid.or(outer_pid);
    let fallback_raw = inner_name.unwrap_or(outer_name);
    if let Some(pid) = candidate_pid {
        if let Some(exec_path) = resolve_pid(pid) {
            return Some(classify_exec_path(&exec_path, fallback_raw));
        }
    }
    // Fallback when PID lookup is unavailable (exited process / unit test).
    if is_system_process(outer_name) {
        Some(ProcessClass::System(outer_name.to_owned()))
    } else if let Some(inner) = inner_name {
        if is_system_process(inner) {
            Some(ProcessClass::System(inner.to_owned()))
        } else {
            Some(ProcessClass::UserApp {
                raw: inner.to_owned(),
                display: display_app_name(inner),
            })
        }
    } else {
        Some(ProcessClass::UserApp {
            raw: outer_name.to_owned(),
            display: display_app_name(outer_name),
        })
    }
}

fn split_name_pid(s: &str) -> (&str, Option<u32>) {
    let trimmed = s.trim();
    match trimmed.rsplit_once('.') {
        Some((name, pid_str)) if !name.is_empty() && is_digits(pid_str) => {
            (name.trim(), pid_str.parse::<u32>().ok().filter(|&p| p > 0))
        }
        _ => (trimmed, None),
    }
}

fn split_process_and_pids(raw: &str) -> (&str, Option<u32>, Option<&str>, Option<u32>) {
    let trimmed = raw.trim();
    if let Some((outer, rest)) = trimmed.split_once('(') {
        let (outer_name, outer_pid) = split_name_pid(outer);
        let inner_raw = rest.trim_end_matches(')').trim();
        let (inner_name, inner_pid) = split_name_pid(inner_raw);
        let inner_opt = (!inner_name.is_empty()).then_some(inner_name);
        (outer_name, outer_pid, inner_opt, inner_pid)
    } else {
        let (outer_name, outer_pid) = split_name_pid(trimmed);
        (outer_name, outer_pid, None, None)
    }
}

fn is_flow_header(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("proto")
        && lower.contains("local")
        && lower.contains("remote")
        && (lower.contains("netif") || lower.contains("interface"))
        && lower.contains("port")
        && lower.contains("flags")
        && lower.contains("process")
}

struct ParsedRow<'a> {
    netif: &'a str,
    port: u32,
    flags: &'a str,
    remote_addr: &'a str,
    local_state: Option<&'a str>,
    remote_state: Option<&'a str>,
    process: &'a str,
}

fn split_tokens_with_offsets(line: &str) -> Vec<(usize, &str)> {
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if start < i {
            out.push((start, &line[start..i]));
        }
    }
    out
}

fn parse_flow_row(line: &str) -> Option<ParsedRow<'_>> {
    let tokens = split_tokens_with_offsets(line);
    if tokens.len() < 7 {
        return None;
    }
    let proto = tokens[0].1;
    if !is_known_proto(proto) {
        return None;
    }
    let remote_addr = tokens[2].1;

    let flags_idx = tokens
        .iter()
        .enumerate()
        .skip(4)
        .find_map(|(idx, (_, tok))| is_flags_token(tok).then_some(idx))?;

    if flags_idx < 2 {
        return None;
    }
    let flags = tokens[flags_idx].1;

    let (netif, port_str) = if (tokens[flags_idx - 1].1 == "-" || is_digits(tokens[flags_idx - 1].1))
        && flags_idx >= 3
        && is_digits(tokens[flags_idx - 2].1)
        && is_iface_name(tokens[flags_idx - 3].1)
    {
        (tokens[flags_idx - 3].1, tokens[flags_idx - 2].1)
    } else if is_digits(tokens[flags_idx - 1].1) && is_iface_name(tokens[flags_idx - 2].1) {
        (tokens[flags_idx - 2].1, tokens[flags_idx - 1].1)
    } else {
        return None;
    };
    let port: u32 = port_str.parse().ok()?;

    // After Flags: optional Local State, optional Remote State (either a known
    // state keyword or `-`), optional Local RTT, optional Remote RTT (each `-`,
    // `12ms`, or two tokens `0.22 ms`), followed by Process.PID (may have spaces).
    let mut cursor = flags_idx + 1;
    let mut local_state = None;
    let mut remote_state = None;
    if cursor < tokens.len() && (is_state_token(tokens[cursor].1) || tokens[cursor].1 == "-") {
        if tokens[cursor].1 != "-" {
            local_state = Some(tokens[cursor].1);
        }
        cursor += 1;
    }
    if cursor < tokens.len() && (is_state_token(tokens[cursor].1) || tokens[cursor].1 == "-") {
        if tokens[cursor].1 != "-" {
            remote_state = Some(tokens[cursor].1);
        }
        cursor += 1;
    }
    for _ in 0..2 {
        if cursor < tokens.len() && is_rtt_token(tokens[cursor].1) {
            let tok = tokens[cursor].1;
            cursor += 1;
            if tok != "-"
                && !has_rtt_unit_suffix(tok)
                && cursor < tokens.len()
                && is_rtt_unit_token(tokens[cursor].1)
            {
                cursor += 1;
            }
        } else {
            break;
        }
    }
    if cursor >= tokens.len() {
        return None;
    }
    let proc_start = tokens[cursor].0;
    let process = line[proc_start..].trim();
    if process.is_empty() {
        return None;
    }

    Some(ParsedRow {
        netif,
        port,
        flags,
        remote_addr,
        local_state,
        remote_state,
        process,
    })
}

fn is_known_proto(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "tcp4" | "tcp6" | "udp4" | "udp6" | "quic4" | "quic6" | "ip4" | "ip6" | "icmp4" | "icmp6"
    ) || lower.starts_with("tcp")
        || lower.starts_with("udp")
        || lower.starts_with("quic")
}

fn is_flags_token(s: &str) -> bool {
    if s.len() < 8 {
        return false;
    }
    let dashes = s.bytes().filter(|&b| b == b'-').count();
    dashes >= 4
        && s.bytes()
            .all(|b| b.is_ascii_alphabetic() || b == b'-' || b == b'_')
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

fn is_iface_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    (2..=15).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && bytes.iter().any(|b| b.is_ascii_digit())
}

fn is_state_token(s: &str) -> bool {
    matches!(
        s,
        "CLOSED"
            | "LISTEN"
            | "SYN_SENT"
            | "SYN_RCVD"
            | "SYN_RECEIVED"
            | "ESTABLISHED"
            | "CLOSE_WAIT"
            | "FIN_WAIT_1"
            | "CLOSING"
            | "LAST_ACK"
            | "FIN_WAIT_2"
            | "TIME_WAIT"
            | "SINGLE"
            | "MULTIPLE"
            | "NO_TRAFFIC"
            | "UNSPEC"
            | "INIT"
            | "UNKNOWN"
    )
}

fn has_rtt_unit_suffix(s: &str) -> bool {
    s.ends_with("ms") || s.ends_with("us") || s.ends_with("ns") || s.ends_with('s')
}

fn is_rtt_unit_token(s: &str) -> bool {
    matches!(s, "ms" | "us" | "ns" | "s")
}

fn is_rtt_token(s: &str) -> bool {
    if s == "-" {
        return true;
    }
    let body = s
        .strip_suffix("ms")
        .or_else(|| s.strip_suffix("us"))
        .or_else(|| s.strip_suffix("ns"))
        .or_else(|| s.strip_suffix('s'))
        .unwrap_or(s);
    !body.is_empty()
        && body.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && body.bytes().any(|b| b.is_ascii_digit())
}

/// Physical network cards on macOS (`en<digits>`, avoiding any hardcoded unit
/// name per DESIGN §134.2).
fn is_physical_interface(netif: &str) -> bool {
    let bytes = netif.as_bytes();
    bytes.len() >= 3 && &bytes[..2] == b"en" && bytes[2..].iter().all(|b| b.is_ascii_digit())
}

fn is_kernel_task(process: &str) -> bool {
    process.starts_with("kernel_task")
}

fn is_listener_or_inactive(
    remote_addr: &str,
    flags: &str,
    local_state: Option<&str>,
    remote_state: Option<&str>,
) -> bool {
    if remote_addr == "*.*" || remote_addr == "*" || remote_addr.starts_with("*.") {
        return true;
    }
    if flags.contains('l') || flags.contains('A') || flags.contains('N') || flags.contains('W')
        || flags.contains('T') || flags.contains('D')
    {
        return true;
    }
    for st in [local_state, remote_state].into_iter().flatten() {
        if matches!(st, "CLOSED" | "LISTEN" | "TIME_WAIT" | "NO_TRAFFIC") {
            return true;
        }
    }
    false
}

fn strip_port(addr: &str) -> &str {
    match addr.rsplit_once('.') {
        Some((ip, port)) if !ip.is_empty() && (port == "*" || is_digits(port)) => ip,
        _ => addr,
    }
}

fn is_non_routable_local_remote(remote_addr: &str) -> bool {
    let ip_str = strip_port(remote_addr);
    if ip_str == "*" || ip_str.is_empty() {
        return true;
    }
    let ip_clean = ip_str.split('%').next().unwrap_or(ip_str);
    let Ok(ip) = ip_clean.parse::<std::net::IpAddr>() else {
        return false;
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
        }
        std::net::IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_multicast() || v6.is_unspecified() || is_link_local
        }
    }
}

/// Strip PID and delegated-process suffix, never keeping numeric PIDs or IPs.
pub fn normalize_process_name(raw: &str) -> String {
    let (name, _, _, _) = split_process_and_pids(raw);
    name.to_owned()
}

/// Fallback system-daemon classifier used only when PID->path lookup fails.
pub fn is_system_process(name: &str) -> bool {
    const SYSTEM_DAEMONS: &[&str] = &[
        "networkservicepr",
        "networkserviceproxy",
        "parsecd",
        "com.apple.geod",
        "geod",
        "geoanalyticsd",
        "locationd",
        "appstored",
        "apsd",
        "trustd",
        "cloudd",
        "nsurlsessiond",
        "nsurlstoraged",
        "mobileassetd",
        "softwareupdated",
        "syspolicyd",
        "akd",
        "amsaccountsd",
        "appleaccountd",
        "accountsd",
        "identityservices",
        "identityservicesd",
        "itunescloudd",
        "replicatord",
        "homed",
        "WeatherWidget",
        "weatherd",
        "searchpartyusera",
        "searchpartyuseragent",
        "FeatureAccessAge",
        "FeatureAccessAgent",
        "mDNSResponder",
        "configd",
        "symptomsd",
        "rapportd",
        "sharingd",
        "bird",
        "ckdiscretionaryd",
        "adprivacyd",
        "analyticsd",
        "biomesyncd",
        "callservicesd",
        "commcenter",
        "contextstored",
        "coreduetd",
        "dasd",
        "familycircled",
        "findmydeviced",
        "fmfd",
        "healthd",
        "imagent",
        "imtransferagent",
        "knowledge-agent",
        "maild",
        "mapspushd",
        "mdworker",
        "mediaremoted",
        "nehelper",
        "nesessionmanager",
        "newsd",
        "nfcd",
        "passd",
        "photolibraryd",
        "photoanalysisd",
        "remindd",
        "routined",
        "rtcreportingd",
        "siriknowledged",
        "suggestd",
        "swcd",
        "timed",
        "tipsd",
        "triald",
        "usernoted",
        "webbookmarksd",
        "WiFiAgent",
        "AssetCacheLocato",
        "ControlCenter",
        "NotificationCent",
        "airportd",
    ];
    if SYSTEM_DAEMONS.iter().any(|d| d.eq_ignore_ascii_case(name)) {
        return true;
    }
    if name.starts_with("com.apple.")
        && !name.starts_with("com.apple.WebKit")
        && !name.starts_with("com.apple.Safari")
    {
        return true;
    }
    false
}

#[cfg(test)]
#[path = "skywalk_residuals_tests.rs"]
mod tests;
