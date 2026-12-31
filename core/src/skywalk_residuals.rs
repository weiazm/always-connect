//! Pre-protection Skywalk user-space flow detector (DESIGN §163).
//!
//! Before AlwaysConnect first touches its pf anchor (`com.apple/300.AlwaysConnect`)
//! after a macOS reboot, `net.filter_state` has no `pf` flag, so macOS allows
//! processes (both system daemons and user apps such as Safari/browsers using
//! HTTP/3 QUIC) to open user-space Skywalk flowswitch channels (`Port > 1`)
//! that bypass `ip_output()` and `pf_test(PF_OUT)`.
//!
//! Once AlwaysConnect touches the anchor, `net.filter_state` flips to include
//! `pf` until reboot and all *new* flows use the kernel BSD stack (`Port = 1`).
//! Already-open user-space flows cannot be revoked non-destructively on release
//! macOS, so this module:
//!   1. Records `net.filter_state` *before* the Helper's first anchor touch.
//!   2. Runs `/usr/sbin/skywalkctl flow -n` ONLY at three explicit moments
//!      (never on a background polling timer):
//!        - right after Helper startup finishes touching the anchor,
//!        - when blocking starts or the VPN tunnel connects,
//!        - when the user opens the panel or runs a checkup.
//!   3. Parses macOS 15 / 26 / 27 output formats in Rust, treats missing
//!      command or unrecognized output as `Unknown` (never as "none"),
//!      separates user apps from system daemons, and never retains IP
//!      addresses, ports, or PIDs in its reported status.

use crate::network_check::{read_command, Item, Output};
use serde::Serialize;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

const SKYWALKCTL: &str = "/usr/sbin/skywalkctl";
const READ_TIMEOUT: Duration = Duration::from_millis(1500);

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
    /// Confirmed zero live user-space flows on physical NICs (or `pf` was
    /// already present before startup and no residual flows were observed).
    Clear,
    /// One or more live user-space flows remain on physical NICs.
    Detected,
    /// Could not verify (e.g. `skywalkctl` missing/failed/unrecognized format
    /// when `net.filter_state` was not already `pf` before startup).
    #[default]
    Unknown,
}

/// Sanitized snapshot safe for XPC status, UI, and diagnostic exports:
/// contains ONLY process names and counts, NEVER IP addresses, ports, or PIDs.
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
            status: ResidualStatus::Clear,
            filter_state_before: FilterState::Unknown,
            user_apps: Vec::new(),
            user_display_apps: Vec::new(),
            user_flow_count: 0,
            system_processes: Vec::new(),
            system_flow_count: 0,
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
        user_flow_count: usize,
        system_processes: Vec<String>,
        system_flow_count: usize,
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
            user_flow_count,
            system_processes,
            system_flow_count,
        } => {
            let total = user_flow_count + system_flow_count;
            let status = if total > 0 {
                ResidualStatus::Detected
            } else {
                ResidualStatus::Clear
            };
            let user_display_apps: Vec<String> = user_apps
                .iter()
                .map(|raw| display_app_name(raw))
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            Snapshot {
                status,
                filter_state_before,
                user_apps,
                user_display_apps,
                user_flow_count,
                system_processes,
                system_flow_count,
                boot_session,
                panel_notice: None,
                notice_protection: None,
                notice_vpn_and_protection: None,
                notice_vpn_only: None,
            }
        }
        ParseOutcome::Unrecognized(_) => {
            // If `pf` was already active before Helper first touched the anchor,
            // we do not falsely alarm when skywalkctl cannot be parsed; otherwise
            // we MUST report Unknown (never pretend "none").
            let status = if filter_state_before == FilterState::PfPresent {
                ResidualStatus::Clear
            } else {
                ResidualStatus::Unknown
            };
            Snapshot {
                status,
                filter_state_before,
                user_apps: Vec::new(),
                user_display_apps: Vec::new(),
                user_flow_count: 0,
                system_processes: Vec::new(),
                system_flow_count: 0,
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
/// snapshot, and return it. Intended for on-demand moments (startup worker,
/// block/connect worker, panel open, checkup) — NEVER a polling timer.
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
    let mut st = store().lock().unwrap_or_else(|e| e.into_inner());
    let fs = st.filter_state_before;
    let snap = evaluate(fs, outcome);
    st.checked_once = true;
    st.snapshot = snap.clone();
    snap
}

/// Trigger a single non-blocking background refresh (coalesced so at most one
/// subprocess runs at a time). When `only_if_unresolved` is true, skips work
/// once residuals are confirmed `Clear` (since no new user-space Skywalk flows
/// can be created until reboot once `net.filter_state` contains `pf`).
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
                    "[skywalk] pre-protection residuals status={:?} filter_before={:?} user_apps={:?} user_flows={} sys_procs={} sys_flows={}",
                    snap.status,
                    snap.filter_state_before,
                    snap.user_apps,
                    snap.user_flow_count,
                    snap.system_processes.len(),
                    snap.system_flow_count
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

/// Read the cached snapshot without spawning any subprocess. Used by
/// `getSplitStatus` so status reads remain O(1) and never poll.
pub fn cached_snapshot() -> Snapshot {
    store()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .snapshot
        .clone()
}

pub fn cached_snapshot_json() -> Option<String> {
    let st = store().lock().unwrap_or_else(|e| e.into_inner());
    if !st.checked_once && !st.recorded_before_touch {
        return None;
    }
    serde_json::to_string(&st.snapshot).ok()
}

/// Build the Checkup (`体检`) `Item` from a snapshot.
pub fn checkup_item(snap: &Snapshot) -> Item {
    const TITLE: &str = "开机前旧连接";
    match snap.status {
        ResidualStatus::Clear => {
            Item::new("protection.pre_flows", TITLE, true, "未发现开 AlwaysConnect 之前残留的用户态连接")
        }
        ResidualStatus::Detected => {
            let detail = format_checkup_detail(snap);
            Item::new("protection.pre_flows", TITLE, false, detail).warn()
        }
        ResidualStatus::Unknown => {
            let detail = format!(
                "{}。在「设置 → 通用」打开「开机时自动打开」，能减少这种情况。",
                unknown_notice(NoticeContext::VpnAndProtection)
            );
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

fn unknown_notice(ctx: NoticeContext) -> &'static str {
    match ctx {
        NoticeContext::ProtectionOnly => {
            "没能确认有没有开机前的旧连接，断线保护可能拦不住之前已打开的 QUIC 连接；如需彻底隔离，退出再打开正在联网的程序就好"
        }
        NoticeContext::VpnAndProtection => {
            "没能确认有没有开机前的旧连接，它们可能不走 Cisco VPN，断线保护也拦不住；如需彻底隔离，退出再打开正在联网的程序就好"
        }
        NoticeContext::VpnOnly => {
            "没能确认有没有开机前的旧连接，它们可能仍走本地网络、不走 Cisco VPN；如需全部走 VPN，退出再打开正在联网的程序就好"
        }
    }
}

/// Plain-Chinese compact panel/notification reminder (never asks user to quit
/// system daemons; separates user apps and system processes; matches wording
/// to whether VPN and/or drop protection is active).
pub fn format_notice(snap: &Snapshot, ctx: NoticeContext) -> Option<String> {
    match snap.status {
        ResidualStatus::Clear => None,
        ResidualStatus::Unknown => Some(unknown_notice(ctx).to_owned()),
        ResidualStatus::Detected => {
            let apps = if snap.user_display_apps.is_empty() {
                &snap.user_apps
            } else {
                &snap.user_display_apps
            };
            let user_n = apps.len();
            let sys_flows = snap.system_flow_count;
            let effect = match ctx {
                NoticeContext::ProtectionOnly => "断线保护拦不住",
                NoticeContext::VpnAndProtection => "不走 Cisco VPN，断线保护也拦不住",
                NoticeContext::VpnOnly => "仍走本地网络，不走 Cisco VPN",
            };
            let sys_effect = match ctx {
                NoticeContext::ProtectionOnly => "断线保护暂时拦不住",
                NoticeContext::VpnAndProtection => "暂不走 Cisco VPN、断线保护也拦不住",
                NoticeContext::VpnOnly => "暂不走 Cisco VPN",
            };
            match (user_n, sys_flows) {
                (0, 0) => None,
                (1, 0) => Some(format!(
                    "{} 还有开 AlwaysConnect 之前的旧连接，{effect}；退出再打开它就好",
                    apps[0]
                )),
                (n, 0) => Some(format!(
                    "{} 等 {} 个程序还有开 AlwaysConnect 之前的旧连接，{effect}；退出再打开它们就好",
                    apps[0], n
                )),
                (0, s) => Some(format!(
                    "系统后台另有开机前的旧连接（{s} 条），{sys_effect}；通常几十秒到几分钟内会自行结束，不用手动处理"
                )),
                (1, _) => Some(format!(
                    "{} 还有开 AlwaysConnect 之前的旧连接，{effect}，退出再打开它就好；另有系统自己的旧连接，通常几十秒到几分钟内会自行结束",
                    apps[0]
                )),
                (n, _) => Some(format!(
                    "{} 等 {} 个程序还有开 AlwaysConnect 之前的旧连接，{effect}，退出再打开它们就好；另有系统自己的旧连接，通常几十秒到几分钟内会自行结束",
                    apps[0], n
                )),
            }
        }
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

/// Map 16-char truncated / XPC helper process names back to user-recognized
/// application names so the user knows which app to quit and reopen.
pub fn display_app_name(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    if lower == "com.apple.webkit"
        || lower.starts_with("com.apple.webkit.")
        || lower == "com.apple.safari"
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

/// Parse `skywalkctl flow -n` output across macOS 15, 26, and 27 column
/// layouts. Returns `Unrecognized` if the header is missing or rows do not
/// match the expected structure (fail-safe: caller treats as `Unknown`).
pub fn parse_skywalk_flows(text: &str) -> ParseOutcome {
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
        // Any non-empty line before the header that looks like an error (e.g.
        // "sysctlbyname for buffer length failed") means we cannot trust this
        // output unless a valid header follows with valid rows; if an error
        // line appears and no header follows, we return Unrecognized below.
    }
    if !header_found {
        return ParseOutcome::Unrecognized("missing_header");
    }

    let mut parsed_rows = 0usize;
    let mut unparsed_rows = 0usize;
    let mut user_apps = BTreeSet::new();
    let mut user_flow_count = 0usize;
    let mut system_processes = BTreeSet::new();
    let mut system_flow_count = 0usize;

    for raw_line in lines {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Ignore trailing legend lines if a future macOS prints them.
        if trimmed.starts_with("Flow flags") || trimmed.starts_with("t:track") {
            break;
        }
        let Some(row) = parse_flow_row(raw_line) else {
            unparsed_rows += 1;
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
        // Skip listeners and dead/nonviable/closed flows.
        if is_listener_or_inactive(row.remote_addr, row.flags, row.local_state, row.remote_state) {
            continue;
        }
        // Skip loopback / link-local / multicast / broadcast destinations.
        if is_non_routable_local_remote(row.remote_addr) {
            continue;
        }

        let norm = normalize_process_name(row.process);
        if norm.is_empty() {
            continue;
        }
        if is_system_process(&norm) {
            system_processes.insert(norm);
            system_flow_count += 1;
        } else {
            user_apps.insert(norm);
            user_flow_count += 1;
        }
    }

    let total_rows = parsed_rows + unparsed_rows;
    if total_rows > 0 && (parsed_rows == 0 || unparsed_rows * 2 > total_rows) {
        return ParseOutcome::Unrecognized("unrecognized_rows");
    }

    ParseOutcome::Parsed {
        user_apps: user_apps.into_iter().collect(),
        user_flow_count,
        system_processes: system_processes.into_iter().collect(),
        system_flow_count,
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

    // Locate Skywalk flags bitmap token (e.g. `tc-q------------_`, `--lq------------_`).
    let flags_idx = tokens
        .iter()
        .enumerate()
        .skip(4)
        .find_map(|(idx, (_, tok))| is_flags_token(tok).then_some(idx))?;

    if flags_idx < 2 {
        return None;
    }
    let flags = tokens[flags_idx].1;

    // Immediately before Flags:
    //   macOS 26/27: `... <NetIf> <Port> <Adv> <Flags>` (Adv is digits or `-`)
    //   macOS 15:    `... <NetIf> <Port> <Flags>`
    let (netif, port_str) = if is_digits(tokens[flags_idx - 1].1)
        && flags_idx >= 3
        && is_digits(tokens[flags_idx - 2].1)
        && is_iface_name(tokens[flags_idx - 3].1)
    {
        (tokens[flags_idx - 3].1, tokens[flags_idx - 2].1)
    } else if (tokens[flags_idx - 1].1 == "-" || is_digits(tokens[flags_idx - 1].1))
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
    // Skip up to 2 optional RTT entries (e.g. `12`, `12ms`, `0.5ms`, `0.22 ms`, `-`).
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
/// literal per arch-guard DESIGN §134.2). Virtual, loopback, tunnel, peer-to-peer
/// and bridge interfaces are excluded.
fn is_physical_interface(netif: &str) -> bool {
    netif
        .strip_prefix("en")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_kernel_task(process: &str) -> bool {
    process == "kernel_task"
        || process.starts_with("kernel_task.")
        || process.starts_with("kernel_task(")
}

fn is_listener_or_inactive(
    remote_addr: &str,
    flags: &str,
    local_state: Option<&str>,
    remote_state: Option<&str>,
) -> bool {
    if remote_addr == "*.*" || remote_addr == "*" || flags.contains('l') {
        return true;
    }
    if flags
        .bytes()
        .any(|b| matches!(b, b'A' | b'N' | b'W' | b'T' | b'D'))
    {
        return true;
    }
    matches!(local_state, Some("CLOSED" | "TIME_WAIT" | "LISTEN"))
        || matches!(remote_state, Some("CLOSED" | "TIME_WAIT"))
}

fn strip_port(addr: &str) -> &str {
    // skywalkctl prints `1.2.3.4.443` or `2001:db8::1.443` or `*.*`.
    match addr.rsplit_once('.') {
        Some((ip, port)) if is_digits(port) || port == "*" => ip,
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
    let outer = raw.split('(').next().unwrap_or(raw).trim();
    let without_pid = match outer.rsplit_once('.') {
        Some((name, pid)) if !name.is_empty() && is_digits(pid) => name,
        _ => outer,
    };
    without_pid.trim().to_owned()
}

/// Classify macOS system daemons (including 16-char `MAXCOMLEN` truncated names
/// observed in `skywalkctl flow -n`) separately from user-launched applications.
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
        "cloudd",
        "apsd",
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
mod tests {
    use super::*;

    fn en_iface(n: u32) -> String {
        format!("en{n}")
    }

    #[test]
    fn parses_macos_27_layout_and_separates_user_vs_system() {
        let iface = en_iface(0);
        let sample = format!(
            "Proto Local Address                                 Remote Address                                InBytes      OutBytes     InPkts/InSPkts     OutPkts/OutSPkts   SvC NetIf    Port Adv Flags             Local State  Remote State Local RTT  Remote RTT Process.PID\n\
             quic4 192.0.2.2.54000                               198.51.100.1.443                              4646         6117         18/0               19/0               BE  {iface}      25   0   tc-q------------_  MULTIPLE     MULTIPLE                           Safari.681\n\
             quic4 192.0.2.2.54001                               198.51.100.2.443                              4646         6117         18/0               19/0               BE  {iface}      26   0   tc-q------------_  MULTIPLE     MULTIPLE                           Google Chrome H.712\n\
             quic4 192.0.2.2.49791                               198.51.100.3.443                              5758         6850         10/0               12/0               BE  {iface}      18   0   tc-q------------_  MULTIPLE     MULTIPLE                           networkservicepr.570\n\
             tcp4  192.0.2.2.52858                               198.51.100.4.443                              1200         3400         5/0                6/0                BE  {iface}      10   0   tc-qwe----------_  ESTABLISHED  ESTABLISHED                        trustd.190(appstored.137)\n\
             tcp4  192.0.2.2.52859                               198.51.100.5.443                              1200         3400         5/0                6/0                BE  {iface}      1    0   tc-qwe----------_  ESTABLISHED  ESTABLISHED                        kernel_task.0(curl.900)\n\
             quic6 *.52606                                       *.*                                           0            0            0/0                0/0                BE  {iface}      9    0   --lq------------_                                                  replicatord.519\n\
             quic6 2001:db8:1::2.58632                           2001:db8:2::1.443                             0            0            0/0                0/0                BE  {iface}      24   0   tc-q------------_  CLOSED       CLOSED                             ClosedApp.100\n\
             quic6 2001:db8:1::2.58633                           2001:db8:2::1.443                             100          200          2/0                3/0                BE  utun4    4    0   tc-q------------_  MULTIPLE     MULTIPLE                           TunnelApp.101\n\
             udp4  192.0.2.2.5353                                224.0.0.251.5353                              100          200          2/0                3/0                BE  {iface}      14   0   tc-q------------_  SINGLE       SINGLE                             mDNSUser.102\n"
        );
        let parsed = parse_skywalk_flows(&sample);
        assert_eq!(
            parsed,
            ParseOutcome::Parsed {
                user_apps: vec!["Google Chrome H".into(), "Safari".into()],
                user_flow_count: 2,
                system_processes: vec!["networkservicepr".into(), "trustd".into()],
                system_flow_count: 2,
            }
        );
    }

    #[test]
    fn parses_macos_15_layout_without_adv_or_rtt() {
        let iface = en_iface(0);
        let sample = format!(
            "Proto Local Address             Remote Address            InBytes  OutBytes InPkts OutPkts SvC NetIf Port Flags             Local State Remote State Process.PID\n\
             quic6 2001:db8:1::2.59794       2001:db8:2::1.443         5051     5227     18     18      BE  {iface}   14   tc-q------------_ MULTIPLE    MULTIPLE     com.apple.WebKit.441\n\
             tcp4  192.0.2.2.60000           198.51.100.9.443          100      200      2      3       BE  {iface}   15   tc-qweN---------_ ESTABLISHED ESTABLISHED  DeadNonviable.442\n"
        );
        let parsed = parse_skywalk_flows(&sample);
        assert_eq!(
            parsed,
            ParseOutcome::Parsed {
                user_apps: vec!["com.apple.WebKit".into()],
                user_flow_count: 1,
                system_processes: vec![],
                system_flow_count: 0,
            }
        );
        let snap = evaluate(FilterState::Empty, parsed);
        assert_eq!(snap.status, ResidualStatus::Detected);
        let notice = snap.panel_notice.unwrap();
        assert!(notice.contains("Safari"), "notice={notice}");
        assert!(notice.contains("退出再打开它就好"), "notice={notice}");
    }

    #[test]
    fn parses_macos_26_layout_with_rtt_values() {
        let iface = en_iface(1);
        let sample = format!(
            "Proto Local Address Remote Address InBytes OutBytes InPkts/InSPkts OutPkts/OutSPkts SvC NetIf Port Adv Flags Local State Remote State Local RTT Remote RTT Process.PID\n\
             quic4 192.0.2.2.50000 198.51.100.10.443 1000 2000 5/0 6/0 BE {iface} 12 0 tc-q------------_ MULTIPLE MULTIPLE 14ms 18ms WeatherWidget.555\n"
        );
        let parsed = parse_skywalk_flows(&sample);
        assert_eq!(
            parsed,
            ParseOutcome::Parsed {
                user_apps: vec![],
                user_flow_count: 0,
                system_processes: vec!["WeatherWidget".into()],
                system_flow_count: 1,
            }
        );
        let snap = evaluate(FilterState::Empty, parsed);
        let notice = snap.panel_notice.unwrap();
        assert!(notice.contains("系统后台"), "notice={notice}");
        assert!(
            !notice.contains("退出再打开"),
            "system-only notice must never ask user to quit system processes: {notice}"
        );
    }

    #[test]
    fn valid_empty_table_is_clear_while_missing_or_garbage_is_unknown() {
        let empty_table = "Proto Local Address Remote Address InBytes OutBytes InPkts/InSPkts OutPkts/OutSPkts SvC NetIf Port Adv Flags Local State Remote State Process.PID\n";
        let clear = evaluate(FilterState::Empty, parse_skywalk_flows(empty_table));
        assert_eq!(clear.status, ResidualStatus::Clear);
        assert_eq!(clear.panel_notice, None);

        let perm_err = "sysctlbyname for buffer length failed: Operation not permitted\n";
        let unk = evaluate(FilterState::Empty, parse_skywalk_flows(perm_err));
        assert_eq!(unk.status, ResidualStatus::Unknown);
        assert!(unk.panel_notice.is_some());

        let garbage = "Proto Local Remote NetIf Port Flags Process\ncompletely broken unparseable line\n";
        let unk2 = evaluate(FilterState::Unknown, parse_skywalk_flows(garbage));
        assert_eq!(unk2.status, ResidualStatus::Unknown);
        assert!(unk2.panel_notice.is_some());

        // When `pf` was ALREADY present before startup, unparseable output does not false-alarm.
        let pf_already = evaluate(FilterState::PfPresent, parse_skywalk_flows(perm_err));
        assert_eq!(pf_already.status, ResidualStatus::Clear);
    }

    #[test]
    fn snapshot_json_contains_no_addresses_ports_or_pids() {
        let iface = en_iface(0);
        let sample = format!(
            "Proto Local Address Remote Address InBytes OutBytes InPkts/InSPkts OutPkts/OutSPkts SvC NetIf Port Adv Flags Local State Remote State Local RTT Remote RTT Process.PID\n\
             quic4 192.0.2.88.54321 198.51.100.77.443 500 600 4/0 5/0 BE {iface} 20 0 tc-q------------_ MULTIPLE MULTIPLE Safari.9876\n\
             quic4 192.0.2.88.54322 198.51.100.78.443 500 600 4/0 5/0 BE {iface} 21 0 tc-q------------_ MULTIPLE MULTIPLE Chrome.9877\n\
             quic4 192.0.2.88.54323 198.51.100.79.443 500 600 4/0 5/0 BE {iface} 22 0 tc-q------------_ MULTIPLE MULTIPLE networkservicepr.9878\n"
        );
        let snap = evaluate(FilterState::Empty, parse_skywalk_flows(&sample));
        let json = serde_json::to_string(&snap).unwrap();
        for forbidden in ["192.0.2.88", "198.51.100.77", "54321", "9876", "9877", "9878"] {
            assert!(!json.contains(forbidden), "leaked {forbidden} in {json}");
        }
        assert!(json.contains("Safari"));
        assert!(json.contains("Chrome"));
        assert!(json.contains("networkservicepr"));
        let notice = snap.panel_notice.as_deref().unwrap();
        assert!(notice.contains("等 2 个程序"), "notice={notice}");
        assert!(notice.contains("另有系统自己的旧连接"), "notice={notice}");
        let vpn_only = snap.notice_vpn_only.as_deref().unwrap();
        assert!(vpn_only.contains("不走 Cisco VPN"), "vpn_only={vpn_only}");
        assert!(!vpn_only.contains("断线保护"), "vpn_only must not mention 断线保护: {vpn_only}");
        let vpn_and_prot = snap.notice_vpn_and_protection.as_deref().unwrap();
        assert!(vpn_and_prot.contains("不走 Cisco VPN，断线保护也拦不住"), "vpn_and_prot={vpn_and_prot}");
        let item = checkup_item(&snap);
        assert!(item.detail.contains("开机时自动打开"), "detail={}", item.detail);
    }

    #[test]
    fn webkit_and_safari_deduplicate_to_one_display_app_name() {
        let iface = en_iface(0);
        let sample = format!(
            "Proto Local Address Remote Address InBytes OutBytes InPkts/InSPkts OutPkts/OutSPkts SvC NetIf Port Adv Flags Local State Remote State Local RTT Remote RTT Process.PID\n\
             quic4 192.0.2.2.50001 198.51.100.1.443 100 200 1/0 1/0 BE {iface} 20 0 tc-q------------_ MULTIPLE MULTIPLE Safari.100\n\
             quic4 192.0.2.2.50002 198.51.100.2.443 100 200 1/0 1/0 BE {iface} 21 0 tc-q------------_ MULTIPLE MULTIPLE com.apple.WebKit.101\n"
        );
        let snap = evaluate(FilterState::Empty, parse_skywalk_flows(&sample));
        assert_eq!(snap.user_display_apps, vec!["Safari".to_owned()]);
        assert_eq!(snap.user_flow_count, 2);
        let notice = snap.panel_notice.as_deref().unwrap();
        assert!(notice.starts_with("Safari 还有"), "should count as 1 app, got: {notice}");
        assert!(!notice.contains("等 2 个程序"), "notice={notice}");
    }

    #[test]
    fn parses_macos_27_spaced_rtt_units_without_corrupting_process_name() {
        let iface = en_iface(0);
        // Real macOS 27 `skywalkctl flow -n` prints RTT with a space before `ms`
        // (e.g. `0.13 ms     0.22 ms`), plus `-` placeholders for missing state/RTT.
        let sample = format!(
            "Proto Local Address                                 Remote Address                                InBytes      OutBytes     InPkts/InSPkts     OutPkts/OutSPkts   SvC NetIf    Port Adv Flags             Local State  Remote State Local RTT  Remote RTT Process.PID\n\
             tcp4  192.0.2.2.50101                               198.51.100.1.443                              1200         900          8/0                7/0                BE  {iface}     10   0 tc-qwe----------_ ESTABLISHED  ESTABLISHED  0.13 ms     0.22 ms parsecd.560\n\
             tcp4  192.0.2.2.50102                               198.51.100.2.443                              800          600          4/0                3/0                BE  {iface}     11   0 tc-qwe----------_ ESTABLISHED  -            -           0.45 ms com.apple.geod.591\n\
             quic4 192.0.2.2.50103                               198.51.100.3.14433                            2400         3600         12/0               14/0               BE  {iface}     14   0 tc-q------------_ MULTIPLE     -            -           -       quic-reminder-pr.888\n\
             tcp4  192.0.2.2.50104                               198.51.100.4.443                              500          500          2/0                2/0                BE  {iface}     15   0 tc-qwe----------_ ESTABLISHED  ESTABLISHED  1.5 ms      2.8 ms  Google Chrome Helper.991\n"
        );
        let snap = evaluate(FilterState::Empty, parse_skywalk_flows(&sample));
        assert_eq!(snap.status, ResidualStatus::Detected);
        assert_eq!(snap.user_display_apps, vec!["Google Chrome".to_owned(), "quic-reminder-pr".to_owned()]);
        assert_eq!(snap.user_flow_count, 2);
        assert_eq!(snap.system_processes, vec!["com.apple.geod".to_owned(), "parsecd".to_owned()]);
        assert_eq!(snap.system_flow_count, 2);
        assert!(!snap.user_apps.iter().any(|a| a.contains("ms")));
    }

    #[test]
    fn filter_state_parser_handles_all_forms() {
        assert_eq!(parse_filter_state(Some("")), FilterState::Empty);
        assert_eq!(parse_filter_state(Some("socket")), FilterState::Empty);
        assert_eq!(parse_filter_state(Some("pf")), FilterState::PfPresent);
        assert_eq!(parse_filter_state(Some("pf,ipf")), FilterState::PfPresent);
        assert_eq!(parse_filter_state(Some("socket pf")), FilterState::PfPresent);
        assert_eq!(parse_filter_state(None), FilterState::Unknown);
    }
}
