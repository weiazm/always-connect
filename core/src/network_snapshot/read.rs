//! Read-only projections for the authenticated diagnostics channel.

use super::{Reason, Snapshot, Store, RUNTIME};
use serde_json::{json, Value};
use std::ffi::{c_char, CStr, CString};
use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

// Keep even an escaped log below the one-MiB control frame limit.
const MAX_LOG_BYTES: u64 = 128 * 1024;
const MAX_LINES: usize = 2000;

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
enum Role { VpnGateway, CachedVpnGateway, Router, LocalDns, ProxyServer }

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
enum Verdict { Selected, Unavailable, Reject, Blackhole }

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
enum Firewall { Login, Block, Connected, Empty, Unavailable }

#[derive(Clone, Copy, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
enum Arp { Resolved, Incomplete, Missing, Unavailable, NoRouter, Reject }

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Summary {
    id: String,
    at: u64,
    reason: Reason,
    after_release: bool,
    paths: Vec<(Role, Verdict)>,
    arp: Arp,
    firewall: Firewall,
    rules: u16,
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_ascii_whitespace().filter_map(|word| word.split_once('='))
        .find(|(name, _)| *name == key).map(|(_, value)| value)
}

fn typed<T: serde::de::DeserializeOwned>(value: &str) -> Option<T> {
    serde_json::from_value(Value::String(value.into())).ok()
}

fn summary(snap: &Snapshot) -> Option<Summary> {
    let mut lines = snap.text.lines();
    let reason = typed(field(lines.next()?, "reason")?)?;
    let mut report = Summary { id: snap.id.clone(), at: snap.at_ms / 1000, reason, after_release: false, paths: Vec::new(),
        arp: Arp::Unavailable, firewall: Firewall::Unavailable, rules: 0 };
    for line in lines {
        if line.starts_with("path ") && report.paths.len() < 24 {
            let Some(role) = field(line, "role").and_then(typed) else { continue };
            let verdict = if field(line, "reject") == Some("true") { Verdict::Reject }
                else if field(line, "blackhole") == Some("true") { Verdict::Blackhole }
                else if field(line, "result") == Some("unavailable") { Verdict::Unavailable }
                else { Verdict::Selected };
            report.paths.push((role, verdict));
        } else if line.starts_with("pf ") {
            report.firewall = field(line, "kind").and_then(typed).unwrap_or(Firewall::Unavailable);
            report.rules = field(line, "rules").and_then(|value| value.parse().ok()).unwrap_or(0);
        } else if let Some(value) = line.strip_prefix("router-arp=") {
            report.arp = match value.split_ascii_whitespace().next() {
                Some("present") if field(value, "reject") == Some("true") => Arp::Reject,
                Some("present") if field(value, "resolved") == Some("true") => Arp::Resolved,
                Some("present") => Arp::Incomplete,
                Some("missing") => Arp::Missing,
                Some("no-router") => Arp::NoRouter,
                _ => Arp::Unavailable,
            };
        } else if line == "recent-release=true" {
            report.after_release = true;
        }
    }
    Some(report)
}

pub(crate) fn sanitized_summaries(value: &Value) -> Vec<Value> {
    value.as_array().into_iter().flatten().take(5).filter_map(|value| {
        let report = serde_json::from_value::<Summary>(value.clone()).ok()?;
        if valid_id(&report.id) && report.paths.len() <= 24 { serde_json::to_value(report).ok() } else { None }
    }).collect()
}

fn snapshots(last: usize, id: Option<&str>) -> Vec<Snapshot> {
    RUNTIME.get().and_then(|runtime| Store::open(&runtime.support).ok())
        .map_or_else(Vec::new, |store| store.snapshots(last, id))
}

fn log_lines(path: &Path, since: u64) -> Vec<String> {
    let Ok(mut file) = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC).open(path) else { return Vec::new() };
    let Ok(metadata) = file.metadata() else { return Vec::new() };
    if !metadata.is_file() || metadata.uid() != unsafe { libc::geteuid() } { return Vec::new(); }
    let offset = metadata.len().saturating_sub(MAX_LOG_BYTES);
    if file.seek(SeekFrom::Start(offset)).is_err() { return Vec::new(); }
    let mut bytes = Vec::new();
    if file.take(MAX_LOG_BYTES).read_to_end(&mut bytes).is_err() { return Vec::new(); }
    let text = String::from_utf8_lossy(&bytes);
    let text = if offset != 0 { text.split_once('\n').map_or("", |(_, tail)| tail) } else { text.as_ref() };
    let threshold = crate::relay_log::stamp(since);
    let mut snapshot = false;
    let mut lines = std::collections::VecDeque::new();
    for line in text.lines() {
        let include = if let Some((time, body)) = line.get(..20).zip(line.get(21..)).filter(|(time, _)| time.ends_with('Z')) {
            let recent = time >= threshold.as_str();
            snapshot = recent && body.starts_with("[snapshot] id=");
            recent
        } else {
            let open = snapshot;
            if line.starts_with("[snapshot] end id=") { snapshot = false; }
            open
        };
        if include {
            if lines.len() == MAX_LINES { lines.pop_front(); }
            lines.push_back(line.to_owned());
        }
    }
    lines.into()
}

pub(super) fn recent_arp_failures(interface: &str) -> u64 {
    let since = (super::now_ms() / 1000).saturating_sub(600);
    log_lines(Path::new("/Library/Logs/AlwaysConnect/helper.log"), since).iter().filter(|line| {
        line.get(21..).is_some_and(|message| message.starts_with("[net] router-arp-failure ") && field(message, "if") == Some(interface))
    }).filter_map(|line| field(line, "count").and_then(|count| count.parse::<u64>().ok())).fold(0, u64::saturating_add)
}

fn valid_id(id: &str) -> bool {
    id.len() == 8 && id.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn seconds(text: &str) -> Option<u64> {
    let (number, suffix) = text.split_at_checked(text.len().checked_sub(1)?)?;
    let multiplier = match suffix { "s" => 1, "m" => 60, "h" => 3600, "d" => 86400, _ => return None };
    number.parse::<u64>().ok()?.checked_mul(multiplier).filter(|seconds| (1..=30 * 86400).contains(seconds))
}

fn present(snapshot: &Snapshot, full: bool, redact: bool) -> Value {
    let safe = summary(snapshot).and_then(|summary| serde_json::to_value(summary).ok());
    if redact { return safe.unwrap_or(Value::Null); }
    if full {
        json!({"id": snapshot.id, "at": snapshot.at_ms / 1000, "text": snapshot.text, "summary": safe})
    } else {
        safe.unwrap_or(Value::Null)
    }
}

fn reply(action: &str, args: &Value, helper: bool) -> Value {
    let redact = args["redact"].as_bool().unwrap_or(false);
    match action {
        #[cfg(target_os = "macos")]
        "router" => serde_json::to_value(super::system::router_check(helper)).unwrap_or(Value::Null),
        "pre-protection-flows" if helper => {
            serde_json::to_value(crate::skywalk_residuals::refresh_now()).unwrap_or(Value::Null)
        }
        "pre-protection-checkup" if helper => {
            serde_json::to_value(crate::skywalk_residuals::checkup_item_fresh()).unwrap_or(Value::Null)
        }
        "summary" if helper => {
            let route_ledger = RUNTIME.get().map(|runtime| {
                let boot = crate::route_owner::current_boot_session();
                crate::route_owner::sanitized_summary(&runtime.support, &boot)
            });
            json!({
                "incidents": snapshots(5, None).iter().filter_map(summary).collect::<Vec<_>>(),
                "events": crate::event_history::list(),
                "routeLedger": route_ledger,
            })
        }
        "diag.snapshot" if helper => {
            let result = super::start(Reason::Manual).and_then(|done| done.recv_timeout(Duration::from_millis(2450)).ok()).flatten();
            result.as_ref().map_or_else(|| json!({"error": "暂未采到新现场，已有限频或采集正在进行。"}), |snapshot| present(snapshot, true, redact))
        }
        "diag.incidents" if helper => {
            let id = args["id"].as_str();
            if id.is_some_and(|id| !valid_id(id)) { return json!({"error": "现场编号须为 8 位十六进制数。"}); }
            let last = args["last"].as_i64().unwrap_or(5).clamp(1, 20) as usize;
            let items = snapshots(last, id);
            if id.is_some() {
                return items.first().map_or_else(|| json!({"error": "找不到这个现场。"}), |snapshot| present(snapshot, true, redact));
            }
            json!({"incidents": items.iter().map(|snapshot| present(snapshot, false, redact)).collect::<Vec<_>>()})
        }
        "logs" => {
            let source = args["source"].as_str().unwrap_or("helper");
            let Some(seconds) = seconds(args["since"].as_str().unwrap_or("10m")) else { return json!({"error": "时间窗示例：10m、1h。"}); };
            let since = (super::now_ms() / 1000).saturating_sub(seconds);
            let path = match (helper, source) {
                (true, "helper") => Some(PathBuf::from("/Library/Logs/AlwaysConnect/helper.log")),
                (false, "relay") => crate::relay_log::path(),
                (false, "app") => crate::relay_log::app_path(),
                _ => return json!({"error": "不支持的日志来源。"}),
            };
            let lines = if redact {
                crate::event_history::list().iter().filter(|entry| entry.at >= since)
                    .map(crate::event_history::format_entry).collect()
            } else {
                path.as_deref().map_or_else(Vec::new, |path| log_lines(path, since))
            };
            json!({"source": source, "lines": lines})
        }
        _ => json!({"error": "不支持的诊断操作。"}),
    }
}

#[no_mangle]
pub unsafe extern "C" fn ac_observability_read(action: *const c_char, args: *const c_char, helper: u32) -> *mut c_char {
    if action.is_null() || args.is_null() { return std::ptr::null_mut(); }
    let Ok(action) = unsafe { CStr::from_ptr(action) }.to_str() else { return std::ptr::null_mut() };
    let args = unsafe { CStr::from_ptr(args) }.to_bytes();
    if args.len() > 2048 { return std::ptr::null_mut(); }
    let Ok(args) = serde_json::from_slice::<Value>(args) else { return std::ptr::null_mut() };
    CString::new(reply(action, &args, helper != 0).to_string()).map_or(std::ptr::null_mut(), CString::into_raw)
}
