//! Durable incident metadata shared by the App and the background service.
//! Producers pass enums and numeric fields. Free-form diagnostics, addresses
//! and process output never enter this file.

use crate::network_snapshot::store::Store;
use std::ffi::{c_char, CStr, CString};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const FILE: &CStr = c"events.jsonl";
const MAX_BYTES: usize = 256 * 1024;
const MAX_ENTRIES: usize = 500;
const MAX_AGE: u64 = 14 * 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
#[repr(u32)]
pub(crate) enum Code {
    LoginStart = 1,
    RelayReady,
    GatewayConnected,
    ApprovalWaiting,
    ApprovalAccepted,
    TunnelReady,
    GatewayUnreachable,
    HandshakeTimeout,
    AuthenticationRejected,
    ApprovalTimeout,
    CertificateRejected,
    Dropped,
    Recovered,
    Disconnected,
    GuardLogin,
    GuardConnected,
    GuardBlock,
    GuardRelease,
    GuardFailed,
    ProxyUnreachable,
    ProxyRebuilt,
    DnsFailed,
    DnsRecovered,
    NetworkIncident,
    ServiceStarted,
    ServiceReplaced,
    ServiceForcedProcess,
    XpcDisconnected,
    RestoreComplete,
    RestoreCancelled,
    RestoreFailed,
    DropProtectionEnabled,
    DropProtectionDisabled,
    EgressProtectionEnabled,
    EgressProtectionDisabled,
    SplitProxyEnabled,
    SplitProxyDisabled,
    RestoreStarted,
    LoginPreparationFailed,
    LoginTransportFailed,
}

const APP_CODES: &[(u32, Code)] = &[
    (1, Code::LoginStart), (2, Code::RelayReady), (3, Code::GatewayConnected),
    (4, Code::ApprovalWaiting), (5, Code::ApprovalAccepted), (6, Code::TunnelReady),
    (7, Code::GatewayUnreachable), (8, Code::HandshakeTimeout), (9, Code::AuthenticationRejected),
    (10, Code::ApprovalTimeout), (11, Code::CertificateRejected), (12, Code::Dropped),
    (13, Code::Recovered), (14, Code::Disconnected), (25, Code::ServiceStarted), (26, Code::ServiceReplaced), (27, Code::ServiceForcedProcess),
    (28, Code::XpcDisconnected), (29, Code::RestoreComplete), (30, Code::RestoreCancelled),
    (31, Code::RestoreFailed), (32, Code::DropProtectionEnabled), (33, Code::DropProtectionDisabled),
    (34, Code::EgressProtectionEnabled), (35, Code::EgressProtectionDisabled),
    (36, Code::SplitProxyEnabled), (37, Code::SplitProxyDisabled),
    (38, Code::RestoreStarted),
    (39, Code::LoginPreparationFailed),
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Detail {
    VpnGateway,
    HostUnreachable,
    NetworkUnreachable,
    Panel,
    Cli,
    OnDemand,
    Quit,
    Upgrade,
    User,
    AppGone,
    Reboot,
    LocalDns,
    TunnelDns,
    ProxyDns,
    Openconnect,
    Hysteria,
    RouterArpFailure,
    AddressConflict,
    AddressDeleted,
    GatewayProbe,
    GatewayUnreachable,
    ProxyUnreachable,
    DnsUnreachable,
    RelayUnreachable,
    AfterRelease,
    UpdateBefore,
    UpdateAfter,
    ManualCapture,
    CredentialUnavailable,
    RelayUnavailable,
    ServiceUnavailable,
    ConnectionRefused,
    ConnectionTimeout,
    Other,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub at: u64,
    pub code: Code,
    pub detail: Option<Detail>,
    pub attempt: Option<u32>,
    pub index: Option<u16>,
    pub count: u32,
}

struct Writer {
    dir: PathBuf,
    tx: mpsc::SyncSender<Message>,
}

enum Message {
    Event(Entry),
    Flush(mpsc::SyncSender<()>),
}

static WRITER: OnceLock<Option<Writer>> = OnceLock::new();
static ATTEMPT: AtomicU32 = AtomicU32::new(0);
static RELAY_FAILURES: AtomicU32 = AtomicU32::new(0);

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs())
}

pub(crate) fn attempt() -> Option<u32> {
    let value = ATTEMPT.load(Ordering::Relaxed);
    (value != 0).then_some(value)
}

pub(crate) fn suffix() -> String {
    attempt().map_or_else(String::new, |id| format!(" attempt={id:08x}"))
}

fn start(dir: PathBuf) -> Option<Writer> {
    let (tx, rx) = mpsc::sync_channel::<Message>(128);
    let target = dir.clone();
    std::thread::Builder::new().name("ac-event-history".into()).stack_size(128 * 1024).spawn(move || {
        while let Ok(first) = rx.recv() {
            let mut events = Vec::new();
            let mut flushes = Vec::new();
            for message in std::iter::once(first).chain(rx.try_iter().take(127)) {
                match message {
                    Message::Event(row) => events.push(row),
                    Message::Flush(done) => flushes.push(done),
                }
            }
            if !events.is_empty() { let _ = write(&target, events, now()); }
            for flushed in flushes { let _ = flushed.send(()); }
        }
    }).ok()?;
    Some(Writer { dir, tx })
}

fn write(dir: &Path, entries: impl IntoIterator<Item = Entry>, now: u64) -> io::Result<()> {
    let store = Store::open_history(dir)?;
    store.lock()?;
    let mut history = decode(&store.read(FILE, MAX_BYTES).unwrap_or_default(), now);
    for entry in entries {
        if entry.at > now || now - entry.at > MAX_AGE { continue; }
        if let Some(position) = history.iter().rposition(|prior| {
            entry.at.checked_sub(prior.at).is_some_and(|delta| delta < 60) && prior.code == entry.code
                && prior.attempt == entry.attempt && prior.index == entry.index && prior.detail == entry.detail
        }) {
            let prior = history.remove(position);
            history.push(Entry { count: prior.count.saturating_add(entry.count), ..entry });
        } else {
            history.push(entry);
        }
    }
    history.sort_by_key(|entry| entry.at);
    let mut lines = history.into_iter().rev().take(MAX_ENTRIES)
        .map(|entry| serde_json::to_vec(&entry)).collect::<Result<Vec<_>, _>>()?;
    let mut total = 0;
    lines.retain(|line| {
        total += line.len() + 1;
        total <= MAX_BYTES
    });
    let mut bytes = Vec::new();
    for line in lines.into_iter().rev() {
        bytes.extend_from_slice(&line);
        bytes.push(b'\n');
    }
    store.write_atomic(FILE, &bytes)
}

fn decode(bytes: &[u8], now: u64) -> Vec<Entry> {
    bytes.split(|byte| *byte == b'\n').filter_map(|line| serde_json::from_slice::<Entry>(line).ok())
        .filter(|entry| entry.count != 0 && entry.at <= now && now - entry.at <= MAX_AGE)
        .rev().take(MAX_ENTRIES).collect::<Vec<_>>().into_iter().rev().collect()
}

pub(crate) fn record(code: Code, detail: Option<Detail>, index: Option<u16>) {
    let Some(Some(writer)) = WRITER.get() else { return };
    let _ = writer.tx.try_send(Message::Event(Entry { at: now(), code, detail, index, attempt: attempt(), count: 1 }));
}

fn flush(writer: &Writer) {
    let (done, reply) = mpsc::sync_channel(1);
    if writer.tx.try_send(Message::Flush(done)).is_ok() {
        let _ = reply.recv_timeout(std::time::Duration::from_millis(350));
    }
}

pub(crate) fn list() -> Vec<Entry> {
    let Some(Some(writer)) = WRITER.get() else { return Vec::new() };
    flush(writer);
    Store::open_history(&writer.dir).and_then(|store| store.read(FILE, MAX_BYTES))
        .map_or_else(|_| Vec::new(), |bytes| decode(&bytes, now()))
}

pub(crate) fn sanitized(values: &serde_json::Value) -> Vec<Entry> {
    let now = now();
    values.as_array().into_iter().flatten().take(MAX_ENTRIES).filter_map(|value| {
        let row = serde_json::from_value::<Entry>(value.clone()).ok()?;
        (row.count != 0 && row.at <= now && now - row.at <= MAX_AGE).then_some(row)
    }).collect()
}

pub(crate) fn format_entry(entry: &Entry) -> String {
    let item = serde_json::to_value(entry).unwrap_or_default();
    let mut line = format!("{} {}", crate::relay_log::stamp(entry.at), item["code"].as_str().unwrap_or("unknown"));
    match entry.detail {
        Some(Detail::HostUnreachable) => line.push_str(" errno=EHOSTUNREACH"),
        Some(Detail::NetworkUnreachable) => line.push_str(" errno=ENETUNREACH"),
        Some(Detail::ConnectionRefused) => line.push_str(" errno=ECONNREFUSED"),
        Some(Detail::ConnectionTimeout) => line.push_str(" errno=ETIMEDOUT"),
        _ => if let Some(detail) = item["detail"].as_str() { line.push_str(&format!(" role={detail}")); },
    }
    if let Some(index) = entry.index { line.push_str(&format!(" index={index}")); }
    if let Some(id) = entry.attempt { line.push_str(&format!(" attempt={id:08x}")); }
    line.push_str(&format!(" count={}", entry.count));
    line
}

#[no_mangle]
pub unsafe extern "C" fn ac_event_history_init(path: *const c_char) {
    if path.is_null() { return; }
    let Ok(path) = unsafe { CStr::from_ptr(path) }.to_str() else { return };
    let _ = WRITER.get_or_init(|| start(path.into()));
}

#[no_mangle]
pub extern "C" fn ac_event_history_attempt(id: u32) {
    ATTEMPT.store(id, Ordering::Relaxed);
    RELAY_FAILURES.store(0, Ordering::Relaxed);
}

#[no_mangle]
pub extern "C" fn ac_event_history_current_attempt() -> u32 {
    attempt().unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn ac_event_history_relay_failure(id: u32, detail: u32) -> u32 {
    if id == 0 || attempt() != Some(id) { return 0; }
    let problem = match detail {
        6 => Detail::HostUnreachable, 7 => Detail::NetworkUnreachable,
        _ => { RELAY_FAILURES.store(0, Ordering::Relaxed); return 0; }
    };
    record(Code::GatewayUnreachable, Some(problem), None);
    u32::from(RELAY_FAILURES.fetch_add(1, Ordering::Relaxed) == 2)
}

#[no_mangle]
pub extern "C" fn ac_event_history_record(code: u32, detail: u32) {
    let Some((_, code)) = APP_CODES.iter().find(|(value, _)| *value == code) else { return };
    let detail = match detail {
        1 => Some(Detail::Panel), 2 => Some(Detail::Cli), 3 => Some(Detail::OnDemand), 4 => Some(Detail::Quit),
        5 => Some(Detail::Upgrade), 6 => Some(Detail::HostUnreachable), 7 => Some(Detail::NetworkUnreachable),
        8 => Some(Detail::Openconnect), 9 => Some(Detail::Hysteria), 10 => Some(Detail::Other),
        11 => Some(Detail::CredentialUnavailable), 12 => Some(Detail::RelayUnavailable),
        13 => Some(Detail::ServiceUnavailable), _ => None,
    };
    record(*code, detail, None);
    if unsafe { libc::geteuid() } != 0 {
        let entry = Entry { at: now(), code: *code, detail, index: None, attempt: None, count: 1 };
        let text = format_entry(&entry);
        crate::relay_log::write_app(text.split_once(' ').map_or(text.as_str(), |(_, message)| message));
    }
}

#[no_mangle]
pub extern "C" fn ac_event_history_list() -> *mut c_char {
    CString::new(serde_json::to_string(&list()).unwrap_or_else(|_| "[]".into())).map_or(std::ptr::null_mut(), CString::into_raw)
}

#[no_mangle]
pub extern "C" fn ac_event_history_flush() {
    if let Some(Some(writer)) = WRITER.get() { flush(writer); }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_counts_and_survives_reopening_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let at = 2 * MAX_AGE;
        let event = Entry { at, code: Code::GatewayUnreachable, attempt: Some(17),
            detail: Some(Detail::NetworkUnreachable), index: None, count: 1 };
        write(dir.path(), [event.clone(), Entry { at: 1, ..event.clone() }], at).unwrap();
        write(dir.path(), [Entry { at: at + 2, ..event }], at + 2).unwrap();
        let store = Store::open_history(dir.path()).unwrap();
        let entries = decode(&store.read(FILE, MAX_BYTES).unwrap(), at + 2);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].count, 2);
        assert!(format_entry(&entries[0]).contains("attempt=00000011"));
    }

    #[test]
    fn bounds_entries_and_rejects_untyped_details() {
        let dir = tempfile::tempdir().unwrap();
        let at = MAX_AGE;
        write(dir.path(), (0..600).map(|id| Entry { at, code: Code::LoginStart, attempt: Some(id), detail: None,
            index: None, count: 1 }), at).unwrap();
        let store = Store::open_history(dir.path()).unwrap();
        let raw = store.read(FILE, MAX_BYTES).unwrap();
        let entries = decode(&raw, at);
        assert_eq!(entries.len(), 500);
        assert_eq!(entries[0].attempt, Some(100));
        let injected = serde_json::json!([
            {"at": now(), "code": "gateway-unreachable", "detail": "203.0.113.4", "attempt": null, "index": null, "count": 1},
            {"at": now(), "code": "gateway-unreachable", "detail": null, "host": "private.example", "count": 1},
        ]);
        assert!(sanitized(&injected).is_empty());
    }
}
