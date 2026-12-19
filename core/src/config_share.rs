//! Sharing settings as one commented TOML file (DESIGN §七十五).
//!
//! Export writes the file text itself (fixed order, fixed comments, no
//! configuration value in any comment). Import reads the file, shows what
//! it would add, and computes the new lists: it only adds, never deletes
//! or overwrites what the user already has. Passwords never enter this
//! module unless the user asked for full proxy links on export; on import
//! the proxy links are parsed by the App's own link parser, not here.

mod export;
mod merge;
mod schema;

use serde::{Deserialize, Serialize};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;

pub use export::{export, proxy_link, ExportRequest, ExportResult};
pub use merge::{
    apply, dns_label, preview, Applied, ApplyRequest, CiscoPreview, DirectPreview, EgressPreview,
    GeneralChange, GroupPreview, Item, NewProxy, Preview, PreviewRequest, ProxyPreview,
    ServerPreview, TunnelPreview,
};
pub use schema::{
    parse, rule_ok, FileCisco, FileDirect, FileEgress, FileGeneral, FileProxy, FileServer, ShareFile,
};

pub const KIND: &str = "alwaysconnect-share";
pub const FORMAT: i64 = 2;
const GENERAL_KEYS: [&str; 5] =
    ["drop_protection", "auto_lan", "auto_connect_on_launch", "approval_card", "site_lists_auto_update"];

// MARK: - This Mac's settings, as the App hands them over

#[derive(Deserialize, Serialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Site {
    pub name: String,
    pub domains: Vec<String>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct LocalProxy {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub host: String,
    pub port: i64,
    pub username: Option<String>,
    /// Only present when the user asked for full links.
    pub password: Option<String>,
    pub ports: Option<String>,
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    pub obfs: Option<String>,
    /// Only present when the user asked for full links.
    pub obfs_password: Option<String>,
    pub ech: Option<String>,
    pub up_mbps: Option<i64>,
    pub down_mbps: Option<i64>,
    pub hop_seconds: Option<i64>,
    /// Only present when the user asked for full links (VLESS, TUIC, VMess).
    pub uuid: Option<String>,
    pub public_key: Option<String>,
    pub short_id: Option<String>,
    pub fingerprint: Option<String>,
    pub flow: Option<String>,
    pub method: Option<String>,
    pub alpn: Option<String>,
    pub congestion_control: Option<String>,
    pub udp_relay_mode: Option<String>,
    pub vmess_security: Option<String>,
    pub ws_host: Option<String>,
    /// Only present when full_links is true or path contains no `?` token.
    pub ws_path: Option<String>,
    /// True when this VMess node has a secret (tokenized) WebSocket path stored
    /// in Keychain (`wsPathStamp != nil`). If `ws_path` is absent when exporting
    /// full links, export must fail closed to `{ws_path}` rather than `/`.
    pub ws_path_secret: bool,
    pub vmess_tls: Option<bool>,
    /// The id of the proxy that takes this one's sites when it cannot be reached.
    pub fallback_id: Option<String>,
    /// Trojan: reach the server through the own connection's tunnel when needed.
    pub via_cisco: Option<bool>,
    pub sites: Vec<String>,
    pub exceptions: Vec<String>,
    pub dns: Option<crate::rule_dns::Config>,
}

/// An exit protection rule, in the App's own keys (EgressProtection.Group).
#[derive(Deserialize, Serialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct EgressGroup {
    pub id: u32,
    pub name: String,
    pub enabled: bool,
    pub sites: Vec<String>,
    pub exceptions: Vec<String>,
    pub expect: Vec<String>,
    /// "allow", "whenWrong" or "block".
    pub unverified: String,
    pub dns: Option<crate::rule_dns::Config>,
}

#[derive(Deserialize, Serialize, Default, Clone, Debug, PartialEq)]
#[serde(default)]
pub struct Server {
    /// This Mac's id for the entry; none for an added one.
    pub id: Option<String>,
    pub name: String,
    pub address: String,
    pub cisco_name: Option<String>,
}

impl Server {
    /// What the engine connects to (ServerEntry.target).
    fn target(&self) -> String {
        self.cisco_name.clone().filter(|n| !n.is_empty()).unwrap_or_else(|| self.address.clone())
    }
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Cisco {
    pub servers: Vec<Server>,
    /// The selected server's target.
    pub selected: String,
    pub group: String,
}

#[derive(Deserialize, Serialize, Default, Clone, Copy, Debug, PartialEq)]
#[serde(default)]
pub struct General {
    pub drop_protection: bool,
    pub auto_lan: bool,
    pub auto_connect_on_launch: bool,
    pub approval_card: bool,
    pub site_lists_auto_update: bool,
}

impl General {
    fn get(&self, key: &str) -> bool {
        match key {
            "drop_protection" => self.drop_protection,
            "auto_lan" => self.auto_lan,
            "auto_connect_on_launch" => self.auto_connect_on_launch,
            "approval_card" => self.approval_card,
            _ => self.site_lists_auto_update,
        }
    }
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct Local {
    pub direct_sites: Vec<Site>,
    pub direct_exceptions: Vec<String>,
    pub proxies: Vec<LocalProxy>,
    pub egress: Vec<EgressGroup>,
    pub cisco: Cisco,
    pub general: General,
    /// 「连接」 page: the own connection's DNS and company DNS rules.
    pub tunnel_dns: Option<crate::rule_dns::TunnelConfig>,
}

// MARK: - C ABI (JSON in, JSON out; free with ac_string_free)

fn c_str(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok().map(str::to_string)
}

fn out<T: Serialize>(value: &T) -> *mut c_char {
    serde_json::to_string(value)
        .ok()
        .and_then(|s| CString::new(s).ok())
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

/// ExportRequest in, ExportResult out.
#[no_mangle]
pub extern "C" fn ac_share_export(request: *const c_char) -> *mut c_char {
    let Some(req) = c_str(request).and_then(|s| serde_json::from_str::<ExportRequest>(&s).ok()) else {
        return std::ptr::null_mut();
    };
    out(&export(&req))
}

/// PreviewRequest in, Preview out.
#[no_mangle]
pub extern "C" fn ac_share_preview(request: *const c_char) -> *mut c_char {
    let Some(req) = c_str(request).and_then(|s| serde_json::from_str::<PreviewRequest>(&s).ok()) else {
        return std::ptr::null_mut();
    };
    out(&preview(&req))
}

/// ApplyRequest in, Applied out.
#[no_mangle]
pub extern "C" fn ac_share_apply(request: *const c_char) -> *mut c_char {
    let Some(req) = c_str(request).and_then(|s| serde_json::from_str::<ApplyRequest>(&s).ok()) else {
        return std::ptr::null_mut();
    };
    out(&apply(&req))
}

#[cfg(test)]
mod tests;
