//! HTTPS probe requests and trace responses for exit protection.

use super::EgressPath;
use crate::egress_gate::evidence_clock_ms;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::Arc;

const PROBE_TIMEOUT_MS: u64 = 2_400;

/// One HTTPS exchange for the platform hook to carry out through the tunnel.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ProbeRequest {
    pub host: String,
    /// The checked connection's destination; TLS and HTTP keep the site name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub connect_ip: Option<IpAddr>,
    pub port: u16,
    /// The full HTTP/1.1 request bytes (UTF-8 text).
    pub request: String,
    /// ALPN list: `http/1.1` plus the gate's marker.
    pub alpn: Vec<String>,
    /// Tunnel interface to bind to.
    pub interface: String,
    pub timeout_ms: u64,
}

/// Raw response bytes, or None (connect/TLS/timeout failure). The second
/// argument receives the address actually connected to.
pub type ProbeHook = Arc<dyn Fn(&ProbeRequest, &mut Option<IpAddr>) -> Option<Vec<u8>> + Send + Sync>;

/// What one probe saw for one site at one server.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct Observation {
    pub host: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_address: Option<IpAddr>,
    pub country: Option<String>,
    pub ip: Option<String>,
    pub error: Option<String>,
    /// Set on a wrong-country observation the user may approve.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    /// Which road produced this observation ("cisco", "proxy:<n>", "local"; §71).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip)]
    pub evidence_at_ms: Option<u64>,
}

pub fn valid_host(host: &str) -> bool {
    host.len() <= 253 && host.trim_end_matches('.').split('.').all(|label|
        !label.is_empty() && label.len() <= 63
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// The site's own trace page (§66.4): `GET https://{host}/cdn-cgi/trace`.
pub fn trace_request(host: &str) -> String {
    format!("GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\nConnection: close\r\n\r\n")
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub fn parse_response(raw: &[u8]) -> Option<Response> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let headers: Vec<(String, String)> = lines.filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    let mut body = raw[end + 4..].to_vec();
    if !body.is_empty() && headers.iter().any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked")) {
        body = dechunk(&body)?;
    }
    Some(Response { status, headers, body })
}

fn dechunk(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut p = 0;
    loop {
        let line_end = p + b.get(p..)?.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&b[p..line_end]).ok()?.split(';').next()?.trim(), 16).ok()?;
        p = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        out.extend_from_slice(b.get(p..p + size)?);
        p += size + 2;
    }
}

/// Country (`loc=`) and exit address (`ip=`) from a trace answer.
pub fn read_trace(resp: &Response) -> Result<(String, Option<String>), String> {
    if resp.status >= 400 {
        return Err(format!("网站回答 {}", resp.status));
    }
    let text = String::from_utf8_lossy(&resp.body);
    let value = |key: &str| text.lines().find_map(|l| l.split_once('=').filter(|(k, _)| k.trim() == key).map(|(_, v)| v.trim().to_owned()));
    let code = value("loc").ok_or("回答里没有国家信息")?.to_ascii_uppercase();
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!("不认识的国家代码 {code}"));
    }
    Ok((code, value("ip").filter(|s| s.parse::<IpAddr>().is_ok())))
}

/// Probe `host` at the checked server `ip` through the tunnel.
pub(super) fn probe(hook: &ProbeHook, host: &str, ip: IpAddr, marker: &str, interface: &str) -> Observation {
    let mut obs = Observation { host: host.into(), peer_address: Some(ip), path: Some(EgressPath::Cisco.wire()), ..Default::default() };
    if host.is_empty() {
        obs.error = Some("看不到网站名".into());
        return obs;
    }
    let mut alpn = vec!["http/1.1".to_string()];
    if !marker.is_empty() {
        alpn.push(marker.into());
    }
    let req = ProbeRequest {
        host: host.into(), connect_ip: Some(ip), port: 443, request: trace_request(host), alpn,
        interface: interface.into(), timeout_ms: PROBE_TIMEOUT_MS,
    };
    let mut peer = None;
    let raw = hook(&req, &mut peer);
    // The exit is what the answer says at the moment it arrived (§66.31:
    // stamping the start made a reused result look up to a probe's
    // duration older, and the gate dropped connections on the real Mac).
    let answered_at = evidence_clock_ms();
    if peer.is_some_and(|peer| peer != ip) {
        obs.error = Some("探测对端与指定地址不符".into());
        return obs;
    }
    match raw.as_deref().and_then(parse_response) {
        None => obs.error = Some("连不上或没有回答".into()),
        Some(resp) => match read_trace(&resp) {
            Ok((country, exit)) => {
                obs.evidence_at_ms = answered_at;
                obs.country = Some(country);
                obs.ip = exit;
            }
            Err(e) => obs.error = Some(e),
        },
    }
    obs
}
