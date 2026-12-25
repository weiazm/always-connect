//! VMess over WebSocket (`vmess://`, Base64 JSON v2) share links and rule-line encoding.

use std::fmt;
use std::net::Ipv4Addr;

use super::{
    base64_decode, base64_encode_std, check_uri_bounds, is_valid_host, is_valid_sni,
    normalize_pin_sha256, normalize_uuid, parse_host_port, parse_query_unique, parse_rule_fields,
    parse_strict_json_object, percent_decode, percent_encode, MAX_FIELD_BYTES,
};

#[derive(Clone, PartialEq, Eq)]
pub struct VmessWsSpec {
    pub host: String,
    pub port: u16,
    pub uuid: String,
    pub security: String,
    pub ws_host: Option<String>,
    pub ws_path: String,
    pub tls: bool,
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    /// Reach the server through the own connection's tunnel when local network cannot.
    pub via_cisco: bool,
}

impl fmt::Debug for VmessWsSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "VMess-{} {}:{} (uuid=***)",
            if self.tls { "WSS" } else { "WS" },
            self.host,
            self.port
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedVmessWs {
    pub host: String,
    pub port: u16,
    pub uuid: Option<String>,
    pub security: String,
    pub ws_host: Option<String>,
    pub ws_path: Option<String>,
    pub tls: bool,
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    pub name: Option<String>,
    pub summary: String,
}

fn valid_security(raw: &str) -> Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "" | "auto" => Ok("auto".to_owned()),
        "aes-128-gcm" | "chacha20-poly1305" | "zero" | "none" => Ok(lower),
        _ => Err(format!("不支持：VMess 加密方式 {raw}")),
    }
}

pub(crate) fn valid_ws_path(raw: &str) -> Result<String, String> {
    let path = if raw.is_empty() { "/" } else { raw };
    if path.len() > MAX_FIELD_BYTES || !path.starts_with('/') {
        return Err("WebSocket 路径必须以 / 开头".into());
    }
    if path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
        return Err("WebSocket 路径含非法字符".into());
    }
    Ok(path.to_owned())
}

pub(crate) fn valid_ws_host(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 || !is_valid_host(trimmed) {
        return Err("WebSocket Host 必须是有效的域名或 IP".into());
    }
    Ok(trimmed.to_owned())
}

pub fn summary(
    host: &str,
    port: u16,
    tls: bool,
    security: &str,
    sni: Option<&str>,
    pin: bool,
) -> String {
    let proto = if tls {
        "VMess-WSS（TLS）"
    } else if matches!(security, "none" | "zero") {
        "VMess-WS（明文，无加密）"
    } else {
        "VMess-WS（无外层 TLS）"
    };
    let mut parts = vec![proto.to_owned(), format!("{host}:{port}")];
    if tls {
        if let Some(sni) = sni.filter(|s| !s.eq_ignore_ascii_case(host)) {
            parts.push(format!("SNI {sni}"));
        }
        if pin {
            parts.push("证书指纹已固定".to_owned());
        }
    }
    parts.join(" · ")
}

fn json_string_field(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => {
            if s.contains('\0') || s.contains('\n') || s.contains('\r') {
                return Err(format!("字段 {key} 含非法控制字符"));
            }
            Ok(Some(s.clone()))
        }
        Some(serde_json::Value::Number(n)) => Ok(Some(n.to_string())),
        Some(_) => Err(format!("字段 {key} 类型不对")),
    }
}

fn json_port_field(obj: &serde_json::Map<String, serde_json::Value>) -> Result<u16, String> {
    match obj.get("port") {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| "端口是 1–65535 之间的数字".to_string()),
        Some(serde_json::Value::String(s)) => s
            .trim()
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| "端口是 1–65535 之间的数字".to_string()),
        _ => Err("VMess 链接缺少有效端口".into()),
    }
}

fn json_aid_field(obj: &serde_json::Map<String, serde_json::Value>) -> Result<u64, String> {
    match obj.get("aid") {
        None | Some(serde_json::Value::Null) => Ok(0),
        Some(serde_json::Value::Number(n)) => n.as_u64().ok_or_else(|| "aid 参数无效".to_string()),
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => Ok(0),
        Some(serde_json::Value::String(s)) => s.trim().parse::<u64>().map_err(|_| "aid 参数无效".to_string()),
        _ => Err("aid 参数无效".into()),
    }
}

/// Parses either standard V2RayN `vmess://<base64(json)>` or the redacted editor display form
/// `vmess://<host>:<port>?...` (without UUID/token path, for editing non-secret fields).
pub fn parse_uri(input: &str) -> Result<ParsedVmessWs, String> {
    let text = check_uri_bounds(input)?;
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err("不是有效的 VMess 链接，应以 vmess:// 开头".into());
    };
    if !scheme.eq_ignore_ascii_case("vmess") {
        return Err(format!("不支持：{scheme}://"));
    }
    let payload = rest.trim();
    if payload.is_empty() {
        return Err("VMess 链接内容为空".into());
    }
    // Redacted editor display form: `vmess://host:port?tls=1&...`
    if payload.contains(':') {
        return parse_display_uri(payload);
    }

    let decoded = base64_decode(payload)
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or_else(|| "VMess 链接的 Base64 内容无效".to_string())?;
    if decoded.len() > 8192 {
        return Err("VMess 配置过长".into());
    }
    let obj = parse_strict_json_object(&decoded)?;
    let obj = &obj;

    // Reject unknown keys and case/alias collisions rather than silently dropping them.
    const ALLOWED: &[&str] = &[
        "v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path",
        "tls", "sni", "alpn", "fp", "pinSHA256", "pinsha256", "allowInsecure", "skip-cert-verify",
    ];
    let mut seen_lower = std::collections::HashSet::new();
    for key in obj.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            return Err(format!("不支持：VMess 字段 {key}"));
        }
        if !seen_lower.insert(key.to_ascii_lowercase()) {
            return Err(format!("参数 {key} 重复出现"));
        }
    }
    if obj.contains_key("allowInsecure") && obj.contains_key("skip-cert-verify") {
        return Err("参数 allowInsecure / skip-cert-verify 重复出现".into());
    }
    for unsupported in ["alpn", "fp"] {
        if let Some(val) = json_string_field(obj, unsupported)? {
            if !val.trim().is_empty() {
                return Err(format!("不支持：VMess 字段 {unsupported}={val}"));
            }
        }
    }

    if let Some(v) = json_string_field(obj, "v")? {
        if !v.is_empty() && v != "2" {
            return Err(format!("不支持：VMess 链接版本 v={v}（仅支持 v2）"));
        }
    }
    let host = json_string_field(obj, "add")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "VMess 链接缺少服务器地址（add）".to_string())?;
    if host.contains(':') {
        return Err("暂不支持 IPv6 服务器地址，请用域名或 IPv4".into());
    }
    if !is_valid_host(&host) {
        return Err("服务器地址只能是域名或 IPv4".into());
    }
    let port = json_port_field(obj)?;
    let uuid_raw = json_string_field(obj, "id")?
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "VMess 链接缺少 UUID（id）".to_string())?;
    let uuid = normalize_uuid(&uuid_raw)?;

    let aid = json_aid_field(obj)?;
    if aid != 0 {
        return Err(format!("不支持：aid={aid}（仅支持 AEAD，要求 aid=0）"));
    }

    let net = json_string_field(obj, "net")?.unwrap_or_default().to_ascii_lowercase();
    if net != "ws" {
        return Err(format!("不支持：net={}（VMess 仅支持 WebSocket：net=ws）", if net.is_empty() { "tcp" } else { &net }));
    }
    let header_type = json_string_field(obj, "type")?.unwrap_or_default().to_ascii_lowercase();
    if !header_type.is_empty() && header_type != "none" {
        return Err(format!("不支持：type={header_type}"));
    }

    let security = valid_security(&json_string_field(obj, "scy")?.unwrap_or_default())?;
    let ws_host = match json_string_field(obj, "host")? {
        Some(h) if !h.trim().is_empty() => Some(valid_ws_host(&h)?),
        _ => None,
    };
    let ws_path = valid_ws_path(&json_string_field(obj, "path")?.unwrap_or_default())?;

    for bad_key in ["allowInsecure", "skip-cert-verify"] {
        match obj.get(bad_key) {
            None | Some(serde_json::Value::Null) | Some(serde_json::Value::Bool(false)) => {}
            Some(serde_json::Value::String(s)) if matches!(s.to_ascii_lowercase().as_str(), "" | "0" | "false") => {}
            Some(serde_json::Value::Number(n)) if n.as_u64() == Some(0) => {}
            _ => return Err("不支持跳过证书校验，自签证书请改用 pinSHA256 指纹".into()),
        }
    }

    let tls_raw = json_string_field(obj, "tls")?.unwrap_or_default().to_ascii_lowercase();
    let tls = match tls_raw.as_str() {
        "" | "none" => false,
        "tls" => true,
        _ => return Err(format!("不支持：tls={tls_raw}（仅支持 tls 或留空）")),
    };

    let mut sni = match json_string_field(obj, "sni")? {
        Some(s) if !s.trim().is_empty() => {
            if !is_valid_sni(&s) {
                return Err("sni 必须是有效的域名".into());
            }
            Some(s)
        }
        _ => None,
    };
    let pin = match json_string_field(obj, "pinSHA256")?.or(json_string_field(obj, "pinsha256")?) {
        Some(p) if !p.trim().is_empty() => Some(normalize_pin_sha256(&p)?),
        _ => None,
    };
    if !tls && (sni.is_some() || pin.is_some()) {
        return Err("明文 WS（未开 TLS）不能同时设置 sni 或 pinSHA256".into());
    }
    if tls {
        if sni.is_none() {
            if let Some(wh) = ws_host.as_deref().filter(|h| is_valid_sni(h)) {
                sni = Some(wh.to_owned());
            }
        }
        if host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin.is_none() {
            return Err("WSS 服务器写成 IP 且没填 sni 时，必须带 pinSHA256 证书指纹".into());
        }
    }
    let name = json_string_field(obj, "ps")?
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    Ok(ParsedVmessWs {
        summary: summary(&host, port, tls, &security, sni.as_deref(), pin.is_some()),
        host,
        port,
        uuid: Some(uuid),
        security,
        ws_host,
        ws_path: Some(ws_path),
        tls,
        sni,
        pin_sha256: pin,
        name,
    })
}

fn parse_display_uri(rest: &str) -> Result<ParsedVmessWs, String> {
    let (rest, name) = match rest.split_once('#') {
        Some((rest, frag)) => {
            let decoded = percent_decode(frag).ok_or_else(|| "链接名称的百分号编码无效".to_string())?;
            let clean = decoded.trim().to_owned();
            (rest, (!clean.is_empty()).then_some(clean))
        }
        None => (rest, None),
    };
    let (authority, query) = match rest.split_once('?') {
        Some((hp, q)) => (hp.trim_end_matches('/'), Some(q)),
        None => (rest.trim_end_matches('/'), None),
    };
    let (uuid, host_port) = match authority.rsplit_once('@') {
        Some(("", _)) => return Err("@ 前面的 UUID 是空的".into()),
        Some((raw_u, hp)) => {
            let decoded = percent_decode(raw_u).ok_or_else(|| "UUID 的百分号编码无效".to_string())?;
            (Some(normalize_uuid(&decoded)?), hp)
        }
        None => (None, authority),
    };
    let (host, port) = parse_host_port(host_port, 0)?;
    if port == 0 {
        return Err("缺端口".into());
    }
    let mut security = "auto".to_owned();
    let mut ws_host = None;
    let mut ws_path = None;
    let mut tls = false;
    let mut sni = None;
    let mut pin = None;
    let mut seen_type = false;
    for (k, v) in parse_query_unique(query)? {
        let lower = v.to_ascii_lowercase();
        match k.to_ascii_lowercase().as_str() {
            "net" => {
                if !matches!(lower.as_str(), "" | "ws") {
                    return Err(format!("不支持：net={v}（VMess 仅支持 WebSocket：net=ws）"));
                }
            }
            "type" | "headertype" => {
                if seen_type {
                    return Err("参数 type / headerType 重复出现".into());
                }
                seen_type = true;
                if !matches!(lower.as_str(), "" | "none") {
                    return Err(format!("不支持：{k}={v}"));
                }
            }
            "alpn" | "fp" => {
                if !v.trim().is_empty() {
                    return Err(format!("不支持：{k}={v}"));
                }
            }
            "scy" => security = valid_security(&v)?,
            "host" => {
                if !v.is_empty() {
                    ws_host = Some(valid_ws_host(&v)?);
                }
            }
            "path" => {
                if !v.is_empty() {
                    ws_path = Some(valid_ws_path(&v)?);
                }
            }
            "tls" => {
                tls = match lower.as_str() {
                    "" | "0" | "false" | "none" => false,
                    "1" | "true" | "tls" => true,
                    _ => return Err(format!("不支持：tls={v}（仅支持 1/true/tls 或 0/false/none）")),
                };
            }
            "sni" => {
                if !v.is_empty() {
                    if !is_valid_sni(&v) {
                        return Err("sni 必须是有效的域名".into());
                    }
                    sni = Some(v);
                }
            }
            "pinsha256" => {
                if !v.is_empty() {
                    pin = Some(normalize_pin_sha256(&v)?);
                }
            }
            _ => return Err(format!("不支持：{k}")),
        }
    }
    if !tls && (sni.is_some() || pin.is_some()) {
        return Err("明文 WS（未开 TLS）不能同时设置 sni 或 pinSHA256".into());
    }
    if tls && host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin.is_none() {
        return Err("WSS 服务器写成 IP 且没填 sni 时，必须带 pinSHA256 证书指纹".into());
    }
    Ok(ParsedVmessWs {
        summary: summary(&host, port, tls, &security, sni.as_deref(), pin.is_some()),
        host,
        port,
        uuid,
        security,
        ws_host,
        ws_path,
        tls,
        sni,
        pin_sha256: pin,
        name,
    })
}

/// Encodes a full VMess JSON v2 share link (used for full config-share export).
pub fn encode_full_uri(
    name: &str,
    host: &str,
    port: u16,
    uuid: &str,
    security: &str,
    ws_host: Option<&str>,
    ws_path: &str,
    tls: bool,
    sni: Option<&str>,
    pin: Option<&str>,
) -> String {
    let mut map = serde_json::Map::new();
    map.insert("v".into(), serde_json::Value::String("2".into()));
    map.insert("ps".into(), serde_json::Value::String(name.into()));
    map.insert("add".into(), serde_json::Value::String(host.into()));
    map.insert("port".into(), serde_json::Value::Number(port.into()));
    map.insert("id".into(), serde_json::Value::String(uuid.into()));
    map.insert("aid".into(), serde_json::Value::Number(0.into()));
    map.insert("scy".into(), serde_json::Value::String(if security.is_empty() { "auto" } else { security }.into()));
    map.insert("net".into(), serde_json::Value::String("ws".into()));
    map.insert("type".into(), serde_json::Value::String("none".into()));
    map.insert("host".into(), serde_json::Value::String(ws_host.unwrap_or("").into()));
    map.insert("path".into(), serde_json::Value::String(ws_path.into()));
    map.insert("tls".into(), serde_json::Value::String(if tls { "tls" } else { "" }.into()));
    if tls {
        if let Some(sni) = sni {
            map.insert("sni".into(), serde_json::Value::String(sni.into()));
        }
        if let Some(pin) = pin {
            map.insert("pinSHA256".into(), serde_json::Value::String(pin.into()));
        }
    }
    let json = serde_json::Value::Object(map).to_string();
    format!("vmess://{}", base64_encode_std(json.as_bytes()))
}

impl VmessWsSpec {
    pub fn parse_rule_line(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        if parts.next()? != "vmess" { return None; }
        let host = percent_decode(parts.next()?)?;
        if !is_valid_host(&host) { return None; }
        let port = parts.next()?.parse::<u16>().ok().filter(|p| *p > 0)?;
        let (mut uuid, mut security, mut ws_host, mut ws_path, mut tls, mut sni, mut pin, mut via_cisco) =
            (None, "auto".to_owned(), None, "/".to_owned(), false, None, None, false);
        let fields = parse_rule_fields(parts, |k| match k {
            "uuid" => Some("uuid"),
            "scy" => Some("scy"),
            "wshost" => Some("wshost"),
            "wspath" => Some("wspath"),
            "tls" => Some("tls"),
            "sni" => Some("sni"),
            "pin" => Some("pin"),
            "cisco" => Some("cisco"),
            _ => None,
        })?;
        for (k, v) in fields {
            match k {
                "uuid" => uuid = Some(normalize_uuid(&v).ok()?),
                "scy" => security = valid_security(&v).ok()?,
                "wshost" => ws_host = Some(valid_ws_host(&v).ok()?),
                "wspath" => ws_path = valid_ws_path(&v).ok()?,
                "tls" => match v.as_str() {
                    "1" => tls = true,
                    "0" => tls = false,
                    _ => return None,
                },
                "sni" if is_valid_sni(&v) => sni = Some(v),
                "pin" => pin = Some(normalize_pin_sha256(&v).ok()?),
                "cisco" if v == "1" => via_cisco = true,
                _ => return None,
            }
        }
        if !tls && (sni.is_some() || pin.is_some()) { return None; }
        if tls && host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin.is_none() { return None; }
        Some(VmessWsSpec {
            host,
            port,
            uuid: uuid?,
            security,
            ws_host,
            ws_path,
            tls,
            sni,
            pin_sha256: pin,
            via_cisco,
        })
    }

    pub fn to_rule_line(&self) -> String {
        let mut fields = vec![
            "vmess".to_owned(),
            percent_encode(&self.host),
            self.port.to_string(),
            format!("uuid={}", percent_encode(&self.uuid)),
            format!("scy={}", percent_encode(&self.security)),
            format!("wspath={}", percent_encode(&self.ws_path)),
        ];
        if let Some(wh) = &self.ws_host { fields.push(format!("wshost={}", percent_encode(wh))); }
        if self.tls { fields.push("tls=1".to_owned()); }
        if let Some(sni) = &self.sni { fields.push(format!("sni={}", percent_encode(sni))); }
        if let Some(pin) = &self.pin_sha256 { fields.push(format!("pin={pin}")); }
        if self.via_cisco { fields.push("cisco=1".to_owned()); }
        fields.join(" ")
    }

    pub fn server_name(&self) -> Option<&str> {
        if !self.tls {
            return None;
        }
        self.sni
            .as_deref()
            .or_else(|| self.ws_host.as_deref().filter(|h| is_valid_sni(h)))
            .or_else(|| self.host.parse::<Ipv4Addr>().is_err().then_some(self.host.as_str()))
    }
}
