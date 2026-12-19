//! Shared URI parsing, validation, encoding, and redaction helpers for all
//! managed split-proxy protocols (spec/sing-box-proxy.md §1, §2.1).

pub mod anytls;
pub mod hysteria2;
pub mod ss2022;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;

use std::collections::HashSet;
use std::net::Ipv4Addr;

pub const MAX_URI_BYTES: usize = 8192;
pub const MAX_FIELD_BYTES: usize = 1024;
pub const MAX_ECH_BYTES: usize = 4096;

pub(crate) fn check_uri_bounds(input: &str) -> Result<&str, String> {
    if input.len() > MAX_URI_BYTES {
        return Err("代理链接太长".into());
    }
    if input.contains('\0') || input.contains('\n') || input.contains('\r') {
        return Err("代理链接含非法换行或空字符".into());
    }
    Ok(input.trim())
}

pub(crate) fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.contains('\0') || decoded.contains('\n') || decoded.contains('\r') {
        return None;
    }
    Some(decoded)
}

pub fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for &b in text.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Decodes standard or URL-safe Base64 (with or without padding).
pub(crate) fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let clean = input.trim();
    if clean.is_empty() || clean.len() > MAX_URI_BYTES {
        return None;
    }
    let bytes = clean.as_bytes();
    let mut vals = Vec::with_capacity(bytes.len());
    let mut pad = 0usize;
    for &b in bytes {
        if b == b'=' {
            pad += 1;
            continue;
        }
        if pad > 0 {
            return None;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    if pad > 2 || (pad > 0 && (vals.len() + pad) % 4 != 0) || vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let a = vals[i];
        let b = vals[i + 1];
        let c = vals[i + 2];
        let d = vals[i + 3];
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
        i += 4;
    }
    match vals.len() - i {
        0 => {}
        2 => {
            let (a, b) = (vals[i], vals[i + 1]);
            out.push((a << 2) | (b >> 4));
        }
        3 => {
            let (a, b, c) = (vals[i], vals[i + 1], vals[i + 2]);
            out.push((a << 2) | (b >> 4));
            out.push((b << 4) | (c >> 2));
        }
        _ => return None,
    }
    Some(out)
}

pub(crate) fn base64_encode_std(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

pub(crate) fn hex_decode_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

pub(crate) fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

pub(crate) fn is_valid_sni(text: &str) -> bool {
    is_valid_host(text) && text.parse::<Ipv4Addr>().is_err()
}

pub(crate) fn is_valid_secret(text: &str) -> bool {
    !text.is_empty() && text.len() <= MAX_FIELD_BYTES && !text.contains('\0') && !text.contains('\n') && !text.contains('\r')
}

/// Validates a canonical 36-character UUID (8-4-4-4-12 hex).
pub(crate) fn normalize_uuid(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() != 36 {
        return Err("UUID 格式不对，应为 8-4-4-4-12 形式".into());
    }
    for (i, &b) in bytes.iter().enumerate() {
        let is_dash = matches!(i, 8 | 13 | 18 | 23);
        if is_dash {
            if b != b'-' {
                return Err("UUID 格式不对，应为 8-4-4-4-12 形式".into());
            }
        } else if !b.is_ascii_hexdigit() {
            return Err("UUID 格式不对，应为 8-4-4-4-12 形式".into());
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates a Hysteria2 port specification (`443`, `443,5000-6000`, `20000-50000`).
pub fn parse_ports(spec: &str) -> Result<(u16, bool), String> {
    if spec.is_empty() || spec.len() > 128 {
        return Err("端口格式不对，例如 443 或 20000-50000".into());
    }
    let mut first: Option<u16> = None;
    let mut hopping = false;
    let mut segments = 0usize;
    for part in spec.split(',') {
        segments += 1;
        if part.is_empty() || segments > 32 {
            return Err("端口格式不对，例如 443 或 443,5000-6000".into());
        }
        if let Some((a, b)) = part.split_once('-') {
            if b.contains('-') {
                return Err("端口范围格式不对，应为 起始-结束".into());
            }
            let start: u16 = a.parse().ok().filter(|&p| p > 0)
                .ok_or_else(|| "端口是 1–65535 之间的数字".to_string())?;
            let end: u16 = b.parse().ok().filter(|&p| p > 0)
                .ok_or_else(|| "端口是 1–65535 之间的数字".to_string())?;
            if start > end {
                return Err(format!("端口范围 {start}-{end} 的起始端口大于结束端口"));
            }
            if first.is_none() {
                first = Some(start);
            }
            if start != end {
                hopping = true;
            }
        } else {
            let p: u16 = part.parse().ok().filter(|&p| p > 0)
                .ok_or_else(|| "端口是 1–65535 之间的数字".to_string())?;
            if first.is_none() {
                first = Some(p);
            }
        }
    }
    if segments > 1 {
        hopping = true;
    }
    Ok((first.unwrap_or(443), hopping))
}

/// Checks whether a numeric port matches a port spec (`443` or `443,20000-50000`).
pub fn port_in_spec(spec: &str, port: u16) -> bool {
    for part in spec.split(',') {
        if let Some((a, b)) = part.split_once('-') {
            if let (Ok(s), Ok(e)) = (a.parse::<u16>(), b.parse::<u16>()) {
                if s <= port && port <= e {
                    return true;
                }
            }
        } else if part.parse::<u16>().ok() == Some(port) {
            return true;
        }
    }
    false
}

/// Normalizes a SHA-256 certificate pin (`AA:BB:...`, `sha256/...`, or plain hex)
/// into 64 lowercase hex characters.
pub fn normalize_pin_sha256(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("sha256/")
        .or_else(|| trimmed.strip_prefix("SHA256/"))
        .unwrap_or(trimmed);
    let hex: String = stripped
        .chars()
        .filter(|c| !matches!(c, ':' | '-' | ' '))
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("pinSHA256 格式不对，应为 64 位十六进制指纹".into());
    }
    Ok(hex)
}

/// Parses a URL query string while rejecting malformed escapes and duplicate keys.
pub(crate) fn parse_query_unique(query: Option<&str>) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let Some(query) = query else { return Ok(out) };
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(raw_k).ok_or_else(|| "链接参数的百分号编码无效".to_string())?;
        let val = percent_decode(raw_v).ok_or_else(|| format!("参数 {key} 的百分号编码无效"))?;
        let lower = key.to_ascii_lowercase();
        if !seen.insert(lower.clone()) {
            return Err(format!("参数 {key} 重复出现"));
        }
        out.push((key, val));
    }
    Ok(out)
}

/// Parses key=value fields of an internal rule line, rejecting unknown keys,
/// invalid percent-encoding, and duplicate keys/aliases.
pub(crate) fn parse_rule_fields<'a>(
    parts: impl Iterator<Item = &'a str>,
    canonical: fn(&str) -> Option<&'static str>,
) -> Option<Vec<(&'static str, String)>> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for field in parts {
        let (k, raw) = field.split_once('=')?;
        let canon = canonical(k)?;
        if !seen.insert(canon) {
            return None;
        }
        let val = percent_decode(raw)?;
        out.push((canon, val));
    }
    Some(out)
}

/// Deserializes a JSON object while rejecting duplicate keys (exact or alias
/// collisions are caught by callers on top of exact-key rejection here).
pub(crate) fn parse_strict_json_object(
    input: &str,
) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    struct StrictObjectVisitor;
    impl<'de> serde::de::Visitor<'de> for StrictObjectVisitor {
        type Value = serde_json::Map<String, serde_json::Value>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object without duplicate keys")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut out = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if out.contains_key(&key) {
                    return Err(serde::de::Error::custom(format!("参数 {key} 重复出现")));
                }
                let val: serde_json::Value = map.next_value()?;
                out.insert(key, val);
            }
            Ok(out)
        }
    }

    let mut de = serde_json::Deserializer::from_str(input);
    let obj = serde::Deserializer::deserialize_map(&mut de, StrictObjectVisitor)
        .map_err(|e| {
            let msg = e.to_string();
            if msg.contains("重复出现") {
                msg
            } else {
                "VMess 链接不是有效的 JSON v2 格式".to_string()
            }
        })?;
    de.end()
        .map_err(|_| "VMess 链接不是有效的 JSON v2 格式".to_string())?;
    Ok(obj)
}

pub(crate) fn parse_host_port(host_port: &str, default_port: u16) -> Result<(String, u16), String> {
    if host_port.starts_with('[') {
        return Err("暂不支持 IPv6 服务器地址，请用域名或 IPv4".into());
    }
    let (host, port) = match host_port.split_once(':') {
        Some((_, p)) if p.contains(':') => return Err("暂不支持 IPv6 服务器地址，请用域名或 IPv4".into()),
        Some((h, "")) => (h, default_port),
        Some((h, p)) => (
            h,
            p.parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| "端口是 1–65535 之间的数字".to_string())?,
        ),
        None => (host_port, default_port),
    };
    if !is_valid_host(host) {
        return Err("服务器地址只能是域名或 IPv4，例如 proxy.example.com 或 203.0.113.10".into());
    }
    Ok((host.to_owned(), port))
}

/// Redacts all proxy URIs (credentials, hosts, Base64 payloads) from log lines.
pub fn redact_uris(text: &str) -> String {
    let mut result = text.to_string();
    const SCHEMES: &[&str] = &[
        "hysteria2://",
        "hy2://",
        "trojan://",
        "vless://",
        "anytls://",
        "ss://",
        "tuic://",
        "vmess://",
        "socks5://",
        "socks5h://",
        "http://",
    ];
    for scheme in SCHEMES {
        let mut out = String::with_capacity(result.len());
        let mut cursor = 0;
        let lower = result.to_ascii_lowercase();
        while let Some(rel) = lower[cursor..].find(scheme) {
            let start = cursor + rel;
            out.push_str(&result[cursor..start]);
            let rest = &result[start..];
            let end_rel = rest
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
                .unwrap_or(rest.len());
            out.push_str(scheme);
            out.push_str("[REDACTED]");
            cursor = start + end_rel;
        }
        out.push_str(&result[cursor..]);
        result = out;
    }
    result
}
