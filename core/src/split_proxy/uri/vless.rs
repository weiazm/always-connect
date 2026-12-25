//! VLESS-Reality (`vless://`, TCP + Reality) share links and rule lines.

use std::fmt;

use super::{
    base64_decode, check_uri_bounds, is_valid_host, is_valid_sni, normalize_uuid, parse_host_port,
    parse_query_unique, parse_rule_fields, percent_decode, percent_encode,
};

const DEFAULT_PORT: u16 = 443;
const DEFAULT_FP: &str = "chrome";

const VALID_FPS: &[&str] = &[
    "chrome",
    "firefox",
    "edge",
    "safari",
    "360",
    "qq",
    "ios",
    "android",
    "random",
    "randomized",
];

#[derive(Clone, PartialEq, Eq)]
pub struct VlessRealitySpec {
    pub host: String,
    pub port: u16,
    pub uuid: String,
    pub sni: String,
    pub public_key: String,
    pub short_id: Option<String>,
    pub fingerprint: String,
    pub flow: Option<String>,
    /// Reach the server through the own connection's tunnel when local network cannot.
    pub via_cisco: bool,
}

impl fmt::Debug for VlessRealitySpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VLESS-Reality {}:{} (uuid=***)", self.host, self.port)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedVlessReality {
    pub host: String,
    pub port: u16,
    pub uuid: Option<String>,
    pub sni: String,
    pub public_key: String,
    pub short_id: Option<String>,
    pub fingerprint: String,
    pub flow: Option<String>,
    pub name: Option<String>,
    pub summary: String,
}

fn valid_pbk(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 128 || trimmed.contains('=') {
        // Accept standard or raw url base64, normalize without '=' for sing-box RawURLEncoding.
    }
    let decoded = base64_decode(trimmed).ok_or_else(|| "pbk 公钥不是有效的 Base64".to_string())?;
    if decoded.len() != 32 {
        return Err("pbk 公钥解码后必须是 32 字节".into());
    }
    let raw_url = trimmed.trim_end_matches('=').replace('+', "-").replace('/', "_");
    Ok(raw_url)
}

fn valid_sid(raw: &str) -> Result<String, String> {
    let hex = raw.trim().to_ascii_lowercase();
    if hex.is_empty() {
        return Ok(String::new());
    }
    if hex.len() > 16 || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("sid 格式不对，应为最多 16 位偶数长度十六进制".into());
    }
    Ok(hex)
}

fn valid_fp(raw: &str) -> Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return Ok(DEFAULT_FP.to_owned());
    }
    if VALID_FPS.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        Err(format!("不支持：fp={raw}"))
    }
}

fn valid_flow(raw: &str) -> Result<Option<String>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else if trimmed == "xtls-rprx-vision" {
        Ok(Some(trimmed.to_owned()))
    } else {
        Err(format!("不支持：flow={raw}（仅支持无 flow 或 xtls-rprx-vision）"))
    }
}

pub fn summary(host: &str, port: u16, sni: &str, flow: Option<&str>, fp: &str) -> String {
    let mut parts = vec!["VLESS-Reality".to_owned(), format!("{host}:{port}"), format!("SNI {sni}")];
    if let Some(flow) = flow {
        parts.push(flow.to_owned());
    }
    if fp != DEFAULT_FP {
        parts.push(format!("fp {fp}"));
    }
    parts.join(" · ")
}

pub fn parse_uri(input: &str) -> Result<ParsedVlessReality, String> {
    let text = check_uri_bounds(input)?;
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err("不是有效的 VLESS 链接，应以 vless:// 开头".into());
    };
    if !scheme.eq_ignore_ascii_case("vless") {
        return Err(format!("不支持：{scheme}://"));
    }
    let (rest, name) = match rest.split_once('#') {
        Some((rest, frag)) => {
            let decoded = percent_decode(frag).ok_or_else(|| "链接名称的百分号编码无效".to_string())?;
            let clean = decoded.trim().to_owned();
            (rest, (!clean.is_empty()).then_some(clean))
        }
        None => (rest, None),
    };
    let (rest, query) = match rest.split_once('?') {
        Some((rest, q)) => (rest, Some(q)),
        None => (rest, None),
    };
    let authority = match rest.split_once('/') {
        Some((auth, "")) => auth,
        Some((_, path)) => return Err(format!("不支持：链接路径 /{path}")),
        None => rest,
    };
    let (uuid, host_port) = match authority.rsplit_once('@') {
        Some(("", _)) => return Err("@ 前面的 UUID 是空的".into()),
        Some((raw, hp)) => {
            let decoded = percent_decode(raw).ok_or_else(|| "UUID 的百分号编码无效".to_string())?;
            (Some(normalize_uuid(&decoded)?), hp)
        }
        None => (None, authority),
    };
    let (host, port) = parse_host_port(host_port, DEFAULT_PORT)?;

    let mut security: Option<String> = None;
    let mut sni: Option<String> = None;
    let mut pbk: Option<String> = None;
    let mut sid: Option<String> = None;
    let mut fp = DEFAULT_FP.to_owned();
    let mut flow: Option<String> = None;

    for (key, value) in parse_query_unique(query)? {
        let lower = value.to_ascii_lowercase();
        match key.to_ascii_lowercase().as_str() {
            "security" => {
                if lower != "reality" {
                    return Err(format!("不支持：security={value}（VLESS 仅支持 security=reality）"));
                }
                security = Some(lower);
            }
            "encryption" => {
                if !matches!(lower.as_str(), "" | "none") {
                    return Err(format!("不支持：encryption={value}（仅支持 encryption=none）"));
                }
            }
            "type" => {
                if !matches!(lower.as_str(), "" | "tcp") {
                    return Err(format!("不支持：type={value}（VLESS-Reality 仅支持 type=tcp）"));
                }
            }
            "headertype" => {
                if !matches!(lower.as_str(), "" | "none") {
                    return Err(format!("不支持：headerType={value}"));
                }
            }
            "sni" => {
                if !is_valid_sni(&value) {
                    return Err("sni 必须是有效的域名".into());
                }
                sni = Some(value);
            }
            "pbk" => pbk = Some(valid_pbk(&value)?),
            "sid" => {
                let parsed = valid_sid(&value)?;
                if !parsed.is_empty() {
                    sid = Some(parsed);
                }
            }
            "fp" => fp = valid_fp(&value)?,
            "flow" => flow = valid_flow(&value)?,
            "packetencoding" => {
                if !matches!(lower.as_str(), "" | "xudp") {
                    return Err(format!("不支持：packetEncoding={value}"));
                }
            }
            _ => return Err(format!("不支持：{key}")),
        }
    }

    if security.as_deref() != Some("reality") {
        return Err("VLESS 链接缺少 security=reality".into());
    }
    let sni = sni.ok_or_else(|| "VLESS-Reality 链接缺少 sni 参数".to_string())?;
    let public_key = pbk.ok_or_else(|| "VLESS-Reality 链接缺少 pbk 公钥参数".to_string())?;

    Ok(ParsedVlessReality {
        summary: summary(&host, port, &sni, flow.as_deref(), &fp),
        host,
        port,
        uuid,
        sni,
        public_key,
        short_id: sid,
        fingerprint: fp,
        flow,
        name,
    })
}

impl VlessRealitySpec {
    pub fn parse_rule_line(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        if parts.next()? != "vless" { return None; }
        let host = percent_decode(parts.next()?)?;
        if !is_valid_host(&host) { return None; }
        let port = parts.next()?.parse::<u16>().ok().filter(|p| *p > 0)?;
        let (mut uuid, mut sni, mut pbk, mut sid, mut fp, mut flow, mut via_cisco) =
            (None, None, None, None, DEFAULT_FP.to_owned(), None, false);
        let fields = parse_rule_fields(parts, |k| match k {
            "uuid" => Some("uuid"),
            "sni" => Some("sni"),
            "pbk" => Some("pbk"),
            "sid" => Some("sid"),
            "fp" => Some("fp"),
            "flow" => Some("flow"),
            "cisco" => Some("cisco"),
            _ => None,
        })?;
        for (k, v) in fields {
            match k {
                "uuid" => uuid = Some(normalize_uuid(&v).ok()?),
                "sni" if is_valid_sni(&v) => sni = Some(v),
                "pbk" => pbk = Some(valid_pbk(&v).ok()?),
                "sid" => {
                    let parsed = valid_sid(&v).ok()?;
                    if !parsed.is_empty() { sid = Some(parsed); }
                }
                "fp" => fp = valid_fp(&v).ok()?,
                "flow" => flow = valid_flow(&v).ok()?,
                "cisco" if v == "1" => via_cisco = true,
                _ => return None,
            }
        }
        Some(VlessRealitySpec {
            host,
            port,
            uuid: uuid?,
            sni: sni?,
            public_key: pbk?,
            short_id: sid,
            fingerprint: fp,
            flow,
            via_cisco,
        })
    }

    pub fn to_rule_line(&self) -> String {
        let mut fields = vec![
            "vless".to_owned(),
            percent_encode(&self.host),
            self.port.to_string(),
            format!("uuid={}", percent_encode(&self.uuid)),
            format!("sni={}", percent_encode(&self.sni)),
            format!("pbk={}", percent_encode(&self.public_key)),
            format!("fp={}", percent_encode(&self.fingerprint)),
        ];
        if let Some(sid) = &self.short_id { fields.push(format!("sid={}", percent_encode(sid))); }
        if let Some(flow) = &self.flow { fields.push(format!("flow={}", percent_encode(flow))); }
        if self.via_cisco { fields.push("cisco=1".to_owned()); }
        fields.join(" ")
    }
}
