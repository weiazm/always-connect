//! TUIC v5 (`tuic://`) share links and rule-line encoding.

use std::fmt;
use std::net::Ipv4Addr;

use super::{
    check_uri_bounds, is_valid_host, is_valid_secret, is_valid_sni, normalize_pin_sha256,
    normalize_uuid, parse_host_port, parse_query_unique, parse_rule_fields, percent_decode,
    percent_encode,
};

const DEFAULT_PORT: u16 = 443;

#[derive(Clone, PartialEq, Eq)]
pub struct TuicSpec {
    pub host: String,
    pub port: u16,
    pub uuid: String,
    pub password: String,
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    pub alpn: Vec<String>,
    pub congestion_control: Option<String>,
    pub udp_relay_mode: Option<String>,
}

impl fmt::Debug for TuicSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TUIC {}:{} (uuid=***, password=***)", self.host, self.port)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTuic {
    pub host: String,
    pub port: u16,
    pub uuid: Option<String>,
    pub password: Option<String>,
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    pub alpn: Vec<String>,
    pub congestion_control: Option<String>,
    pub udp_relay_mode: Option<String>,
    pub name: Option<String>,
    pub summary: String,
}

fn valid_cc(raw: &str) -> Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "cubic" | "new_reno" | "bbr" => Ok(lower),
        _ => Err(format!("不支持：congestion_control={raw}（仅支持 cubic、new_reno、bbr）")),
    }
}

fn valid_udp_mode(raw: &str) -> Result<String, String> {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "native" | "quic" => Ok(lower),
        _ => Err(format!("不支持：udp_relay_mode={raw}（仅支持 native 或 quic）")),
    }
}

fn valid_alpn(raw: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if item.len() > 64 || !item.bytes().all(|b| b.is_ascii_graphic() && b != b',') {
            return Err(format!("alpn 参数格式不对：{item}"));
        }
        out.push(item.to_owned());
    }
    if out.len() > 8 {
        return Err("alpn 数量过多".into());
    }
    Ok(out)
}

pub fn summary(
    host: &str,
    port: u16,
    sni: Option<&str>,
    pin: bool,
    cc: Option<&str>,
    udp_mode: Option<&str>,
) -> String {
    let mut parts = vec!["TUIC".to_owned(), format!("{host}:{port}")];
    if let Some(sni) = sni.filter(|s| !s.eq_ignore_ascii_case(host)) {
        parts.push(format!("SNI {sni}"));
    }
    if pin {
        parts.push("证书指纹已固定".to_owned());
    }
    if let Some(cc) = cc {
        parts.push(cc.to_owned());
    }
    if let Some(mode) = udp_mode {
        parts.push(format!("UDP {mode}"));
    }
    parts.join(" · ")
}

pub fn parse_uri(input: &str) -> Result<ParsedTuic, String> {
    let text = check_uri_bounds(input)?;
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err("不是有效的 TUIC 链接，应以 tuic:// 开头".into());
    };
    if !scheme.eq_ignore_ascii_case("tuic") {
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

    let (uuid, password, host_port) = match authority.rsplit_once('@') {
        Some(("", _)) => return Err("@ 前面的 UUID 与密码是空的".into()),
        Some((raw, hp)) => {
            let (raw_u, raw_p) = raw.split_once(':').ok_or_else(|| "TUIC 链接应为 tuic://UUID:密码@主机:端口".to_string())?;
            let u = percent_decode(raw_u).ok_or_else(|| "UUID 的百分号编码无效".to_string())?;
            let p = percent_decode(raw_p).ok_or_else(|| "密码的百分号编码无效".to_string())?;
            let uuid = normalize_uuid(&u)?;
            if !is_valid_secret(&p) {
                return Err("TUIC 密码无效".into());
            }
            (Some(uuid), Some(p), hp)
        }
        None => (None, None, authority),
    };
    let (host, port) = parse_host_port(host_port, DEFAULT_PORT)?;

    let mut sni = None;
    let mut pin = None;
    let mut alpn = Vec::new();
    let mut cc = None;
    let mut udp_mode = None;
    let mut seen_insecure = false;

    for (key, value) in parse_query_unique(query)? {
        let lower = value.to_ascii_lowercase();
        match key.to_ascii_lowercase().as_str() {
            "sni" => {
                if !value.is_empty() {
                    if !is_valid_sni(&value) {
                        return Err("sni 必须是有效的域名".into());
                    }
                    sni = Some(value);
                }
            }
            "pinsha256" => {
                if !value.is_empty() {
                    pin = Some(normalize_pin_sha256(&value)?);
                }
            }
            "alpn" => {
                if !value.is_empty() {
                    alpn = valid_alpn(&value)?;
                }
            }
            "congestion_control" => {
                if !value.is_empty() {
                    cc = Some(valid_cc(&value)?);
                }
            }
            "udp_relay_mode" => {
                if !value.is_empty() {
                    udp_mode = Some(valid_udp_mode(&value)?);
                }
            }
            "allow_insecure" | "allowinsecure" | "insecure" => {
                if seen_insecure {
                    return Err("参数 allow_insecure / insecure 重复出现".into());
                }
                seen_insecure = true;
                match lower.as_str() {
                    "" | "0" | "false" | "no" => {}
                    "1" | "true" | "yes" => {
                        return Err("不支持跳过证书校验（allow_insecure=1），自签证书请改用 pinSHA256 指纹".into());
                    }
                    _ => return Err(format!("{key} 参数值无效：{value}")),
                }
            }
            "disable_sni" => match lower.as_str() {
                "" | "0" | "false" | "no" => {}
                _ => return Err(format!("不支持：disable_sni={value}")),
            },
            "reduce_rtt" => match lower.as_str() {
                "" | "0" | "false" | "no" => {}
                _ => return Err(format!("不支持：reduce_rtt={value}")),
            },
            _ => return Err(format!("不支持：{key}")),
        }
    }
    if host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin.is_none() {
        return Err("服务器写成 IP 且没填 sni 时，必须带 pinSHA256 证书指纹".into());
    }
    Ok(ParsedTuic {
        summary: summary(&host, port, sni.as_deref(), pin.is_some(), cc.as_deref(), udp_mode.as_deref()),
        host,
        port,
        uuid,
        password,
        sni,
        pin_sha256: pin,
        alpn,
        congestion_control: cc,
        udp_relay_mode: udp_mode,
        name,
    })
}

impl TuicSpec {
    pub fn parse_rule_line(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        if parts.next()? != "tuic" { return None; }
        let host = percent_decode(parts.next()?)?;
        if !is_valid_host(&host) { return None; }
        let port = parts.next()?.parse::<u16>().ok().filter(|p| *p > 0)?;
        let (mut uuid, mut password, mut sni, mut pin, mut alpn, mut cc, mut udp_mode) =
            (None, None, None, None, Vec::new(), None, None);
        let fields = parse_rule_fields(parts, |k| match k {
            "uuid" => Some("uuid"),
            "auth" => Some("auth"),
            "sni" => Some("sni"),
            "pin" => Some("pin"),
            "alpn" => Some("alpn"),
            "cc" => Some("cc"),
            "udpmode" => Some("udpmode"),
            _ => None,
        })?;
        for (k, v) in fields {
            match k {
                "uuid" => uuid = Some(normalize_uuid(&v).ok()?),
                "auth" if is_valid_secret(&v) => password = Some(v),
                "sni" if is_valid_sni(&v) => sni = Some(v),
                "pin" => pin = Some(normalize_pin_sha256(&v).ok()?),
                "alpn" => alpn = valid_alpn(&v).ok()?,
                "cc" => cc = Some(valid_cc(&v).ok()?),
                "udpmode" => udp_mode = Some(valid_udp_mode(&v).ok()?),
                _ => return None,
            }
        }
        if host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin.is_none() { return None; }
        Some(TuicSpec {
            host,
            port,
            uuid: uuid?,
            password: password?,
            sni,
            pin_sha256: pin,
            alpn,
            congestion_control: cc,
            udp_relay_mode: udp_mode,
        })
    }

    pub fn to_rule_line(&self) -> String {
        let mut fields = vec![
            "tuic".to_owned(),
            percent_encode(&self.host),
            self.port.to_string(),
            format!("uuid={}", percent_encode(&self.uuid)),
            format!("auth={}", percent_encode(&self.password)),
        ];
        if let Some(sni) = &self.sni { fields.push(format!("sni={}", percent_encode(sni))); }
        if let Some(pin) = &self.pin_sha256 { fields.push(format!("pin={pin}")); }
        if !self.alpn.is_empty() { fields.push(format!("alpn={}", percent_encode(&self.alpn.join(",")))); }
        if let Some(cc) = &self.congestion_control { fields.push(format!("cc={cc}")); }
        if let Some(mode) = &self.udp_relay_mode { fields.push(format!("udpmode={mode}")); }
        fields.join(" ")
    }

    pub fn server_name(&self) -> Option<&str> {
        self.sni.as_deref().or_else(|| self.host.parse::<Ipv4Addr>().is_err().then_some(self.host.as_str()))
    }
}
