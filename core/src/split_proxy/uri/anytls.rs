//! AnyTLS (`anytls://`) share links and rule-line encoding.

use std::fmt;
use std::net::Ipv4Addr;

use super::{
    check_uri_bounds, is_valid_host, is_valid_secret, is_valid_sni, normalize_pin_sha256,
    parse_host_port, parse_query_unique, parse_rule_fields, percent_decode, percent_encode,
};

const DEFAULT_PORT: u16 = 443;

#[derive(Clone, PartialEq, Eq)]
pub struct AnyTlsSpec {
    pub host: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    /// Reach the server through the own connection's tunnel when local network cannot.
    pub via_cisco: bool,
}

impl fmt::Debug for AnyTlsSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AnyTLS {}:{} (password=***)", self.host, self.port)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAnyTls {
    pub host: String,
    pub port: u16,
    pub password: Option<String>,
    pub sni: Option<String>,
    pub pin_sha256: Option<String>,
    pub name: Option<String>,
    pub summary: String,
}

pub fn summary(host: &str, port: u16, sni: Option<&str>, pin: bool) -> String {
    let mut parts = vec!["AnyTLS".to_owned(), format!("{host}:{port}")];
    if let Some(sni) = sni.filter(|s| !s.eq_ignore_ascii_case(host)) {
        parts.push(format!("SNI {sni}"));
    }
    if pin {
        parts.push("证书指纹已固定".to_owned());
    }
    parts.join(" · ")
}

pub fn parse_uri(input: &str) -> Result<ParsedAnyTls, String> {
    let text = check_uri_bounds(input)?;
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err("不是有效的 AnyTLS 链接，应以 anytls:// 开头".into());
    };
    if !scheme.eq_ignore_ascii_case("anytls") {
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
    let (password, host_port) = match authority.rsplit_once('@') {
        Some(("", _)) => return Err("@ 前面的密码是空的".into()),
        Some((raw, hp)) => {
            let decoded = percent_decode(raw).ok_or_else(|| "密码的百分号编码无效".to_string())?;
            if !is_valid_secret(&decoded) {
                return Err("密码无效".into());
            }
            (Some(decoded), hp)
        }
        None => (None, authority),
    };
    let (host, port) = parse_host_port(host_port, DEFAULT_PORT)?;
    let mut sni = None;
    let mut pin = None;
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
            "insecure" | "allowinsecure" => {
                if seen_insecure {
                    return Err("参数 insecure / allowInsecure 重复出现".into());
                }
                seen_insecure = true;
                match lower.as_str() {
                    "" | "0" | "false" | "no" => {}
                    "1" | "true" | "yes" => {
                        return Err("不支持跳过证书校验（insecure=1），自签证书请改用 pinSHA256 指纹".into());
                    }
                    _ => return Err(format!("{key} 参数值无效：{value}")),
                }
            }
            _ => return Err(format!("不支持：{key}")),
        }
    }
    if host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin.is_none() {
        return Err("服务器写成 IP 且没填 sni 时，必须带 pinSHA256 证书指纹".into());
    }
    Ok(ParsedAnyTls {
        summary: summary(&host, port, sni.as_deref(), pin.is_some()),
        host,
        port,
        password,
        sni,
        pin_sha256: pin,
        name,
    })
}

impl AnyTlsSpec {
    pub fn parse_rule_line(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        if parts.next()? != "anytls" { return None; }
        let host = percent_decode(parts.next()?)?;
        if !is_valid_host(&host) { return None; }
        let port = parts.next()?.parse::<u16>().ok().filter(|p| *p > 0)?;
        let (mut password, mut sni, mut pin, mut via_cisco) = (None, None, None, false);
        let fields = parse_rule_fields(parts, |k| match k {
            "auth" => Some("auth"),
            "sni" => Some("sni"),
            "pin" => Some("pin"),
            "cisco" => Some("cisco"),
            _ => None,
        })?;
        for (k, v) in fields {
            match k {
                "auth" if is_valid_secret(&v) => password = Some(v),
                "sni" if is_valid_sni(&v) => sni = Some(v),
                "pin" => pin = Some(normalize_pin_sha256(&v).ok()?),
                "cisco" if v == "1" => via_cisco = true,
                _ => return None,
            }
        }
        if host.parse::<Ipv4Addr>().is_ok() && sni.is_none() && pin.is_none() { return None; }
        Some(AnyTlsSpec { host, port, password: password?, sni, pin_sha256: pin, via_cisco })
    }

    pub fn to_rule_line(&self) -> String {
        let mut fields = vec![
            "anytls".to_owned(),
            percent_encode(&self.host),
            self.port.to_string(),
            format!("auth={}", percent_encode(&self.password)),
        ];
        if let Some(sni) = &self.sni { fields.push(format!("sni={}", percent_encode(sni))); }
        if let Some(pin) = &self.pin_sha256 { fields.push(format!("pin={pin}")); }
        if self.via_cisco { fields.push("cisco=1".to_owned()); }
        fields.join(" ")
    }

    pub fn server_name(&self) -> Option<&str> {
        self.sni.as_deref().or_else(|| self.host.parse::<Ipv4Addr>().is_err().then_some(self.host.as_str()))
    }
}
