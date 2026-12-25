//! Shadowsocks 2022 (`ss://`, SIP002) share links and rule-line encoding.

use std::fmt;

use super::{
    base64_decode, check_uri_bounds, is_valid_host, parse_host_port, parse_query_unique,
    parse_rule_fields, percent_decode, percent_encode, MAX_FIELD_BYTES,
};

#[derive(Clone, PartialEq, Eq)]
pub struct Ss2022Spec {
    pub host: String,
    pub port: u16,
    pub method: String,
    pub password: String,
    /// Reach the server through the own connection's tunnel when local network cannot.
    pub via_cisco: bool,
}

impl fmt::Debug for Ss2022Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SS2022 {} {}:{} (key=***)", self.method, self.host, self.port)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedSs2022 {
    pub host: String,
    pub port: u16,
    pub method: String,
    pub password: Option<String>,
    pub name: Option<String>,
    pub summary: String,
}

fn required_key_len(method: &str) -> Result<usize, String> {
    match method {
        "2022-blake3-aes-128-gcm" => Ok(16),
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Ok(32),
        _ => Err(format!(
            "不支持加密方法 {method}（仅支持 2022-blake3-aes-128-gcm、2022-blake3-aes-256-gcm、2022-blake3-chacha20-poly1305）"
        )),
    }
}

/// Validates a SS2022 password: one Base64 PSK or multi-user `server_psk:user_psk`,
/// each segment decoding to the exact key length required by `method`.
pub(crate) fn validate_ss2022_password(method: &str, password: &str) -> Result<(), String> {
    let key_len = required_key_len(method)?;
    if password.is_empty() || password.len() > MAX_FIELD_BYTES {
        return Err("SS2022 密钥无效".into());
    }
    if password.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
        return Err("SS2022 密钥包含非法空白或控制字符".into());
    }
    let segments: Vec<&str> = password.split(':').collect();
    if segments.is_empty() || segments.len() > 2 {
        return Err("SS2022 密钥段数无效（仅支持单密钥或 服务端密钥:用户密钥）".into());
    }
    for seg in segments {
        if seg.is_empty() {
            return Err("SS2022 密钥包含空段".into());
        }
        // Standard Base64 (no URL-safe substitution in SS2022 keys).
        if seg.contains('-') || seg.contains('_') {
            return Err("SS2022 密钥必须是标准 Base64 编码".into());
        }
        let decoded = base64_decode(seg).ok_or_else(|| "SS2022 密钥不是有效的 Base64".to_string())?;
        if decoded.len() != key_len {
            return Err(format!(
                "{method} 要求每段密钥解码后为 {key_len} 字节，实际为 {} 字节",
                decoded.len()
            ));
        }
    }
    Ok(())
}

pub fn summary(host: &str, port: u16, method: &str) -> String {
    format!("SS2022 · {host}:{port} · {method}")
}

pub fn parse_uri(input: &str) -> Result<ParsedSs2022, String> {
    let text = check_uri_bounds(input)?;
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err("不是有效的 Shadowsocks 链接，应以 ss:// 开头".into());
    };
    if !scheme.eq_ignore_ascii_case("ss") {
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
    for (key, value) in parse_query_unique(query)? {
        if key.eq_ignore_ascii_case("plugin") && !value.is_empty() {
            return Err(format!("不支持：Shadowsocks 插件（plugin={value}）"));
        }
        return Err(format!("不支持：{key}"));
    }
    let authority = match rest.split_once('/') {
        Some((auth, "")) => auth,
        Some((_, path)) => return Err(format!("不支持：链接路径 /{path}")),
        None => rest,
    };

    let Some((userinfo, host_port)) = authority.rsplit_once('@') else {
        return Err("SS2022 链接须使用 SIP002 格式：ss://<方法与密钥>@<主机>:<端口>".into());
    };
    if userinfo.is_empty() {
        return Err("@ 前面的加密方法与密钥是空的".into());
    }
    let (host, port) = parse_host_port(host_port, 0)?;
    if port == 0 {
        return Err("缺端口，例如 ss://...@host:8388".into());
    }

    // SIP002 allows either:
    // 1. plain/percent-encoded `2022-blake3-...:<password>` (required by SS2022 spec)
    // 2. base64(method:password)
    // 3. editor display without password: `<method>@host:port`
    let (method, password) = if let Some((raw_m, raw_p)) = userinfo.split_once(':') {
        let method = percent_decode(raw_m).ok_or_else(|| "加密方法的百分号编码无效".to_string())?;
        let password = percent_decode(raw_p).ok_or_else(|| "SS2022 密钥的百分号编码无效".to_string())?;
        let method = method.to_ascii_lowercase();
        let _ = required_key_len(&method)?;
        if password.is_empty() {
            (method, None)
        } else {
            validate_ss2022_password(&method, &password)?;
            (method, Some(password))
        }
    } else {
        let lower_u = userinfo.to_ascii_lowercase();
        if required_key_len(&lower_u).is_ok() {
            (lower_u, None)
        } else {
            let decoded = base64_decode(userinfo)
                .and_then(|bytes| String::from_utf8(bytes).ok())
                .ok_or_else(|| "SS2022 用户信息解码失败，应为 方法:密钥 或其 Base64".to_string())?;
            let Some((m, p)) = decoded.split_once(':') else {
                return Err("SS2022 用户信息缺少密钥".into());
            };
            let method = m.to_ascii_lowercase();
            validate_ss2022_password(&method, p)?;
            (method, Some(p.to_owned()))
        }
    };

    Ok(ParsedSs2022 {
        summary: summary(&host, port, &method),
        host,
        port,
        method,
        password,
        name,
    })
}

impl Ss2022Spec {
    pub fn parse_rule_line(text: &str) -> Option<Self> {
        let mut parts = text.split_whitespace();
        if parts.next()? != "ss2022" { return None; }
        let host = percent_decode(parts.next()?)?;
        if !is_valid_host(&host) { return None; }
        let port = parts.next()?.parse::<u16>().ok().filter(|p| *p > 0)?;
        let (mut method, mut password, mut via_cisco) = (None, None, false);
        let fields = parse_rule_fields(parts, |k| match k {
            "method" => Some("method"),
            "auth" => Some("auth"),
            "cisco" => Some("cisco"),
            _ => None,
        })?;
        for (k, v) in fields {
            match k {
                "method" => {
                    let m = v.to_ascii_lowercase();
                    required_key_len(&m).ok()?;
                    method = Some(m);
                }
                "auth" => password = Some(v),
                "cisco" if v == "1" => via_cisco = true,
                _ => return None,
            }
        }
        let method = method?;
        let password = password?;
        validate_ss2022_password(&method, &password).ok()?;
        Some(Ss2022Spec { host, port, method, password, via_cisco })
    }

    pub fn to_rule_line(&self) -> String {
        let mut fields = vec![
            "ss2022".to_owned(),
            percent_encode(&self.host),
            self.port.to_string(),
            format!("method={}", percent_encode(&self.method)),
            format!("auth={}", percent_encode(&self.password)),
        ];
        if self.via_cisco { fields.push("cisco=1".to_owned()); }
        fields.join(" ")
    }
}
