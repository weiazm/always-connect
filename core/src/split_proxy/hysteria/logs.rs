#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogEvent {
    Ready,
    Failure(&'static str),
    Ignore,
}

/// Maps a Hysteria2 client error string to a plain-Chinese user reason (§3.2, §5.4).
pub fn classify_error(text: &str) -> Option<&'static str> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("failed to sufficiently increase receive buffer size") {
        return None;
    }
    if lower.contains("authentication error") || lower.contains("auth error") {
        return Some("密码不对");
    }
    if lower.contains("no certificate matches the pinned hash")
        || lower.contains("x509:")
        || lower.contains("bad certificate")
        || lower.contains("unknown authority")
        || lower.contains("certificate is valid for")
        || lower.contains("certificate has expired")
        || lower.contains("tls: failed to verify")
        || lower.contains("crypto_error")
        || (lower.contains("tls") && lower.contains("certificate"))
    {
        return Some("证书对不上");
    }
    if lower.contains("no recent network activity")
        || lower.contains("handshake timeout")
        || lower.contains("i/o timeout")
        || lower.contains("context deadline exceeded")
        || lower.contains("operation not permitted")
        || lower.contains("permission denied")
        || lower.contains("network is unreachable")
        || lower.contains("host is unreachable")
        || lower.contains("no route to host")
    {
        return Some("UDP 出不去");
    }
    if lower.contains("connection refused")
        || lower.contains("protocol error")
        || lower.contains("failed to initialize client")
        || lower.contains("connect error")
        || lower.contains("server closed")
        || lower.contains("eof")
    {
        return Some("服务器没回应");
    }
    None
}

/// Parses one stderr line from `hysteria client --log-format json`.
pub fn parse_log_line(line: &str) -> LogEvent {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return LogEvent::Ignore;
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let msg = v.get("msg").and_then(|m| m.as_str()).unwrap_or("");
        let err = v.get("error").and_then(|e| e.as_str()).unwrap_or("");
        if msg == "SOCKS5 server listening" {
            return LogEvent::Ready;
        }
        // Only classify connection/init/auth errors, not benign info/debug lines.
        if !err.is_empty() || msg.contains("failed") || msg.contains("error") {
            let combined = format!("{msg} {err}");
            if let Some(reason) = classify_error(&combined) {
                return LogEvent::Failure(reason);
            }
        }
        return LogEvent::Ignore;
    }
    if trimmed.contains("SOCKS5 server listening") {
        return LogEvent::Ready;
    }
    if let Some(reason) = classify_error(trimmed) {
        return LogEvent::Failure(reason);
    }
    LogEvent::Ignore
}

/// Removes secrets and any `hysteria2://` / `hy2://` URIs before writing a line to logs.
pub fn redact_log_line(line: &str, secrets: &[&str]) -> String {
    let mut out = redact_uris(line);
    for secret in secrets {
        if !secret.is_empty() {
            out = out.replace(secret, "<已隐去>");
        }
    }
    out
}

/// Redacts any `hysteria2://...` or `hy2://...` URI token in arbitrary text.
pub fn redact_uris(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut rest = text;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next = ["hysteria2://", "hy2://", "hysteria2+realm://", "hy2+realm://"]
            .iter()
            .filter_map(|p| lower.find(p))
            .min();
        let Some(pos) = next else {
            result.push_str(rest);
            break;
        };
        result.push_str(&rest[..pos]);
        result.push_str("<已隐去>");
        let after = &rest[pos..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>' | ','))
            .unwrap_or(after.len());
        rest = &after[end..];
    }
    result
}
