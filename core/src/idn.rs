//! Pure-Rust RFC 3492 Punycode / IDN normalization for domain rules (DESIGN.md §146.8).
//!
//! Zero external crate dependencies. Converts internationalized domain names
//! (e.g. `例子.测试`, `münchen.de`) into wire-format ASCII Punycode labels
//! (`xn--fsqu00a.xn--0zwm56d`, `xn--mnchen-3ya.de`) for DNS and rule matching,
//! while UI and config storage keep displaying the original Unicode text.

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;
const MAX_LABEL_LEN: usize = 63;
const MAX_HOST_LEN: usize = 253;

fn adapt(mut delta: u32, numpoints: u32, first_time: bool) -> u32 {
    delta = if first_time { delta / DAMP } else { delta / 2 };
    delta += delta / numpoints;
    let mut k = 0u32;
    let limit = ((BASE - TMIN) * TMAX) / 2;
    while delta > limit {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + ((BASE - TMIN + 1) * delta) / (delta + SKEW)
}

fn encode_digit(d: u32) -> Option<char> {
    match d {
        0..=25 => Some((b'a' + d as u8) as char),
        26..=35 => Some((b'0' + (d - 26) as u8) as char),
        _ => None,
    }
}

/// Converts a single domain label to ASCII (or `xn--...` Punycode).
pub fn label_to_ascii(raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() {
        return Err("域名包含空标签");
    }
    if raw.is_ascii() {
        let lower = raw.to_ascii_lowercase();
        if lower.len() > MAX_LABEL_LEN {
            return Err("域名单段超过 63 个字符");
        }
        if !lower.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err("域名包含非法字符");
        }
        return Ok(lower);
    }

    let lower = raw.to_lowercase();
    if lower.starts_with('-') || lower.ends_with('-') {
        return Err("国际化域名单段不能以连字符开头或结尾");
    }
    let mut codepoints: Vec<u32> = Vec::with_capacity(lower.chars().count());
    let mut out = String::from("xn--");
    for ch in lower.chars() {
        if ch.is_control() || ch.is_whitespace() || matches!(ch, '\u{200B}'..='\u{200F}' | '\u{FEFF}') {
            return Err("国际化域名包含空白或不可见控制字符");
        }
        if ch.is_ascii() {
            if !(ch.is_ascii_alphanumeric() || ch == '-') {
                return Err("国际化域名包含非法标点字符");
            }
            out.push(ch);
        } else if !(ch.is_alphanumeric() || matches!(ch, '\u{0300}'..='\u{036F}')) {
            return Err("国际化域名包含非法符号或表情字符");
        }
        codepoints.push(ch as u32);
    }

    let basic_len = out.len() - 4;
    let mut handled = basic_len as u32;
    let total = codepoints.len() as u32;
    if basic_len > 0 {
        out.push('-');
    }

    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;

    while handled < total {
        let m = codepoints
            .iter()
            .copied()
            .filter(|&cp| cp >= n)
            .min()
            .ok_or("国际化域名 Punycode 编码失败")?;
        delta = (m - n)
            .checked_mul(handled + 1)
            .and_then(|v| delta.checked_add(v))
            .ok_or("国际化域名 Punycode 编码溢出")?;
        n = m;

        for &cp in &codepoints {
            if cp < n {
                delta = delta.checked_add(1).ok_or("国际化域名 Punycode 编码溢出")?;
            } else if cp == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let digit = t + (q - t) % (BASE - t);
                    out.push(encode_digit(digit).ok_or("国际化域名 Punycode 编码失败")?);
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(encode_digit(q).ok_or("国际化域名 Punycode 编码失败")?);
                bias = adapt(delta, handled + 1, handled == basic_len as u32);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1).ok_or("国际化域名 Punycode 编码溢出")?;
        n = n.checked_add(1).ok_or("国际化域名 Punycode 编码溢出")?;
    }

    if out.len() > MAX_LABEL_LEN {
        return Err("国际化域名转为 Punycode 后单段超过 63 个字符");
    }
    Ok(out)
}

/// Replaces full-width IDNA dot separators (`。`, `．`, `｡`) with ASCII `.`.
pub fn normalize_dots(raw: &str) -> String {
    if raw.is_ascii() {
        raw.to_string()
    } else {
        raw.replace(['。', '．', '｡'], ".")
    }
}

/// Converts a hostname (1 or more labels, optional trailing dot) into wire-format
/// lowercase ASCII (with non-ASCII labels encoded as RFC 3492 `xn--...` Punycode).
pub fn host_to_ascii(raw: &str) -> Result<String, &'static str> {
    let normalized = normalize_dots(raw);
    let trimmed = normalized.strip_suffix('.').unwrap_or(&normalized);
    if trimmed.is_empty() || trimmed.starts_with('.') {
        return Err("域名格式无效");
    }
    let mut labels = Vec::new();
    for label in trimmed.split('.') {
        labels.push(label_to_ascii(label)?);
    }
    let ascii = labels.join(".");
    if ascii.len() > MAX_HOST_LEN {
        return Err("域名总长度超过 253 个字符");
    }
    Ok(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_share;
    use crate::dns_forwarder::SplitRules;
    use crate::egress_control;
    use crate::rules::{self, DefaultMode, Direction, Rule, RuleType};

    #[test]
    fn rfc3492_punycode_vectors_match_standard_idna() {
        let vectors = [
            ("例子.测试", "xn--fsqu00a.xn--0zwm56d"),
            ("例子。测试", "xn--fsqu00a.xn--0zwm56d"),
            ("münchen.de", "xn--mnchen-3ya.de"),
            ("MÜNCHEN.DE", "xn--mnchen-3ya.de"),
            ("bücher.example", "xn--bcher-kva.example"),
            ("中文.中国", "xn--fiq228c.xn--fiqs8s"),
            ("子.例子.测试", "xn--i8s.xn--fsqu00a.xn--0zwm56d"),
            ("mañana.com", "xn--maana-pta.com"),
            ("例え.jp", "xn--r8jz45g.jp"),
            ("xn--fsqu00a.xn--0zwm56d", "xn--fsqu00a.xn--0zwm56d"),
        ];
        for (input, expected) in vectors {
            assert_eq!(host_to_ascii(input).unwrap(), expected, "input={input}");
        }
    }

    #[test]
    fn rejects_unconvertible_overlong_and_malformed_idn_labels() {
        // 70 distinct CJK characters encode to > 63 ASCII bytes in Punycode (consecutive
        // deltas encode compactly at ~1 byte each, so 70 guarantees > 63 bytes).
        let long_cjk: String = (0x4E00u32..0x4E00 + 70)
            .filter_map(char::from_u32)
            .collect();
        let overlong = format!("{long_cjk}.测试");
        assert!(host_to_ascii(&overlong).is_err(), "overlong Punycode label must fail");
        assert!(!egress_control::valid_rule(&overlong, false));
        assert!(config_share::rule_ok(&overlong).is_err());

        // Malformed IDN labels: edge hyphen, punctuation, whitespace, zero-width space, emoji, empty label.
        for bad in [
            "-例子.测试",
            "例子-.测试",
            "例子..测试",
            "例子 测试.com",
            "例子/path.com",
            "例子\u{200B}.测试",
            "sub.🚀.example",
        ] {
            assert!(host_to_ascii(bad).is_err(), "must reject {bad:?}");
            assert!(!egress_control::valid_rule(bad, false), "valid_rule must reject {bad:?}");
        }

        // Non-ASCII keyword cannot match Punycode DNS queries reliably -> rejected cleanly.
        assert!(!egress_control::valid_rule("keyword:例子", false));
        assert!(config_share::rule_ok("keyword:例子").is_err());
    }

    #[test]
    fn split_rules_and_domain_rules_match_wire_punycode_while_keeping_unicode_text() {
        // Config share preserves human-readable Unicode text for UI display.
        assert_eq!(config_share::rule_ok("例子.测试").unwrap(), "例子.测试");
        assert_eq!(config_share::rule_ok("full:子.例子.测试").unwrap(), "full:子.例子.测试");
        assert_eq!(config_share::rule_ok("domain:MÜNCHEN.DE").unwrap(), "münchen.de");
        assert!(egress_control::valid_rule("例子.测试", false));
        assert!(egress_control::valid_rule("full:子.例子.测试", false));

        // DNS forwarder SplitRules compiles Unicode rules to Punycode and matches wire DNS queries.
        let split = SplitRules::new(&[
            "例子.测试",
            "full:bücher.example",
            "domain:münchen.de",
        ]);
        assert!(split.matches("xn--fsqu00a.xn--0zwm56d").is_some(), "exact IDN apex matches wire Punycode");
        assert!(split.matches("sub.xn--fsqu00a.xn--0zwm56d").is_some(), "IDN subdomain matches wire Punycode");
        assert!(split.matches("xn--i8s.xn--fsqu00a.xn--0zwm56d").is_some(), "Chinese subdomain matches wire Punycode");
        assert!(split.matches("例子.测试").is_some(), "Unicode query also matches");
        assert!(split.matches("xn--bcher-kva.example").is_some(), "full: IDN matches exact Punycode");
        assert!(split.matches("sub.xn--bcher-kva.example").is_none(), "full: IDN does not match subdomain");
        assert!(split.matches("www.xn--mnchen-3ya.de").is_some(), "domain: IDN matches subdomain");

        // Core rules::resolve also matches IDN wildcard rules against Punycode queries.
        let list = vec![Rule {
            rule_type: RuleType::Domain,
            target: "*.例子.测试".into(),
            direction: Direction::Direct,
            enabled: true,
        }];
        let (dir, _) = rules::resolve("app", "xn--i8s.xn--fsqu00a.xn--0zwm56d", "1.2.3.4", &list, DefaultMode::Secure);
        assert_eq!(dir, Direction::Direct);
    }
}
