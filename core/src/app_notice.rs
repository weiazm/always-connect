//! The fixed sentences that the App and its background service write about a
//! login themselves. `status` and the diagnostic report repeat them word for
//! word; any other text may carry an address, a name or a system error and
//! stays on this Mac (crate::diagnostics::detail). The test below reads the
//! places that write them, so a new or changed sentence has to be added here.

use std::borrow::Cow;

const FIXED: &[&str] = &[
    // The App's connection and its notices (HelperClient).
    "Cisco 连上后 30 秒都上不了网，已自动断开并恢复直连。可以换一个服务器再连，或到设置的「诊断」页运行体检。",
    "Helper 协议不匹配",
    "后台服务未接受出口保护设置。请更新后台服务后再连接。",
    "后台服务需要更新：在菜单栏面板里点「更新」",
    "找不到设置里选的证书，请重新选择",
    "找不到设置里选的证书，保留当前连接",
    "服务器地址无效",
    "请更新后台服务。网络拦截尚未确认，已停止登录。",
    "后台服务版本过旧，无法恢复连接。网络仍处拦截，请先更新后台服务，或恢复直连。",
    "正在确认登录前的网络保护",
    "正在确认登录前的网络拦截",
    "没有取得可用的 Cisco 服务器地址。网络已拦截，请恢复直连后重试。",
    "无法解析 Cisco 服务器的名称。网络已拦截，请恢复直连后重试。",
    "网络已拦截，正在连接 Cisco",
    "后台服务没有启动 Cisco",
    "后台服务没有恢复运行，已停止重连。网络可能仍被拦截，可点「恢复网络」",
    "未能读取钥匙串中的登录密码",
    "未能读取钥匙串中的登录密码，保留当前连接",
    "后台服务没有接受连接请求",
    "后台服务没有回应连接请求",
    "后台服务没有及时接受出口保护设置",
    "未确认网络已恢复直连，请检查后台服务后重试。",
    "登录网关证书校验失败",
    "还没有填写账号或密码，已停止登录",
    "按需连接规则已暂停连接",
    "上次账号或密码被拒绝，已暂停自动连接。更新密码或手动连接后恢复",
    "无法验证跳转后的登录网关，请重试",
    // The certificate relay.
    "钥匙串里没有可用的公司证书，请在设置里选择证书",
    "解析不到网关地址，请检查网络",
    "磁盘空间不足，无法启动登录，请清理磁盘后再试",
    "生成本地临时证书失败",
    "本机转接启动失败",
    // ProtectedLoginNotice and the service's own answers.
    "查找 Cisco 服务器超时。网络已拦截，请恢复直连后重试。",
    "网络已拦截。无法确认可用于查找网关的直连网络，请恢复直连后重试。",
    "网络已拦截。暂无可信网关地址，请恢复直连后准备网关地址",
    "首次连接正在查网关，当前仍直连",
    "连接请求已过期",
    "物理网络不可用，网络已拦截，登录已暂停",
    "网络已拦截，等待物理网络就绪后自动连接",
    "等待后台服务确认断线保护，稍后自动重试",
    "后台服务未能确认断线保护，已暂停登录。可在面板重试",
    "正在断开上一次连接…",
    "上一次连接尚未断开，已停止登录。请稍后重试，或点「恢复网络」。",
    "网络已拦截。后台服务无法核实已保存的网关地址。",
    "网关不可用，登录已暂停",
    // The network gate, while it closes the network for a login.
    "后台服务尚未就绪",
    "登录保护规则无效",
    "登录保护未装载",
    "登录保护已变化",
    "登录保护规则未能装载",
    "登录保护规则未确认，已停止登录",
    "系统防火墙不可用",
    "系统防火墙状态未确认，已停止登录",
    "防火墙调用顺序未确认，已停止登录",
    "查找 VPN 网关超时，网络已拦截",
    "登录已暂停",
    "掉线前的部分旧连接没能清除，已继续登录；断线保护仍在拦截",
    "断线保护已生效，但无法写入状态记录，后台服务重启后可能无法自动接管",
    "断线保护状态未确认，正在重试确认",
    "放行规则已更新，旧连接清理未确认",
    "pf 兜底未生效",
    "pf 兜底未生效：规则生成被拒",
    "pf 兜底未生效，断线时无法封网",
    "基础保护规则被拒",
    "基础断线保护未能装载",
    "基础保护保持，直连表尚未就绪",
    "直连表重载未确认；已尝试保留基础保护",
];

/// Sentences around a reason, which may be one of the above or a system error.
const AROUND: &[(&str, &str)] = &[
    ("没能开始登录", "。网络仍处拦截，可点「断开 Cisco，恢复直连网络」，或关掉开关再打开重试"),
    ("登录已暂停，保护未确认", ""),
];
const PORT_IN_USE: (&str, &str) = ("本机 ", " 端口被其他程序占用，转接无法启动");
const EXPIRED_CORP_CERT: (&str, &str) = (
    "公司登录证书已于 ",
    " 过期，钥匙串里还没有新证书，请联系管理员更新后再连接",
);
const EXPIRED_MANUAL_CERT: (&str, &str) = (
    "设置里选的登录证书已于 ",
    " 过期，请在账号设置里更换证书或联系管理员更新",
);
const HELD_DISCONNECT_SUFFIX: &str = "。网络仍处拦截，可点「断开 Cisco，恢复直连网络」";

fn is_iso_date(text: &str) -> bool {
    let b = text.as_bytes();
    b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && [0, 1, 2, 3, 5, 6, 8, 9].iter().all(|&i| b[i].is_ascii_digit())
}

/// True for the dated expired-client-certificate notices written by
/// `CertificateRelay.expiredMessage` (F-11 / TIME-04).
pub(crate) fn is_expired_client_cert_notice(text: &str) -> bool {
    [EXPIRED_CORP_CERT, EXPIRED_MANUAL_CERT].iter().any(|(before, after)| {
        text.strip_prefix(before)
            .and_then(|rest| rest.strip_suffix(after))
            .is_some_and(is_iso_date)
    })
}

/// The sentence, when all of it is known. A known one around an unknown
/// reason comes back without the reason.
pub(crate) fn known(text: &str) -> Option<Cow<'static, str>> {
    if let Some(fixed) = FIXED.iter().find(|fixed| **fixed == text) {
        return Some(Cow::Borrowed(fixed));
    }
    if let Some(port) = text.strip_prefix(PORT_IN_USE.0).and_then(|rest| rest.strip_suffix(PORT_IN_USE.1)) {
        return port.parse::<u16>().is_ok().then(|| Cow::Owned(text.to_owned()));
    }
    if is_expired_client_cert_notice(text) {
        return Some(Cow::Owned(text.to_owned()));
    }
    if let Some(inner) = text.strip_suffix(HELD_DISCONNECT_SUFFIX) {
        if let Some(matched) = known(inner) {
            return Some(Cow::Owned(format!("{matched}{HELD_DISCONNECT_SUFFIX}")));
        }
    }
    AROUND.iter().find_map(|(before, after)| {
        let reason = text.strip_prefix(before)?.strip_prefix('：')?.strip_suffix(after)?;
        Some(Cow::Owned(match known(reason) {
            Some(reason) => format!("{before}：{reason}{after}"),
            None => format!("{before}{after}"),
        }))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diagnostics::detail;
    use regex_lite::Regex;
    use serde_json::json;
    use std::collections::BTreeSet;

    const CONNECTION: &str = include_str!("../../Sources/App/HelperClient+Connection.swift");
    const RELAY: &str = include_str!("../../Sources/App/CertificateRelay.swift");

    fn all(source: &str, pattern: &str) -> Vec<String> {
        Regex::new(pattern).unwrap().captures_iter(source)
            .map(|found| found.iter().skip(1).flatten().next().unwrap().as_str().to_owned()).collect()
    }

    fn block<'a>(source: &'a str, start: &str) -> &'a str {
        let from = &source[source.find(start).unwrap_or_else(|| panic!("{start} is gone"))..];
        &from[..from.find("\n}\n").or(from.find("\n    }\n\n")).unwrap()]
    }

    fn chinese(text: &str) -> bool { text.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)) }

    /// Every sentence that can end up in lastError, autoStopNotice or
    /// loginProtectionNotice, read from where it is written.
    fn written() -> BTreeSet<String> {
        let mut texts = BTreeSet::new();
        let literal = Regex::new(r#""([^"]*)""#).unwrap();
        for source in [CONNECTION, include_str!("../../Sources/App/HelperClient.swift"),
                       include_str!("../../Sources/App/HelperClient+Reachability.swift"),
                       include_str!("../../Sources/App/HelperClient+ServiceAdmin.swift")] {
            // Adjacent literals joined with +, and nothing else after them.
            let assigned = Regex::new(
                r#"(?:lastError|autoStopNotice|loginProtectionNotice) = ("[^"]*"(?:\s*\+\s*"[^"]*")*)[ \t]*(\+?)"#).unwrap();
            for found in assigned.captures_iter(source) {
                let text: String = literal.captures_iter(&found[1]).map(|part| part[1].to_owned()).collect();
                if found[2].is_empty() { texts.insert(text); }
                else { assert!(AROUND.iter().any(|(before, _)| *before == text), "unknown sentence around a reason: {text}"); }
            }
            // The direct login assigns either fixed reason to lastError via a local.
            for line in source.lines().filter(|line| line.contains("let reason = result.certificateRejected ?")) {
                texts.extend(all(line, r#""([^"]+)""#));
            }
            texts.extend(all(source, r#"(?:loginStepFailed|finish)\((?:\.\w+\()?"([^"]+)"|\?\? "：([^"]+)""#));
        }
        texts.extend(all(include_str!("../../Sources/App/HelperClient.swift"), r#"authRefusedText: String \{ "([^"]+)""#));
        texts.extend(all(block(include_str!("../../Sources/Shared/HelperXPC.swift"), "enum ProtectedLoginNotice"), r#" = "([^"]+)""#));
        texts.extend(all(include_str!("../../Sources/Helper/HelperDaemon.swift"),
                         r#"(?:blockOnly: true, notice: |reject\(|reply\(false, \[\], )"([^"]+)""#));
        texts.extend(all(block(include_str!("on_demand/runtime/login_continuation.rs"), "    fn notice("),
                         r#"=> "([^"]+)""#));
        texts.extend(all(block(RELAY, "enum RelayError"), r#"return "([^"]+)""#));
        texts.extend(all(RELAY, r#"RelayError\.listener\("([^"]+)"|\breason = "([^"]+)""#));
        for source in [include_str!("network_guard.rs"), include_str!("network_guard/login_deadline.rs"),
                       include_str!("ffi/network.rs"), block(include_str!("network_check.rs"), "fn confirm_login_rules")] {
            let source = source.split("\nmod tests {").next().unwrap();
            texts.extend(all(source, r#"(?:Some|Err|ok_or|owned|Rejected)\("([^"]+)"|\|_\| "([^"]+)"|: &str = "([^"]+)""#)
                .into_iter().filter(|text| chinese(text)));
        }
        texts
    }

    #[test]
    fn every_sentence_the_app_writes_reaches_the_command_line() {
        let written = written();
        assert!(written.len() > 40, "the sentences are no longer found: {written:?}");
        for text in &written {
            let text = text.replace(r"\(self?.port ?? 0)", "4443").replace(r"\(port)", "4443");
            assert_eq!(detail(&json!(text)), text, "add this sentence to app_notice.rs");
        }
        for text in FIXED {
            assert!(written.contains(*text), "nothing writes this any more: {text}");
        }
    }

    #[test]
    fn a_sentence_around_a_reason_keeps_only_a_known_reason() {
        let after = AROUND[0].1;
        assert!(CONNECTION.contains(&format!("\"{after}\"")), "the App writes another ending now");
        let known = format!("没能开始登录：后台服务没有接受连接请求{after}");
        assert_eq!(detail(&json!(known)), known);
        for secret in ["vpn.example: Connection refused", "203.0.113.7", "本机 vpn.example 端口被其他程序占用，转接无法启动"] {
            assert_eq!(detail(&json!(format!("没能开始登录：{secret}{after}"))), format!("没能开始登录{after}"));
            assert_eq!(detail(&json!(secret)), "其他详情已省略");
        }
        assert_eq!(detail(&json!("登录已暂停，保护未确认：登录保护规则未能装载")), "登录已暂停，保护未确认：登录保护规则未能装载");
        assert_eq!(detail(&json!("服务器地址无效 vpn.example")), "其他详情已省略");
        let expired = "公司登录证书已于 2026-12-01 过期，钥匙串里还没有新证书，请联系管理员更新后再连接";
        let expired_manual = "设置里选的登录证书已于 2026-12-01 过期，请在账号设置里更换证书或联系管理员更新";
        assert_eq!(detail(&json!(expired)), expired);
        assert_eq!(detail(&json!(format!("{expired}{HELD_DISCONNECT_SUFFIX}"))), format!("{expired}{HELD_DISCONNECT_SUFFIX}"));
        assert_eq!(detail(&json!("公司登录证书已于 corp.example 过期，钥匙串里还没有新证书，请联系管理员更新后再连接")), "其他详情已省略");
        assert!(is_expired_client_cert_notice(expired));
        assert!(is_expired_client_cert_notice(expired_manual));
        assert!(!is_expired_client_cert_notice("公司登录证书已于 corp.example 过期，钥匙串里还没有新证书，请联系管理员更新后再连接"));
        // Verify own_login_failure FFI allowlist keeps dated expired-cert notices
        // across markHelperReachable() polls (TIME-04).
        let take_label = |s: &str| -> Option<String> {
            let kind = std::ffi::CString::new("own_login_failure").unwrap();
            let text = std::ffi::CString::new(s).unwrap();
            let ptr = crate::control::ac_control_status_label(kind.as_ptr(), text.as_ptr());
            if ptr.is_null() { return None; }
            let out = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
            crate::ffi::ac_string_free(ptr);
            Some(out)
        };
        assert_eq!(take_label(expired).as_deref(), Some(expired));
        assert_eq!(take_label(expired_manual).as_deref(), Some(expired_manual));
        assert_eq!(take_label("公司登录证书已于 corp.example 过期，钥匙串里还没有新证书，请联系管理员更新后再连接"), None);
    }
}
