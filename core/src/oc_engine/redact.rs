//! Credential line-injection guards and multiline XML redaction for `oc_engine`
//! (DESIGN.md §146.6, review-a #4).

pub(crate) const LOGIN_PASSWORD_INVALID: &str =
    "密码包含换行符或空字符，无法安全登录；请在设置中重新输入密码。";
pub(crate) const LOGIN_USERNAME_INVALID: &str =
    "用户名包含换行符或空字符，无法安全登录；请在设置中重新填写用户名。";
pub(crate) const LOGIN_GROUP_INVALID: &str =
    "登录组包含换行符或空字符，无法安全登录；请在设置中重新填写登录组。";

pub(crate) fn has_forbidden_line_chars(value: &str) -> bool {
    value.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0'))
}

/// Validates credentials before passing them to `openconnect` (CLI arguments or stdin).
///
/// Leading/trailing spaces in `password` are preserved and allowed because real
/// passwords may contain spaces; `\r`, `\n`, and `\0` are always rejected so extra
/// bytes can never spill into openconnect's open stdin 2FA prompt.
pub(crate) fn validate_login_inputs(
    username: &str,
    group: &str,
    password: Option<&str>,
) -> Result<(), &'static str> {
    if has_forbidden_line_chars(username) {
        return Err(LOGIN_USERNAME_INVALID);
    }
    if has_forbidden_line_chars(group) {
        return Err(LOGIN_GROUP_INVALID);
    }
    if let Some(pw) = password {
        if has_forbidden_line_chars(pw) {
            return Err(LOGIN_PASSWORD_INVALID);
        }
    }
    Ok(())
}

/// Find the closing `>` of an XML tag starting at `open` (`<`), respecting quoted attribute values.
fn find_tag_end(text: &str, open: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (rel, &b) in text.as_bytes()[open + 1..].iter().enumerate() {
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => return Some(open + 1 + rel),
                _ => {}
            },
        }
    }
    None
}

/// Find `</tag>` (ASCII case-insensitive, allowing optional trailing whitespace before `>`)
/// in `text`, returning `(close_tag_start, index_after_gt)`.
fn find_close_tag(text: &str, tag_lower: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    while let Some(rel) = text[at..].find("</") {
        let start = at + rel;
        let name_start = start + 2;
        if let Some(gt_rel) = text[name_start..].find('>') {
            let name_raw = text[name_start..name_start + gt_rel].trim();
            if name_raw.eq_ignore_ascii_case(tag_lower) {
                return Some((start, name_start + gt_rel + 1));
            }
        }
        at = name_start;
        if at >= bytes.len() {
            break;
        }
    }
    None
}

/// Allowlist of tags inside an outgoing `<auth>...</auth>` block whose text is
/// known to be non-secret (container tags + `username`). Every other tag inside
/// `<auth>` is masked regardless of tag name, case, attributes, or line breaks.
fn is_public_auth_tag(tag_lower: &str) -> bool {
    matches!(tag_lower, "config-auth" | "auth" | "username")
}

/// Mask non-whitespace bare text in `range` when already inside an outgoing `<auth>`
/// block (prevents leaks from truncated or tagless continuation lines).
fn mask_bare_auth_text(text: &mut String, start: usize, end: usize) -> isize {
    if start >= end {
        return 0;
    }
    let slice = &text[start..end];
    let prefix_skip = if start == 0 && slice.starts_with("> ") { 2 } else { 0 };
    let body = &slice[prefix_skip..];
    if body.trim().is_empty() {
        return 0;
    }
    let lead_ws = body.len() - body.trim_start().len();
    let trail_ws = body.len() - body.trim_end().len();
    let replace_start = start + prefix_skip + lead_ws;
    let replace_end = end - trail_ws;
    if replace_start >= replace_end {
        return 0;
    }
    let old_len = replace_end - replace_start;
    text.replace_range(replace_start..replace_end, "***");
    3isize - old_len as isize
}

/// Core allowlist-based XML secret redactor shared by single-line and streaming
/// redaction (review-a #4):
/// - Tracks `<auth ...>...</auth>` case-insensitively with or without `> ` prefix
///   (never treats incoming `< ` gateway responses as outgoing `<auth>` blocks).
/// - Masks ALL non-allowlisted fields inside `<auth>` (any tag name, case,
///   attributes, multiline, or unclosed/truncated output).
/// - Always masks `<password ...>` (any case, attributes, multiline, or unclosed)
///   even outside `<auth>`.
pub(crate) fn scan_and_mask_xml(
    line: &str,
    in_auth: &mut bool,
    in_secret_tag: &mut Option<String>,
) -> String {
    let incoming = line.starts_with("< ");
    if incoming {
        *in_auth = false;
    }
    let mut text = line.to_string();
    let mut at = 0usize;

    // 1. Continue masking an unclosed secret tag opened on an earlier line.
    if let Some(tag_lower) = in_secret_tag.clone() {
        let prefix_len = if text.starts_with("> ") { 2 } else { 0 };
        if let Some((rel_close, rel_after)) = find_close_tag(&text[prefix_len..], &tag_lower) {
            let close_start = prefix_len + rel_close;
            let after_close = prefix_len + rel_after;
            if close_start > prefix_len {
                text.replace_range(prefix_len..close_start, "***");
                at = prefix_len + 3 + (after_close - close_start);
            } else {
                at = after_close;
            }
            *in_secret_tag = None;
        } else {
            if text.len() > prefix_len {
                text.replace_range(prefix_len.., "***");
            }
            return text;
        }
    }

    // 2. Scan XML tags in order across the remainder of the line.
    while at < text.len() {
        let Some(rel_open) = text[at..].find('<') else {
            if *in_auth && !incoming {
                let len = text.len();
                let _ = mask_bare_auth_text(&mut text, at, len);
            }
            break;
        };
        let open = at + rel_open;
        if *in_auth && !incoming && open > at {
            let delta = mask_bare_auth_text(&mut text, at, open);
            at = (open as isize + delta) as usize;
        } else {
            at = open;
        }
        let open = at;
        let Some(close) = find_tag_end(&text, open) else {
            // Truncated opening tag (no `>`): stop scanning without leaking trailing text.
            break;
        };
        let inner = text[open + 1..close].trim();
        let value_start = close + 1;

        if inner.is_empty() || inner.starts_with('?') || inner.starts_with('!') {
            at = value_start;
            continue;
        }
        if let Some(closing_rest) = inner.strip_prefix('/') {
            let close_name = closing_rest.split_whitespace().next().unwrap_or("");
            if close_name.eq_ignore_ascii_case("auth") || close_name.eq_ignore_ascii_case("config-auth") {
                *in_auth = false;
            }
            at = value_start;
            continue;
        }
        if inner.ends_with('/') {
            at = value_start;
            continue;
        }

        let tag_raw = inner
            .split(|c: char| c.is_ascii_whitespace() || c == '/')
            .next()
            .unwrap_or("");
        if tag_raw.is_empty() {
            at = value_start;
            continue;
        }
        let tag_lower = tag_raw.to_ascii_lowercase();

        if tag_lower == "auth" {
            if !incoming {
                *in_auth = true;
            }
            at = value_start;
            continue;
        }
        if tag_lower == "config-auth" {
            at = value_start;
            continue;
        }
        if tag_lower == "username" {
            if let Some((_, rel_after)) = find_close_tag(&text[value_start..], "username") {
                at = value_start + rel_after;
            } else {
                break;
            }
            continue;
        }

        let is_secret = tag_lower == "password" || (*in_auth && !incoming && !is_public_auth_tag(&tag_lower));
        if !is_secret {
            at = value_start;
            continue;
        }

        if let Some((rel_stop, rel_after)) = find_close_tag(&text[value_start..], &tag_lower) {
            let stop = value_start + rel_stop;
            let after = value_start + rel_after;
            if stop > value_start {
                text.replace_range(value_start..stop, "***");
                at = value_start + 3 + (after - stop);
            } else {
                at = after;
            }
        } else {
            if value_start < text.len() {
                text.replace_range(value_start.., "***");
            }
            *in_secret_tag = Some(tag_lower);
            break;
        }
    }
    text
}

fn redact_cookies_and_uris(line: &str) -> String {
    let mut out = line.to_string();
    for key in ["webvpncontext=", "webvpn="] {
        let mut from = 0;
        while let Some(i) = out[from..].find(key) {
            let start = from + i + key.len();
            let end = out[start..]
                .find([';', ' ', '\t', '\r', '\n'])
                .map(|e| start + e)
                .unwrap_or(out.len());
            out.replace_range(start..end, "***");
            from = start + 3;
        }
    }
    crate::split_proxy::uri::redact_uris(&out)
}

/// Masks cookies, `<password>` (any case/attrs/multiline/unclosed), all
/// non-allowlisted `<auth>` fields, and proxy URIs in one string.
pub(crate) fn redact_single(line: &str) -> String {
    let mut in_auth = false;
    let mut in_secret_tag = None;
    let masked = scan_and_mask_xml(line, &mut in_auth, &mut in_secret_tag);
    redact_cookies_and_uris(&masked)
}

/// Stateful per-stream redactor for line-by-line openconnect stdout/stderr.
///
/// Tracks `<password>` and outgoing `<auth>...</auth>` blocks across line
/// boundaries (with or without `> ` prefix, any case or attributes) so
/// multiline or truncated XML secrets never leak into logs, tail buffers, or
/// diagnostic bundles.
#[derive(Default)]
pub(crate) struct StreamRedactor {
    in_auth: bool,
    in_secret_tag: Option<String>,
}

impl StreamRedactor {
    pub(crate) fn reset(&mut self) {
        self.in_auth = false;
        self.in_secret_tag = None;
    }

    pub(crate) fn redact_line(&mut self, line: &str) -> String {
        let masked = scan_and_mask_xml(line, &mut self.in_auth, &mut self.in_secret_tag);
        redact_cookies_and_uris(&masked)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network_guard::{Guard, Settings as GuardSettings};
    use crate::oc_engine::{Config, Engine, Hooks, Terminal};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::time::Duration;

    fn fresh_dir(tag: &str) -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "ac-redact-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validate_login_inputs_preserves_spaces_and_rejects_line_breaks_and_nul() {
        assert!(validate_login_inputs("staff", "Staff", Some("  pass with spaces  ")).is_ok());
        assert!(validate_login_inputs("staff", "", Some("p@ss\"'&<>\\")).is_ok());

        for bad in ["a\nb", "a\rb", "a\r\nb", "a\0b", "\n", "\r", "\0"] {
            assert_eq!(validate_login_inputs("staff", "Staff", Some(bad)), Err(LOGIN_PASSWORD_INVALID));
            assert_eq!(validate_login_inputs(bad, "Staff", Some("ok")), Err(LOGIN_USERNAME_INVALID));
            assert_eq!(validate_login_inputs("staff", bad, Some("ok")), Err(LOGIN_GROUP_INVALID));
        }
    }

    #[test]
    fn redact_single_masks_multiline_and_unclosed_password_and_auth_fields() {
        let multi = "> <config-auth><auth><username>staff</username><password>segA\nsegB\r\nsegC</password><answer>otp1\notp2</answer></auth></config-auth>";
        let out = redact_single(multi);
        for leak in ["segA", "segB", "segC", "otp1", "otp2"] {
            assert!(!out.contains(leak), "leaked {leak} in: {out}");
        }
        assert!(out.contains("<username>staff</username>"));
        assert!(out.contains("<password>***</password>"));
        assert!(out.contains("<answer>***</answer>"));

        let unclosed = "> <password>halfSecretValue";
        let out2 = redact_single(unclosed);
        assert!(!out2.contains("halfSecretValue"), "unclosed <password> leaked: {out2}");
        assert_eq!(out2, "> <password>***");
    }

    #[test]
    fn stream_redactor_masks_three_line_split_password_and_auth_without_any_fragment() {
        let mut r = StreamRedactor::default();
        let lines = [
            "> <config-auth client=\"vpn\" type=\"auth-reply\">",
            "> <auth>",
            "> <username>staff</username>",
            "> <password>FRAG_ONE",
            "FRAG_TWO",
            "FRAG_THREE</password>",
            "> <answer>OTP_PART_A",
            "OTP_PART_B</answer>",
            "> </auth>",
            "> </config-auth>",
        ];
        let joined: String = lines.iter().map(|l| format!("{}\n", r.redact_line(l))).collect();
        for leak in ["FRAG_ONE", "FRAG_TWO", "FRAG_THREE", "OTP_PART_A", "OTP_PART_B"] {
            assert!(!joined.contains(leak), "stream leaked {leak} in:\n{joined}");
        }
        assert!(joined.contains("<username>staff</username>"));
        assert!(joined.contains("<password>***"));
        assert!(joined.contains("***</password>"));
        assert!(joined.contains("<answer>***"));
        assert!(joined.contains("***</answer>"));
    }

    #[test]
    fn redaction_covers_unprefixed_multiline_case_attrs_unknown_fields_and_truncated_output() {
        // 1. Multiline continuation WITHOUT `> ` prefix on `<auth>` and subsequent lines,
        //    plus arbitrary unknown field names, uppercase/mixed-case tags, attributes,
        //    and truncated unclosed lines (review-a #4).
        let mut r = StreamRedactor::default();
        let lines = [
            "> <config-auth client=\"vpn\" type=\"auth-reply\">",
            "<AUTH id=\"reply\" type=\"2fa\">",
            "  <Username>staff</Username>",
            "  <answer>NO_PREFIX_OTP</answer>",
            "  <CustomSecret foo=\"bar\">CUSTOM_SECRET_1",
            "CUSTOM_SECRET_2</customsecret>",
            "  <PASSWORD id=\"pw1\">UPPER_PW_PART1",
            "UPPER_PW_PART2</PASSWORD>",
            "  <HalfField attr=\"1\">TRUNCATED_TAIL_SECRET",
        ];
        let joined: String = lines.iter().map(|l| format!("{}\n", r.redact_line(l))).collect();
        for leak in [
            "NO_PREFIX_OTP",
            "CUSTOM_SECRET_1",
            "CUSTOM_SECRET_2",
            "UPPER_PW_PART1",
            "UPPER_PW_PART2",
            "TRUNCATED_TAIL_SECRET",
        ] {
            assert!(!joined.contains(leak), "stream leaked {leak} in:\n{joined}");
        }
        assert!(joined.contains("<Username>staff</Username>"), "username should stay readable:\n{joined}");

        // 2. Single-string redact without `> ` prefix, with attributes, mixed case,
        //    unknown field names, and truncated output.
        let single_cases = [
            (
                "<auth type=\"x\"><username>staff</username><TokenCode id=\"1\">TOK_999</TokenCode></auth>",
                &["TOK_999"][..],
                Some("<username>staff</username>"),
            ),
            (
                "<PASSWORD attr=\"a\">PW_ATTR_CASE</password>",
                &["PW_ATTR_CASE"][..],
                None,
            ),
            (
                "<AUTH><Passcode>HALF_UNCLOSED_VAL",
                &["HALF_UNCLOSED_VAL"][..],
                None,
            ),
            (
                "<password id=\"p\">HALF_PW_ATTR",
                &["HALF_PW_ATTR"][..],
                None,
            ),
        ];
        for (input, leaks, keep) in single_cases {
            let out = redact_single(input);
            for leak in leaks {
                assert!(!out.contains(leak), "redact_single leaked {leak} in: {out}");
            }
            if let Some(k) = keep {
                assert!(out.contains(k), "redact_single must keep {k} in: {out}");
            }
        }

        // 3. Incoming gateway response (`< ` prefix) keeps user-facing <message> readable.
        let mut r_in = StreamRedactor::default();
        let incoming = "< <config-auth><auth id=\"challenge\"><message>Enter your 6-digit code</message></auth></config-auth>";
        let out_in = r_in.redact_line(incoming);
        assert!(
            out_in.contains("Enter your 6-digit code"),
            "incoming gateway message must remain readable: {out_in}"
        );
    }

    #[test]
    fn engine_stops_without_spawning_on_newline_or_nul_credentials() {
        let cases = [
            ("pw-lf", "staff", "Staff", "good\n999999", LOGIN_PASSWORD_INVALID),
            ("pw-cr", "staff", "Staff", "good\r999999", LOGIN_PASSWORD_INVALID),
            ("pw-nul", "staff", "Staff", "good\0tail", LOGIN_PASSWORD_INVALID),
            ("user-lf", "staff\nevil", "Staff", "good", LOGIN_USERNAME_INVALID),
            ("group-lf", "staff", "Staff\nevil", "good", LOGIN_GROUP_INVALID),
        ];
        for (tag, user, group, pass, expected_err) in cases {
            let dir = fresh_dir(tag);
            let spawn_log = dir.join("spawns.log");
            let oc = dir.join("openconnect");
            std::fs::write(&oc, format!("#!/bin/sh\necho spawned >> '{}'\nexit 0\n", spawn_log.display())).unwrap();
            std::fs::set_permissions(&oc, std::fs::Permissions::from_mode(0o755)).unwrap();

            let guard = Arc::new(Guard::new(GuardSettings {
                support_dir: dir.clone(),
                boot: Some("b1".into()),
                grace: Duration::from_secs(60),
                pfctl: None,
            }));
            let (term_tx, term_rx) = mpsc::channel();
            let details = Arc::new(Mutex::new(Vec::<String>::new()));
            let details_c = Arc::clone(&details);

            let config = Config {
                no_routes: true,
                test_active: true,
                test_openconnect: Some(oc.to_string_lossy().into_owned()),
                script_path: "/usr/bin/true".into(),
                support_dir: dir.to_string_lossy().into_owned(),
                cookie_store_path: dir.join("session.json").to_string_lossy().into_owned(),
                drop_protection: false,
                server: "https://vpn.example".into(),
                username: user.into(),
                group: group.into(),
                password: pass.into(),
                boot_session: "b1".into(),
                ..Config::default()
            };
            let engine = Engine::new(
                config,
                Hooks {
                    state: Box::new(move |_, d| details_c.lock().unwrap().push(d.to_owned())),
                    terminal: Box::new(move |code| { let _ = term_tx.send(code); }),
                    network_available: Box::new(|| true),
                    physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                    local_dns: Box::new(|_| vec!["192.168.1.1".into()]),
                    system_roots: Box::new(|| None),
                    verify_bundled_code: Box::new(|_| true),
                    stopped: Box::new(|| {}),
                },
                guard,
            );
            engine.start();
            let code = term_rx.recv_timeout(Duration::from_secs(5)).expect("must stop immediately");
            assert_eq!(code, Terminal::AuthFailure as i32, "{tag}: must stop with AuthFailure");
            std::thread::sleep(Duration::from_millis(120));
            assert!(!spawn_log.exists(), "{tag}: openconnect must NEVER be spawned on invalid credentials");
            let info = engine.info();
            assert_eq!(info.last_error.as_deref(), Some(expected_err), "{tag}: clear error message");
            assert!(!details.lock().unwrap().iter().any(|d| d.contains("999999") || d.contains("evil")));

            // Diagnostic report built from this engine state must contain zero credential fragments.
            let diag_json = serde_json::json!({
                "connection": {
                    "state": "disconnected",
                    "last_error": info.last_error,
                }
            });
            let report = crate::diagnostics::report(&diag_json.to_string()).unwrap();
            for leak in ["good", "999999", "evil"] {
                assert!(!report.contains(leak), "{tag}: diagnostic report leaked {leak}");
            }

            engine.stop(false, false);
            drop(engine);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn engine_multiline_child_output_never_leaks_secret_into_tail_or_diagnostics() {
        let dir = fresh_dir("multiline-log");
        let oc = dir.join("openconnect");
        let oc_tmp = dir.join(".openconnect.tmp");
        std::fs::write(
            &oc_tmp,
            "#!/bin/sh\n\
             read -r _ || true\n\
             printf '> <config-auth><auth>\\n'\n\
             printf '> <username>staff</username>\\n'\n\
             printf '> <password>SECRET_LINE_1\\n'\n\
             printf 'SECRET_LINE_2\\n'\n\
             printf 'SECRET_LINE_3</password>\\n'\n\
             printf '> </auth></config-auth>\\n'\n\
             printf '> <config-auth client=\"vpn\" type=\"auth-reply\"><auth><username>staff</username><password>SINGLE_LINE_SECRET</password></auth></config-auth>\\n'\n\
             printf 'Got HTTP response: HTTP/1.1 200 OK\\n'\n\
             printf 'Login failed.\\n' >&2\n\
             exit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&oc_tmp, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::rename(&oc_tmp, &oc).unwrap();

        let guard = Arc::new(Guard::new(GuardSettings {
            support_dir: dir.clone(),
            boot: Some("b1".into()),
            grace: Duration::from_secs(60),
            pfctl: None,
        }));
        let (term_tx, term_rx) = mpsc::channel();
        let config = Config {
            no_routes: true,
            test_active: true,
            test_openconnect: Some(oc.to_string_lossy().into_owned()),
            script_path: "/usr/bin/true".into(),
            support_dir: dir.to_string_lossy().into_owned(),
            cookie_store_path: dir.join("session.json").to_string_lossy().into_owned(),
            drop_protection: false,
            server: "https://vpn.example".into(),
            username: "staff".into(),
            password: "clean-password".into(),
            boot_session: "b1".into(),
            approval_quiet_secs: 30.0,
            approval_expiry_minimum: 60.0,
            ..Config::default()
        };
        let engine = Engine::new(
            config,
            Hooks {
                state: Box::new(|_, _| {}),
                terminal: Box::new(move |code| { let _ = term_tx.send(code); }),
                network_available: Box::new(|| true),
                physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                local_dns: Box::new(|_| vec!["192.168.1.1".into()]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| true),
                stopped: Box::new(|| {}),
            },
            guard,
        );
        engine.start();
        let _ = term_rx.recv_timeout(Duration::from_secs(5)).expect("engine must finish");
        let tail_joined = engine.shared.core.lock().unwrap().tail.join("\n");
        for leak in ["SECRET_LINE_1", "SECRET_LINE_2", "SECRET_LINE_3", "SINGLE_LINE_SECRET"] {
            assert!(!tail_joined.contains(leak), "engine tail leaked {leak}:\n{tail_joined}");
        }
        assert!(tail_joined.contains("<password>***"));
        engine.stop(false, false);
        drop(engine);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
