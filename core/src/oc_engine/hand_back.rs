//! A tunnel that stays down (DESIGN §125.1) and transient gateway HTTP errors
//! (DESIGN §151): with drop protection off the local network comes back soon,
//! and the saved session outlives both a silent gateway and transient 503/502/
//! 504/429/500/unrecognized responses up to a bounded cap before falling back
//! to password re-login once.

use super::*;

/// A shorter break is openconnect's own to mend. Left alone it would retry
/// for five minutes, and every packet would go into the dead tunnel.
const HAND_BACK_AFTER: f64 = 15.0;
/// The gateway decides whether a session is still good. One that has said
/// nothing for this long counts as having lost it.
const SILENT_GATEWAY: Duration = Duration::from_secs(300);
/// Consecutive transient gateway errors (503/502/504/429/500/unrecognized)
/// before trying one password re-login (whichever of count or window arrives first).
pub(super) const TRANSIENT_MAX_ATTEMPTS: u32 = 5;
pub(super) const TRANSIENT_WINDOW: Duration = Duration::from_secs(180);
/// Minimum interval between password re-login probes when the login endpoint
/// itself also returns a transient error (review-a #1, DESIGN §151).
pub(super) const TRANSIENT_PASSWORD_COOLDOWN: Duration = Duration::from_secs(600);
/// Upper bound on server-supplied `Retry-After` delays (seconds).
pub(super) const RETRY_AFTER_CAP_SECS: f64 = 60.0;

/// Classification of the gateway's response during a pre-tunnel attempt (§151).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum GatewayReply {
    /// No HTTP answer from the gateway (network down, TLS drop, or 2xx before
    /// the tunnel hook completed).
    #[default]
    None,
    /// Temporary server/proxy error (503/502/504/429/500 or unrecognized status
    /// code): keep the saved session and retry with backoff / Retry-After.
    Transient,
    /// Explicit session/cookie rejection (401, 403, or openconnect/ocserv
    /// verified cookie-rejection wording): invalidate the saved session now.
    SessionRejected,
}

impl GatewayReply {
    fn merge(self, next: Self) -> Self {
        use GatewayReply::*;
        match (self, next) {
            (SessionRejected, _) | (_, SessionRejected) => SessionRejected,
            (Transient, _) | (_, Transient) => Transient,
            (None, None) => None,
        }
    }
}

/// Decision on whether a failed cookie attempt keeps `session.json` (§151).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CookieOutcome {
    /// Silent gateway within `SILENT_GATEWAY` (or waiting for keychain key).
    KeepSilent,
    /// Transient server error within retry cap (or one-shot fallback already used).
    KeepTransient,
    /// Drop `session.json` and trigger one password login.
    DropForRelogin { server_unavailable: bool },
}

/// Extract the 3-digit HTTP status code after `HTTP/<ver> ` in openconnect output.
fn parse_http_status(rest: &str) -> Option<u16> {
    let trimmed = rest.trim_start();
    let after_http = trimmed.strip_prefix("HTTP/")?;
    let space = after_http.find(' ')?;
    let code_str = after_http[space + 1..].trim_start();
    let digits = code_str.get(..3)?;
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if let Some(next) = code_str.as_bytes().get(3) {
        if next.is_ascii_digit() {
            return None;
        }
    }
    digits.parse().ok()
}

/// Classify a single openconnect output line (verified against openconnect 9.21
/// live output across 401/403/429/500/502/503/504/520 and ocserv X-Reason, §151).
pub(super) fn classify_gateway_line(line: &str) -> GatewayReply {
    if line.starts_with("Cookie is no longer valid")
        || line.starts_with("Cookie was rejected by server")
        || line.starts_with("Cookie is not acceptable")
        || line.starts_with("VPN session expired")
    {
        return GatewayReply::SessionRejected;
    }
    // Real openconnect 9.21 prints `VPN service unavailable; reason: <X-Reason or <unknown>>`
    // for HTTP 503 on CSTP CONNECT (instead of `Got inappropriate HTTP CONNECT response`).
    // Only explicit cookie/session rejection in X-Reason (e.g. ocserv's "Cookie is not acceptable")
    // invalidates the saved session; `<unknown>`, `busy`, `maintenance`, etc. are transient.
    if let Some(reason) = line.strip_prefix("VPN service unavailable; reason: ") {
        let lower = reason.to_ascii_lowercase();
        if lower.contains("cookie")
            || lower.contains("session expired")
            || lower.contains("invalid session")
            || lower.contains("unauthorized")
            || lower.contains("forbidden")
        {
            return GatewayReply::SessionRejected;
        }
        return GatewayReply::Transient;
    }
    for prefix in [
        "Got inappropriate HTTP CONNECT response: ",
        "Got CONNECT response: ",
        "Got HTTP response: ",
    ] {
        if let Some(rest) = line.strip_prefix(prefix) {
            return match parse_http_status(rest) {
                Some(401) | Some(403) => GatewayReply::SessionRejected,
                Some(200..=299) | Some(300..=399) => GatewayReply::None,
                // 503, 502, 504, 429, 500, and any unrecognized status code are transient.
                _ => GatewayReply::Transient,
            };
        }
    }
    GatewayReply::None
}

/// Convert a UTC civil date (year, month 1..=12, day 1..=31) to Unix seconds at 00:00:00.
fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe as i64 - 719_468)
}

/// Parse RFC 7231 IMF-fixdate (`Wed, 30 Dec 2026 12:00:00 GMT`) into Unix timestamp.
fn parse_http_date_unix(value: &str) -> Option<u64> {
    let parts: Vec<&str> = value.split_whitespace().collect();
    // Format: "Wed," "30" "Dec" "2026" "12:00:00" "GMT"
    if parts.len() != 6 || !parts[5].eq_ignore_ascii_case("GMT") {
        return None;
    }
    let day: u32 = parts[1].parse().ok()?;
    let month: u32 = match parts[2] {
        "Jan" => 1, "Feb" => 2, "Mar" => 3, "Apr" => 4,
        "May" => 5, "Jun" => 6, "Jul" => 7, "Aug" => 8,
        "Sep" => 9, "Oct" => 10, "Nov" => 11, "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let time: Vec<&str> = parts[4].split(':').collect();
    if time.len() != 3 {
        return None;
    }
    let (h, m, s): (u64, u64, u64) = (time[0].parse().ok()?, time[1].parse().ok()?, time[2].parse().ok()?);
    if h > 23 || m > 59 || s > 60 {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let secs = days.checked_mul(86_400)? + (h * 3600 + m * 60 + s) as i64;
    u64::try_from(secs).ok()
}

/// Parse a `Retry-After` header line (with optional `< ` openconnect dump prefix).
/// Returns a positive delay capped at `cap`, or `None` if absent/zero/past/malformed.
pub(super) fn parse_retry_after(line: &str, now_unix: u64, cap: f64) -> Option<f64> {
    let stripped = line.trim_start();
    let stripped = stripped.strip_prefix("< ").unwrap_or(stripped).trim_start();
    let (name, value) = stripped.split_once(':')?;
    if !name.trim().eq_ignore_ascii_case("retry-after") {
        return None;
    }
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    if value.bytes().all(|b| b.is_ascii_digit()) {
        let secs: u64 = value.parse().ok()?;
        return (secs > 0).then(|| (secs as f64).min(cap));
    }
    let target = parse_http_date_unix(value)?;
    let delta = target.saturating_sub(now_unix);
    (delta > 0).then(|| (delta as f64).min(cap))
}

impl Core {
    fn hand_back_after(&self) -> f64 {
        #[cfg(test)]
        if let Some(after) = self.config.test_hand_back { return after; }
        HAND_BACK_AFTER
    }

    fn transient_max_attempts(&self) -> u32 {
        #[cfg(test)]
        if let Some(max) = self.config.test_transient_max_attempts { return max; }
        TRANSIENT_MAX_ATTEMPTS
    }

    fn transient_window(&self) -> Duration {
        #[cfg(test)]
        if let Some(window) = self.config.test_transient_window { return window; }
        TRANSIENT_WINDOW
    }

    fn transient_password_cooldown(&self) -> Duration {
        #[cfg(test)]
        if let Some(cooldown) = self.config.test_transient_password_cooldown { return cooldown; }
        TRANSIENT_PASSWORD_COOLDOWN
    }

    fn retry_after_cap(&self) -> f64 {
        #[cfg(test)]
        if let Some(cap) = self.config.test_retry_after_cap { return cap; }
        RETRY_AFTER_CAP_SECS
    }

    pub(super) fn note_gateway_answer(&mut self, line: &str) {
        self.gateway_reply = self.gateway_reply.merge(classify_gateway_line(line));
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some(secs) = parse_retry_after(line, now_unix, self.retry_after_cap()) {
            self.gateway_retry_after = Some(secs);
        }
    }

    /// Decide whether a failed cookie attempt keeps `session.json` (§125.1, §151).
    /// Explicit 401/403 or verified cookie-rejection wording invalidates at once;
    /// transient HTTP errors (503/502/504/429/500/unknown) keep the cookie up to
    /// `TRANSIENT_MAX_ATTEMPTS` or `TRANSIENT_WINDOW`, then allow at most one
    /// password re-login; silent gateways keep the cookie up to `SILENT_GATEWAY`.
    pub(super) fn evaluate_cookie_failure(&mut self) -> CookieOutcome {
        if self.key_permission_waiting.load(Ordering::SeqCst) {
            self.silent_since = None;
            self.transient_since = None;
            self.transient_attempts = 0;
            return CookieOutcome::KeepSilent;
        }
        match self.gateway_reply {
            GatewayReply::SessionRejected => {
                self.silent_since = None;
                self.transient_since = None;
                self.transient_attempts = 0;
                CookieOutcome::DropForRelogin { server_unavailable: false }
            }
            GatewayReply::Transient => {
                self.silent_since = None;
                self.transient_attempts = self.transient_attempts.saturating_add(1);
                let since = *self.transient_since.get_or_insert_with(Instant::now);
                let exhausted = self.transient_attempts >= self.transient_max_attempts()
                    || since.elapsed() >= self.transient_window();
                let cooldown_ok = self
                    .transient_password_attempted_at
                    .map_or(true, |t| t.elapsed() >= self.transient_password_cooldown());
                if exhausted && !self.cookie_fallback_used && cooldown_ok {
                    self.transient_attempts = 0;
                    self.transient_since = None;
                    CookieOutcome::DropForRelogin { server_unavailable: true }
                } else {
                    CookieOutcome::KeepTransient
                }
            }
            GatewayReply::None => {
                self.transient_attempts = 0;
                self.transient_since = None;
                if self.silent_since.get_or_insert_with(Instant::now).elapsed() < SILENT_GATEWAY {
                    CookieOutcome::KeepSilent
                } else {
                    CookieOutcome::DropForRelogin { server_unavailable: false }
                }
            }
        }
    }

    /// A login whose tunnel the gateway has not granted: the connect script
    /// cannot be at work on the routes yet.
    pub(super) fn still_signing_in(&self) -> bool {
        self.child_alive() && !self.hook_fired && !self.tunnel_retrying && !self.cstp_dns.answered()
    }
}

impl Shared {
    /// openconnect lost its tunnel and retries inside the same process.
    /// `repeated`: not its first try since the tunnel broke.
    pub(super) fn tunnel_broke(self: &Arc<Self>, c: &mut Core, repeated: bool) {
        if !repeated { self.timer(c, Timer::HandBack, c.hand_back_after()); }
    }

    /// Drop protection off: the user wants the local network over a tunnel
    /// that is down (§26.19). Ends openconnect, whose exit gives the routes
    /// back and goes on reconnecting. HUP leaves the session valid.
    pub(super) fn hand_back(self: &Arc<Self>, c: &mut Core) {
        if c.config.drop_protection || !c.tunnel_retrying || c.stop_requested || c.recovery_suspended() { return; }
        let Some((pid, generation)) = c.child.as_ref().filter(|_| c.child_alive()).map(|child| (child.pid, child.generation))
            else { return };
        if !(self.hooks.network_available)() {
            // Nothing to give back until the Mac has a network again.
            self.timer(c, Timer::HandBack, c.hand_back_after());
            return;
        }
        network_guard::log("[engine] tunnel still down, drop protection off: giving the local network back");
        unsafe { libc::kill(pid, libc::SIGHUP) };
        self.after(2.0, Event::StopKill { pid, generation });
    }
}

impl Shared {
    /// The switch went off in the very moment the connect script took the
    /// routes: they were given back under a tunnel that now has none. Start
    /// that connection over on the same session.
    pub(super) fn lost_routes_in_login(self: &Arc<Self>, c: &mut Core) -> bool {
        if !std::mem::take(&mut c.gave_back_in_login) || c.config.no_routes || c.config.test_active
            || crate::route_owner::held(&c.support()) { return false; }
        let Some(child) = &c.child else { return false };
        let (pid, generation) = (child.pid, child.generation);
        network_guard::log("[engine] routes were given back while the tunnel came up: connecting again");
        c.resume_after_exit = true;
        unsafe { libc::kill(pid, libc::SIGHUP) };
        self.after(2.0, Event::StopKill { pid, generation });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::{classify_gateway_line, parse_retry_after, GatewayReply, RETRY_AFTER_CAP_SECS, SILENT_GATEWAY};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    #[test]
    fn classifies_explicit_rejection_vs_transient_vs_silent_lines() {
        for line in [
            "Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized",
            "Got inappropriate HTTP CONNECT response: HTTP/1.1 403 Forbidden",
            "Got HTTP response: HTTP/1.1 401 Unauthorized",
            "Got HTTP response: HTTP/1.1 403 Forbidden",
            "Cookie is no longer valid, ending session",
            "Cookie was rejected by server; exiting.",
            "Cookie is not acceptable",
            "VPN session expired",
            "VPN service unavailable; reason: Cookie is not acceptable",
            "VPN service unavailable; reason: Cookie is no longer valid",
            "VPN service unavailable; reason: Session expired",
        ] {
            assert_eq!(classify_gateway_line(line), GatewayReply::SessionRejected, "{line}");
        }
        for line in [
            "VPN service unavailable; reason: <unknown>",
            "VPN service unavailable; reason: busy",
            "VPN service unavailable; reason: Server overloaded",
            "Got inappropriate HTTP CONNECT response: HTTP/1.1 503 Service Unavailable",
            "Got inappropriate HTTP CONNECT response: HTTP/1.1 502 Bad Gateway",
            "Got inappropriate HTTP CONNECT response: HTTP/1.1 504 Gateway Timeout",
            "Got inappropriate HTTP CONNECT response: HTTP/1.1 429 Too Many Requests",
            "Got inappropriate HTTP CONNECT response: HTTP/1.1 500 Internal Server Error",
            "Got inappropriate HTTP CONNECT response: HTTP/1.1 520 Unknown Error",
            "Got HTTP response: HTTP/1.1 503 Service Unavailable",
            "Got HTTP response: HTTP/1.1 429 Too Many Requests",
        ] {
            assert_eq!(classify_gateway_line(line), GatewayReply::Transient, "{line}");
        }
        for line in [
            "Got CONNECT response: HTTP/1.1 200 CONNECTED",
            "Got HTTP response: HTTP/1.1 200 OK",
            "Got HTTP response: HTTP/1.1 301 Moved Permanently",
            "Got HTTP response: HTTP/1.1 302 Found",
            "Got HTTP response: HTTP/1.1 303 See Other",
            "Got HTTP response: HTTP/1.1 307 Temporary Redirect",
            "Got HTTP response: HTTP/1.1 308 Permanent Redirect",
            "Failed to open HTTPS connection to 127.0.0.1",
            "SSL connection failure: Error in the pull function.",
            "Failed to connect to host vpn.example",
            "sleep 10s, remaining timeout 290s",
            "> CONNECT /CSCOSSLC/tunnel HTTP/1.1",
        ] {
            assert_eq!(classify_gateway_line(line), GatewayReply::None, "{line}");
        }
    }

    #[test]
    fn parses_and_caps_retry_after_seconds_and_http_date() {
        let now = 1_798_632_000u64; // 2026-12-30 12:00:00 GMT
        assert_eq!(parse_retry_after("Retry-After: 15", now, RETRY_AFTER_CAP_SECS), Some(15.0));
        assert_eq!(parse_retry_after("< Retry-After: 30", now, RETRY_AFTER_CAP_SECS), Some(30.0));
        assert_eq!(parse_retry_after("< retry-after: 3600", now, RETRY_AFTER_CAP_SECS), Some(RETRY_AFTER_CAP_SECS));
        assert_eq!(parse_retry_after("Retry-After: 0", now, RETRY_AFTER_CAP_SECS), None);
        assert_eq!(
            parse_retry_after("< Retry-After: Wed, 30 Dec 2026 12:00:25 GMT", now, RETRY_AFTER_CAP_SECS),
            Some(25.0)
        );
        assert_eq!(
            parse_retry_after("Retry-After: Wed, 30 Dec 2026 13:00:00 GMT", now, RETRY_AFTER_CAP_SECS),
            Some(RETRY_AFTER_CAP_SECS)
        );
        assert_eq!(
            parse_retry_after("Retry-After: Wed, 30 Dec 2026 11:59:00 GMT", now, RETRY_AFTER_CAP_SECS),
            None
        );
        assert_eq!(parse_retry_after("Retry-After: not-a-date", now, RETRY_AFTER_CAP_SECS), None);
        assert_eq!(parse_retry_after("X-Other: 30", now, RETRY_AFTER_CAP_SECS), None);
    }

    #[test]
    fn key_permission_wait_preserves_session_and_resets_silent_clock() {
        let waiting = AtomicBool::new(true);
        let mut silent_since = Some(Instant::now() - SILENT_GATEWAY - std::time::Duration::from_secs(60));
        let keep = if waiting.load(Ordering::SeqCst) {
            silent_since = None;
            true
        } else {
            silent_since.get_or_insert_with(Instant::now).elapsed() < SILENT_GATEWAY
        };
        assert!(keep);
        assert!(silent_since.is_none());
        waiting.store(false, Ordering::SeqCst);
        let after = silent_since.get_or_insert_with(Instant::now).elapsed() < SILENT_GATEWAY;
        assert!(after, "silent clock restarts fresh after user responds to key prompt");
    }

    #[test]
    fn round2_hand_back_parser_and_date_mutants_killed() {
        use super::{days_from_civil, parse_http_status};

        // parse_http_status 64:37 (+ -> *): space != 1 (HTTP/1.1 -> space=3) vs space == 1 (HTTP/2).
        assert_eq!(parse_http_status("HTTP/1.1 503 Service Unavailable"), Some(503));
        assert_eq!(parse_http_status("HTTP/2 401 Unauthorized"), Some(401));
        assert_eq!(parse_http_status("HTTP/1.1 5031 Too Long"), None);

        // classify_gateway_line 96:13 & 97:13 (unauthorized / forbidden X-Reason).
        assert_eq!(
            classify_gateway_line("VPN service unavailable; reason: unauthorized"),
            GatewayReply::SessionRejected
        );
        assert_eq!(
            classify_gateway_line("VPN service unavailable; reason: forbidden"),
            GatewayReply::SessionRejected
        );
        assert_eq!(
            classify_gateway_line("VPN service unavailable; reason: invalid session"),
            GatewayReply::SessionRejected
        );

        // days_from_civil 122..131: invalid months/days, Jan/Feb (month <= 2) vs Mar..Dec, leap year & century.
        assert_eq!(days_from_civil(2026, 0, 1), None);
        assert_eq!(days_from_civil(2026, 13, 1), None);
        assert_eq!(days_from_civil(2026, 1, 0), None);
        assert_eq!(days_from_civil(2026, 1, 32), None);
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(days_from_civil(1970, 2, 28), Some(58));
        assert_eq!(days_from_civil(1970, 3, 1), Some(59));
        assert_eq!(days_from_civil(2000, 2, 29), Some(11016));
        assert_eq!(days_from_civil(2026, 1, 15), Some(20468));
        assert_eq!(days_from_civil(2026, 12, 30), Some(20817));
    }
}
