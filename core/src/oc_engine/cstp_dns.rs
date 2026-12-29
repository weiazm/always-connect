use std::net::IpAddr;

pub(super) const CONNECT_REQUEST: &str = "> CONNECT /CSCOSSLC/tunnel HTTP/1.1";

/// OpenConnect 9.21 emits this from ssl_reconnect after a failed transport
/// connection, even when script-tun suppresses its attempt-reconnect hook.
pub(super) fn is_retry_wait(line: &str) -> bool {
    let Some((delay, remaining)) = line.strip_prefix("sleep ")
        .and_then(|line| line.split_once("s, remaining timeout "))
    else { return false; };
    delay.parse::<u32>().is_ok()
        && remaining.strip_suffix('s').is_some_and(|value| value.parse::<u32>().is_ok())
}

/// OpenConnect's own words when the tunnel's transport goes down or is
/// renewed (DESIGN §114). Only the last 40 lines are kept otherwise, so a
/// reconnect a minute later left no trace of why it happened. None of these
/// lines carries a host name, a cookie or a user name.
pub(super) fn transport_event(line: &str) -> bool {
    const EXACT: &[&str] = &[
        "CSTP Dead Peer Detection detected dead peer!", "DTLS Dead Peer Detection detected dead peer!",
        "CSTP rekey due", "DTLS rekey due", "DTLS Rehandshake failed; reconnecting.", "Idle timeout",
        "Reconnect failed", "CSTP reconnect failed", "Failed to send keepalive request. Expect disconnect",
        "Session terminated by server; exiting.",
    ];
    const PREFIX: &[&str] = &[
        "Received server disconnect",
        "Server terminated connection",
        "Read error on ",
        "Write error on ",
    ];
    EXACT.contains(&line) || PREFIX.iter().any(|prefix| line.starts_with(prefix))
}

/// OpenConnect 9.21 server-initiated disconnect lines (`cstp.c` / `mainloop.c`):
/// - `Received server disconnect: %02x '%s'`
/// - `Received server disconnect`
/// - `Session terminated by server; exiting.`
/// - `Server terminated connection` / `Server terminated connection (<reason>)`
/// Returns `Some(reason)` when the line indicates a server-initiated disconnect,
/// with `reason = Some(text)` if OpenConnect printed a non-empty reason payload
/// (DESIGN §136.4).
pub(super) fn server_disconnect(line: &str) -> Option<Option<String>> {
    const MAX_REASON_CHARS: usize = 120;
    let clean = |raw: &str| -> Option<String> {
        let text: String = raw
            .chars()
            .filter(|ch| !ch.is_control())
            .take(MAX_REASON_CHARS)
            .collect();
        let trimmed = text.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    };
    if let Some(rest) = line.strip_prefix("Received server disconnect: ") {
        if let Some((_, quoted)) = rest.split_once('\'') {
            let reason = quoted.strip_suffix('\'').unwrap_or(quoted);
            return Some(clean(reason));
        }
        return Some(None);
    }
    if line == "Received server disconnect" || line == "Session terminated by server; exiting." {
        return Some(None);
    }
    if let Some(rest) = line.strip_prefix("Server terminated connection") {
        let reason = rest
            .trim()
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'))
            .and_then(clean);
        return Some(reason);
    }
    None
}

/// The same line again this soon is not logged again: an outage retried
/// every few seconds must not fill the log (AGENTS.md: logs are bounded).
pub(super) const TRANSPORT_EVENT_REPEAT: std::time::Duration = std::time::Duration::from_secs(60);

pub(super) fn log_transport_event(last: &Option<(String, std::time::Instant)>, line: &str, now: std::time::Instant) -> bool {
    last.as_ref().is_none_or(|(seen, at)| seen != line || now.duration_since(*at) >= TRANSPORT_EVENT_REPEAT)
}

/// OpenConnect 9.21 prepares the script environment when it creates the
/// tunnel, but negotiates a new option list on each successful CSTP CONNECT.
#[derive(Default)]
pub(super) enum CstpDns {
    #[default]
    Idle,
    Request,
    Headers {
        count: u8,
        listener: Option<u16>,
        servers: Vec<String>,
    },
    Accepted(Vec<String>, Option<u16>),
}

impl CstpDns {
    pub(super) fn accepted(&self) -> Option<&[String]> {
        match self {
            Self::Accepted(servers, _) => Some(servers),
            _ => None,
        }
    }

    pub(super) fn listener(&self) -> Option<u16> {
        match self { Self::Accepted(_, port) => *port, _ => None }
    }

    pub(super) fn retire_listener(&mut self) {
        match self {
            Self::Accepted(_, listener) | Self::Headers { listener, .. } => *listener = None,
            _ => {}
        }
    }

    /// The gateway took the tunnel request: the connect script may run now.
    pub(super) fn answered(&self) -> bool {
        matches!(self, Self::Headers { .. } | Self::Accepted(..))
    }

    /// Older clients that emit only a hook still use its DNS. If a new
    /// negotiation has already started, that cached hook is no longer proof.
    pub(super) fn for_reconnect_hook(&self) -> Option<&[String]> {
        match self {
            Self::Idle => None,
            Self::Accepted(servers, _) => Some(servers),
            Self::Request | Self::Headers { .. } => Some(&[]),
        }
    }

    /// Return true only after the CLI accepted the complete option set.
    pub(super) fn observe(&mut self, line: &str) -> bool {
        if line == CONNECT_REQUEST {
            *self = Self::Request;
        } else if matches!(self, Self::Request)
            && line.starts_with("Got CONNECT response: HTTP/1.1 200 ")
        {
            *self = Self::Headers {
                count: 0,
                listener: None,
                servers: Vec::new(),
            };
        } else if let Self::Headers { count, servers, listener } = self {
            if let Some((_, value)) = line.split_once(':').filter(|(name, _)| name.eq_ignore_ascii_case("X-DTLS-Port")) {
                // Duplicates or malformed values never identify a relay socket.
                *listener = Some(if listener.is_some() { 0 } else { value.trim().parse::<u16>().unwrap_or(0) });
            } else if let Some(value) = line.strip_prefix("X-CSTP-DNS: ") {
                // libopenconnect consumes at most three options in wire order.
                if *count < 3 {
                    *count += 1;
                    if let Ok(ip) = value.trim().parse::<IpAddr>() {
                        servers.push(ip.to_string());
                    }
                }
            } else if line.starts_with("CSTP connected. DPD ") {
                *self = Self::Accepted(std::mem::take(servers), *listener);
                return true;
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openconnect_transport_events_are_recognised_and_not_repeated() {
        for line in ["CSTP Dead Peer Detection detected dead peer!", "CSTP rekey due",
                     "Received server disconnect: b0 'User disconnected'",
                     "Received server disconnect",
                     "Session terminated by server; exiting.",
                     "Server terminated connection (idle timeout)", "Read error on SSL session: The TLS connection was non-properly terminated.",
                     "Write error on SSL session: Error in the push function.", "DTLS Dead Peer Detection detected dead peer!"] {
            assert!(transport_event(line), "{line}");
        }
        for line in ["Got CSTP Keepalive", "Send CSTP DPD", CONNECT_REQUEST, "CSTP connected. DPD 30, Keepalive 20", "sleep 5s, remaining timeout 300s"] {
            assert!(!transport_event(line), "{line}");
        }
        let now = std::time::Instant::now();
        let dead = "CSTP Dead Peer Detection detected dead peer!";
        assert!(log_transport_event(&None, dead, now));
        let last = Some((dead.to_owned(), now));
        assert!(!log_transport_event(&last, dead, now + std::time::Duration::from_secs(5)), "a retry loop logs once a minute");
        assert!(log_transport_event(&last, "CSTP rekey due", now), "a different cause is logged at once");
        assert!(log_transport_event(&last, dead, now + TRANSPORT_EVENT_REPEAT));
    }

    #[test]
    fn openconnect_server_disconnect_lines_are_parsed() {
        assert_eq!(
            server_disconnect("Received server disconnect: b0 'User disconnected'"),
            Some(Some("User disconnected".to_owned()))
        );
        assert_eq!(
            server_disconnect("Received server disconnect: 00 ''"),
            Some(None)
        );
        assert_eq!(server_disconnect("Received server disconnect"), Some(None));
        assert_eq!(
            server_disconnect("Session terminated by server; exiting."),
            Some(None)
        );
        assert_eq!(
            server_disconnect("Server terminated connection (idle timeout)"),
            Some(Some("idle timeout".to_owned()))
        );
        assert_eq!(server_disconnect("Server terminated connection"), Some(None));
        assert_eq!(server_disconnect("CSTP Dead Peer Detection detected dead peer!"), None);
        assert_eq!(server_disconnect("Got CSTP Keepalive"), None);
    }

    #[test]
    fn only_complete_negotiations_supply_dns_and_withdrawal_is_explicit() {
        let mut state = CstpDns::default();
        let request = "> CONNECT /CSCOSSLC/tunnel HTTP/1.1";
        let response = "Got CONNECT response: HTTP/1.1 200 OK";
        let accepted = "CSTP connected. DPD 30, Keepalive 20";
        for line in [response, "X-CSTP-DNS: 192.0.2.9", accepted] {
            state.observe(line);
        }
        assert!(state.accepted().is_none());
        assert!(state.for_reconnect_hook().is_none());
        for line in [
            request,
            response,
            "X-CSTP-DNS: 192.0.2.10",
            request,
            response,
            "X-CSTP-DNS: 192.0.2.11",
            "X-CSTP-DNS: invalid",
            "X-CSTP-DNS: 192.0.2.13",
            "X-CSTP-DNS: 192.0.2.14",
        ] {
            state.observe(line);
        }
        assert!(state.accepted().is_none());
        assert_eq!(state.for_reconnect_hook().unwrap().len(), 0);
        assert!(state.observe(accepted));
        assert_eq!(state.accepted().unwrap(), ["192.0.2.11", "192.0.2.13"]);
        for line in [request, response, accepted] {
            state.observe(line);
        }
        assert!(state.accepted().unwrap().is_empty());
    }
}
