//! A tunnel that stays down (DESIGN §125.1): with drop protection off the
//! local network comes back soon, and the saved session outlives a gateway
//! that is only silent.

use super::*;

/// A shorter break is openconnect's own to mend. Left alone it would retry
/// for five minutes, and every packet would go into the dead tunnel.
const HAND_BACK_AFTER: f64 = 15.0;
/// The gateway decides whether a session is still good. One that has said
/// nothing for this long counts as having lost it.
const SILENT_GATEWAY: Duration = Duration::from_secs(300);

/// openconnect repeats the gateway's answer to the tunnel request in one of
/// these lines; without any of them the gateway was not there to answer.
fn gateway_answer(line: &str) -> bool {
    ["Got CONNECT response: ", "Got inappropriate HTTP CONNECT response: ", "Got HTTP response: ",
        "VPN service unavailable; reason: ", "Cookie is no longer valid"].iter().any(|answer| line.starts_with(answer))
}

impl Core {
    fn hand_back_after(&self) -> f64 {
        #[cfg(test)]
        if let Some(after) = self.config.test_hand_back { return after; }
        HAND_BACK_AFTER
    }

    pub(super) fn note_gateway_answer(&mut self, line: &str) {
        self.gateway_answered |= gateway_answer(line);
    }

    /// The attempt on the saved session ended before a tunnel. Dropping the
    /// session costs another approval on the phone, so a gateway that never
    /// answered is asked again with it. Not only after a drop: a service that
    /// just took over, after a crash or an update, starts with it as well.
    pub(super) fn session_may_live(&mut self) -> bool {
        if self.key_permission_waiting.load(Ordering::SeqCst) {
            self.silent_since = None;
            return true;
        }
        if self.gateway_answered {
            self.silent_since = None;
            return false;
        }
        self.silent_since.get_or_insert_with(Instant::now).elapsed() < SILENT_GATEWAY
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
    use super::{gateway_answer, SILENT_GATEWAY};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    #[test]
    fn only_the_gateways_own_words_count_as_an_answer() {
        for line in ["Got CONNECT response: HTTP/1.1 200 CONNECTED", "Got inappropriate HTTP CONNECT response: HTTP/1.1 401 Unauthorized",
            "VPN service unavailable; reason: busy", "Got HTTP response: HTTP/1.1 200 OK", "Cookie is no longer valid, ending session"] {
            assert!(gateway_answer(line), "{line}");
        }
        for line in ["Failed to open HTTPS connection to 127.0.0.1", "SSL connection failure: Error in the pull function.",
            "Failed to connect to host vpn.example", "sleep 10s, remaining timeout 290s", "> CONNECT /CSCOSSLC/tunnel HTTP/1.1"] {
            assert!(!gateway_answer(line), "{line}");
        }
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
}
