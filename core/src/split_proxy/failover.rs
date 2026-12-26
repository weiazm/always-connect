//! Per-hop failover state machine for split proxies:
//! `proxy 1 direct -> proxy 1 via Cisco VPN -> proxy 2 direct -> proxy 2 via Cisco VPN -> ...`
//!
//! Tracks independent exponential backoff per `(proxy_index, Road)`,
//! hysteresis against flapping, consecutive proxy-DNS timeout escalation,
//! and single-flight non-blocking reprobe admission with zero background timers.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// Exponential cooldown steps for a failed hop: 1m -> 2m -> 5m -> 10m.
pub(crate) const COOLDOWN_STEPS: &[Duration] = &[
    Duration::from_secs(60),
    Duration::from_secs(120),
    Duration::from_secs(300),
    Duration::from_secs(600),
];

/// If a hop recovers and fails again within this window, escalate to the next
/// cooldown step instead of resetting to step 0 (anti-flap hysteresis).
pub(crate) const HYSTERESIS_WINDOW: Duration = Duration::from_secs(30);

/// Consecutive proxy-DNS timeouts on one hop that mark it cooling so later
/// connections/queries fail over instead of stalling on a blackholed path.
pub(crate) const DOH_TIMEOUT_THRESHOLD: u32 = 2;

/// Consecutive post-connect zero-byte-reply failures on one hop (0-RTT streams
/// killed after TCP connect without an alternate hop confirming) that demote it.
pub(crate) const ZERO_REPLY_THRESHOLD: u32 = 2;

/// Maximum end-to-end dial budget across all hops in one request's chain.
pub(crate) const CHAIN_BUDGET: Duration = Duration::from_secs(12);

/// Road used to reach a proxy server.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Road {
    Direct,
    Tunnel,
}

/// One concrete `(proxy_index, Road)` hop in a site's failover sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Hop {
    pub proxy: usize,
    pub road: Road,
}

impl Hop {
    pub(crate) const fn new(proxy: usize, road: Road) -> Self {
        Self { proxy, road }
    }
}

#[derive(Clone, Debug, Default)]
struct HopRecord {
    /// Current index into `COOLDOWN_STEPS` (0..COOLDOWN_STEPS.len()).
    step: usize,
    /// When the current cooldown ends; `Some` while the hop is demoted.
    cooldown_until: Option<Instant>,
    /// Last time this hop transitioned from demoted/failed back to healthy.
    recovered_at: Option<Instant>,
    /// Last time a real connection or probe succeeded on this hop.
    last_ok_at: Option<Instant>,
    /// Consecutive DoH timeouts observed on this hop.
    doh_timeouts: u32,
    /// Consecutive post-connect zero-byte-reply stream failures on this hop.
    zero_replies: u32,
}

impl HopRecord {
    fn is_demoted(&self) -> bool {
        self.cooldown_until.is_some()
    }

    fn is_cooling(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| now < until)
    }

    fn cooldown_expired(&self, now: Instant) -> bool {
        self.cooldown_until.is_some_and(|until| now >= until)
    }
}

/// State machine owned by `Routing` (protected by a single `Mutex`).
#[derive(Default)]
pub(crate) struct FailoverState {
    hops: HashMap<Hop, HopRecord>,
    /// Hops currently undergoing a single-flight asynchronous reprobe.
    reprobing: HashSet<Hop>,
}

impl FailoverState {
    /// Marks `(proxy, road)` as failed at `now`, entering or escalating backoff.
    pub(crate) fn mark_failed(&mut self, proxy: usize, road: Road, now: Instant) -> Duration {
        let hop = Hop::new(proxy, road);
        let rec = self.hops.entry(hop).or_default();
        rec.doh_timeouts = 0;
        rec.zero_replies = 0;
        let escalate = rec.is_demoted()
            || rec
                .recovered_at
                .is_some_and(|at| now.saturating_duration_since(at) < HYSTERESIS_WINDOW);
        if escalate {
            rec.step = (rec.step + 1).min(COOLDOWN_STEPS.len() - 1);
        } else {
            rec.step = 0;
        }
        let duration = COOLDOWN_STEPS[rec.step];
        rec.cooldown_until = Some(now + duration);
        duration
    }

    /// Marks `(proxy, road)` as healthy at `now`.
    pub(crate) fn mark_succeeded(&mut self, proxy: usize, road: Road, now: Instant) {
        let hop = Hop::new(proxy, road);
        let rec = self.hops.entry(hop).or_default();
        rec.doh_timeouts = 0;
        rec.zero_replies = 0;
        if rec.is_demoted() {
            rec.cooldown_until = None;
            rec.recovered_at = Some(now);
        } else if rec
            .recovered_at
            .is_some_and(|at| now.saturating_duration_since(at) >= HYSTERESIS_WINDOW)
        {
            rec.step = 0;
            rec.recovered_at = None;
        }
        rec.last_ok_at = Some(now);
    }

    /// Records one proxy-DNS query outcome on `(proxy, road)`.
    /// Returns `true` when consecutive timeouts reached `DOH_TIMEOUT_THRESHOLD`
    /// and the hop was newly demoted into cooldown.
    pub(crate) fn note_doh_outcome(
        &mut self,
        proxy: usize,
        road: Road,
        timed_out: bool,
        now: Instant,
    ) -> bool {
        let hop = Hop::new(proxy, road);
        if !timed_out {
            if let Some(rec) = self.hops.get_mut(&hop) {
                rec.doh_timeouts = 0;
            }
            return false;
        }
        let rec = self.hops.entry(hop).or_default();
        rec.doh_timeouts = rec.doh_timeouts.saturating_add(1);
        if rec.doh_timeouts >= DOH_TIMEOUT_THRESHOLD {
            self.mark_failed(proxy, road, now);
            return true;
        }
        false
    }

    /// Records a post-connect zero-byte-reply failure on `(proxy, road)` when
    /// no alternate hop could confirm the site is alive. Demotes the hop after
    /// `ZERO_REPLY_THRESHOLD` consecutive occurrences (DESIGN §131).
    pub(crate) fn note_zero_reply(&mut self, proxy: usize, road: Road, now: Instant) -> bool {
        let hop = Hop::new(proxy, road);
        let rec = self.hops.entry(hop).or_default();
        rec.zero_replies = rec.zero_replies.saturating_add(1);
        if rec.zero_replies >= ZERO_REPLY_THRESHOLD {
            self.mark_failed(proxy, road, now);
            return true;
        }
        false
    }

    /// True if this hop should be skipped while a healthier hop exists
    /// (either still in cooldown, or waiting for its single-flight reprobe to
    /// confirm recovery before cutting live traffic back).
    pub(crate) fn is_demoted_at(&self, proxy: usize, road: Road, now: Instant) -> bool {
        self.hops
            .get(&Hop::new(proxy, road))
            .is_some_and(|r| r.is_cooling(now) || r.cooldown_expired(now))
    }

    /// True when the hop's cooldown has expired and no reprobe is currently in flight.
    /// Claims the single-flight slot so only one background reprobe runs at a time.
    pub(crate) fn try_claim_reprobe(&mut self, proxy: usize, road: Road, now: Instant) -> bool {
        let hop = Hop::new(proxy, road);
        let expired = self
            .hops
            .get(&hop)
            .is_some_and(|r| r.cooldown_expired(now));
        if !expired || self.reprobing.contains(&hop) {
            return false;
        }
        self.reprobing.insert(hop);
        true
    }

    /// Completes a claimed single-flight reprobe and updates the hop's state.
    pub(crate) fn finish_reprobe(&mut self, proxy: usize, road: Road, succeeded: bool, now: Instant) {
        let hop = Hop::new(proxy, road);
        self.reprobing.remove(&hop);
        if succeeded {
            self.mark_succeeded(proxy, road, now);
        } else {
            self.mark_failed(proxy, road, now);
        }
    }

    /// True when `proxy` is currently using the Cisco VPN tunnel road:
    /// direct is demoted while tunnel is available and not demoted, and tunnel
    /// has been confirmed usable (or selected while direct is cooling).
    pub(crate) fn using_tunnel(&self, proxy: usize, has_tunnel: bool, now: Instant) -> bool {
        if !has_tunnel {
            return false;
        }
        let direct_demoted = self.is_demoted_at(proxy, Road::Direct, now);
        let tunnel_demoted = self.is_demoted_at(proxy, Road::Tunnel, now);
        let tunnel_ok = self
            .hops
            .get(&Hop::new(proxy, Road::Tunnel))
            .is_some_and(|r| r.last_ok_at.is_some());
        direct_demoted && !tunnel_demoted && tunnel_ok
    }

    /// True when direct is demoted AND either no tunnel road exists or tunnel
    /// is also demoted (meaning this proxy is skipped in favour of later proxies).
    pub(crate) fn is_proxy_skipped(&self, proxy: usize, has_tunnel: bool, now: Instant) -> bool {
        if !self.is_demoted_at(proxy, Road::Direct, now) {
            return false;
        }
        !has_tunnel || self.is_demoted_at(proxy, Road::Tunnel, now)
    }

    /// True when `proxy` should prefer `Road::Tunnel` on the next request
    /// (direct is demoted, tunnel is available and not demoted).
    pub(crate) fn should_prefer_tunnel(&self, proxy: usize, has_tunnel: bool, now: Instant) -> bool {
        has_tunnel
            && self.is_demoted_at(proxy, Road::Direct, now)
            && !self.is_demoted_at(proxy, Road::Tunnel, now)
    }

    /// Clears all state for one proxy (config change).
    pub(crate) fn clear_proxy(&mut self, proxy: usize) {
        self.hops.retain(|hop, _| hop.proxy != proxy);
        self.reprobing.retain(|hop| hop.proxy != proxy);
    }

    /// Clears all hops' cooldowns and reprobe state (network change, wake, reset).
    pub(crate) fn clear_all(&mut self) {
        self.hops.clear();
        self.reprobing.clear();
    }

    /// Clears only tunnel hops (when Cisco VPN disconnects or tunnel interface changes).
    pub(crate) fn clear_tunnel_hops(&mut self) {
        self.hops.retain(|hop, _| hop.road != Road::Tunnel);
        self.reprobing.retain(|hop| hop.road != Road::Tunnel);
    }

    #[cfg(test)]
    pub(crate) fn cooldown_until(&self, proxy: usize, road: Road) -> Option<Instant> {
        self.hops.get(&Hop::new(proxy, road)).and_then(|r| r.cooldown_until)
    }

    /// Expands a proxy priority chain into an ordered list of hops:
    /// for each proxy `p`, `(p, Direct)` followed by `(p, Tunnel)` when `has_tunnel(p)`.
    #[cfg(test)]
    pub(crate) fn expand_hops<F>(chain: &[usize], mut has_tunnel: F) -> Vec<Hop>
    where
        F: FnMut(usize) -> bool,
    {
        let mut hops = Vec::with_capacity(chain.len() * 2);
        for &p in chain {
            hops.push(Hop::new(p, Road::Direct));
            if has_tunnel(p) {
                hops.push(Hop::new(p, Road::Tunnel));
            }
        }
        hops
    }

    /// Selects the ordered attempt sequence for a request and returns any
    /// expired higher-priority hops that should be asynchronously reprobed
    /// (single-flight claimed) while the request proceeds on healthy hops.
    #[cfg(test)]
    pub(crate) fn plan_attempts(&mut self, hops: &[Hop], now: Instant) -> (Vec<Hop>, Vec<Hop>) {
        let mut healthy = Vec::with_capacity(hops.len());
        let mut demoted = Vec::new();
        let mut to_reprobe = Vec::new();
        for &hop in hops {
            if self.is_demoted_at(hop.proxy, hop.road, now) {
                demoted.push(hop);
            } else {
                healthy.push(hop);
            }
        }
        if !healthy.is_empty() {
            // Only reprobe demoted hops that have higher priority than the
            // first healthy hop (so lower-priority failed hops don't cause
            // unnecessary probes while a better hop is working).
            let best_healthy_pos = hops.iter().position(|h| *h == healthy[0]).unwrap_or(0);
            for &hop in &hops[..best_healthy_pos] {
                if self.try_claim_reprobe(hop.proxy, hop.road, now) {
                    to_reprobe.push(hop);
                }
            }
            healthy.extend(demoted);
            (healthy, to_reprobe)
        } else {
            // Every hop is currently demoted: try all hops in original priority order.
            (hops.to_vec(), Vec::new())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exponential_backoff_and_hysteresis_prevent_flapping() {
        let mut st = FailoverState::default();
        let t0 = Instant::now();

        assert_eq!(st.mark_failed(0, Road::Direct, t0), Duration::from_secs(60));
        assert!(st.is_demoted_at(0, Road::Direct, t0 + Duration::from_secs(30)));

        // Cooldown expires after 60s -> claim reprobe -> reprobe fails -> 120s.
        let t1 = t0 + Duration::from_secs(61);
        assert!(st.try_claim_reprobe(0, Road::Direct, t1));
        assert!(!st.try_claim_reprobe(0, Road::Direct, t1), "single-flight rejects duplicate");
        st.finish_reprobe(0, Road::Direct, false, t1);
        assert!(st.is_demoted_at(0, Road::Direct, t1 + Duration::from_secs(100)));

        // Reprobe succeeds after 120s -> recovered.
        let t2 = t1 + Duration::from_secs(121);
        assert!(st.try_claim_reprobe(0, Road::Direct, t2));
        st.finish_reprobe(0, Road::Direct, true, t2);
        assert!(!st.is_demoted_at(0, Road::Direct, t2));

        // Fails again within 30s hysteresis window -> escalates straight to 300s (step 2).
        let t3 = t2 + Duration::from_secs(10);
        assert_eq!(st.mark_failed(0, Road::Direct, t3), Duration::from_secs(300));

        // Fails again -> capped at 600s.
        let t4 = t3 + Duration::from_secs(301);
        assert_eq!(st.mark_failed(0, Road::Direct, t4), Duration::from_secs(600));
        let t5 = t4 + Duration::from_secs(601);
        assert_eq!(st.mark_failed(0, Road::Direct, t5), Duration::from_secs(600));
    }

    #[test]
    fn stable_recovery_past_hysteresis_resets_backoff_step() {
        let mut st = FailoverState::default();
        let t0 = Instant::now();
        st.mark_failed(0, Road::Direct, t0);
        let t1 = t0 + Duration::from_secs(61);
        st.finish_reprobe(0, Road::Direct, false, t1); // step 1 (120s)
        let t2 = t1 + Duration::from_secs(121);
        st.finish_reprobe(0, Road::Direct, true, t2); // recovered at t2
        let t3 = t2 + Duration::from_secs(45); // > 30s hysteresis
        st.mark_succeeded(0, Road::Direct, t3); // resets step to 0
        assert_eq!(st.mark_failed(0, Road::Direct, t3 + Duration::from_secs(5)), Duration::from_secs(60));
    }

    #[test]
    fn expand_and_plan_attempts_follow_direct_then_tunnel_then_next_proxy() {
        let mut st = FailoverState::default();
        let t0 = Instant::now();
        // Proxy 0 = HY2 (no tunnel), Proxy 1 = VLESS (has tunnel), Proxy 2 = SS2022 (has tunnel)
        let hops = FailoverState::expand_hops(&[0, 1, 2], |p| p != 0);
        assert_eq!(
            hops,
            vec![
                Hop::new(0, Road::Direct),
                Hop::new(1, Road::Direct),
                Hop::new(1, Road::Tunnel),
                Hop::new(2, Road::Direct),
                Hop::new(2, Road::Tunnel),
            ]
        );

        // Proxy 0 direct fails, Proxy 1 direct fails, Proxy 1 tunnel succeeds.
        st.mark_failed(0, Road::Direct, t0);
        st.mark_failed(1, Road::Direct, t0);
        st.mark_succeeded(1, Road::Tunnel, t0);
        assert!(st.is_proxy_skipped(0, false, t0));
        assert!(!st.is_proxy_skipped(1, true, t0));
        assert!(st.using_tunnel(1, true, t0));

        // During cooldown: Proxy 1 tunnel is first, no reprobes triggered yet.
        let (order, reprobes) = st.plan_attempts(&hops, t0 + Duration::from_secs(10));
        assert_eq!(order[0], Hop::new(1, Road::Tunnel));
        assert!(reprobes.is_empty());

        // After 61s: current request STILL goes straight to Proxy 1 tunnel (zero stall),
        // while higher-priority expired hops (0 direct, 1 direct) are claimed for async reprobe.
        let t1 = t0 + Duration::from_secs(61);
        let (order, reprobes) = st.plan_attempts(&hops, t1);
        assert_eq!(order[0], Hop::new(1, Road::Tunnel));
        assert_eq!(reprobes, vec![Hop::new(0, Road::Direct), Hop::new(1, Road::Direct)]);

        // Reprobe for proxy 0 succeeds -> next request returns to proxy 0 direct.
        st.finish_reprobe(0, Road::Direct, true, t1 + Duration::from_millis(50));
        let (order, _) = st.plan_attempts(&hops, t1 + Duration::from_millis(60));
        assert_eq!(order[0], Hop::new(0, Road::Direct));
    }

    #[test]
    fn two_consecutive_doh_timeouts_demote_hop() {
        let mut st = FailoverState::default();
        let t0 = Instant::now();
        assert!(!st.note_doh_outcome(0, Road::Direct, true, t0));
        assert!(!st.is_demoted_at(0, Road::Direct, t0));
        assert!(st.note_doh_outcome(0, Road::Direct, true, t0 + Duration::from_secs(1)));
        assert!(st.is_demoted_at(0, Road::Direct, t0 + Duration::from_secs(2)));
    }
}
