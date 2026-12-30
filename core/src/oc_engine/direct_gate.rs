//! What a DNS answer may rely on, kept apart from the engine thread
//! (DESIGN §48.2, §134.3). Every name used to wait for that thread, so a busy
//! engine took all of them down, not only the direct sites (2026-12-29).
//!
//! A DNS worker records its answer here itself and is held up only when an
//! address of that answer has to change sides first:
//! - a direct address answers once its route and firewall entry are confirmed;
//! - an address a VPN name now claims answers once nothing direct is left of
//!   it. `live` names every address that may still be, or is about to be,
//!   routed directly: the engine adds to it before it touches a route, so an
//!   answer can never slip in between.
//! Without its base firewall set, or once stopping, nothing is answered.

use super::*;
use crate::split_policy::SplitPolicy;
use dns_forwarder::Observation;
use crate::lock_order::{LockRank, OrderedCondvar, OrderedMutex, OrderedMutexGuard};

/// Longer than any single round of route changes; the client asks again.
const PATIENCE: Duration = Duration::from_secs(3);
const HITS: usize = 20;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum Access {
    /// Not said yet, or the base firewall set is missing: wait for the
    /// engine's next round like for a change.
    #[default]
    Unknown,
    Open,
    Closed,
}

#[derive(Default)]
pub(super) struct Ledger {
    pub(super) policy: SplitPolicy,
    /// The list entries of this session, newest first.
    pub(super) hits: Vec<String>,
    /// Goes up with every change of what the policy asks for.
    revision: u64,
    access: Access,
    stopped: bool,
    granted: HashSet<Ipv4Addr>,
    live: HashSet<Ipv4Addr>,
    asked: u64,
    begun: u64,
    done: u64,
}

impl Ledger {
    fn settled(&self, addresses: &[Ipv4Addr]) -> bool {
        self.access == Access::Open && addresses.iter().all(|ip| {
            if self.policy.allows(ip) { self.granted.contains(ip) } else { !self.live.contains(ip) }
        })
    }
}

pub(super) struct DirectGate {
    ledger: OrderedMutex<Ledger>,
    round_over: OrderedCondvar,
}

impl Default for DirectGate {
    fn default() -> Self {
        Self {
            ledger: OrderedMutex::new(LockRank::DirectGateLedger, Ledger::default()),
            round_over: OrderedCondvar::new(),
        }
    }
}

impl DirectGate {
    pub(super) fn ledger(&self) -> OrderedMutexGuard<'_, Ledger> { self.ledger.lock().unwrap() }

    /// From a DNS worker, before it answers. `current`: the query still
    /// belongs to the rules, network and session in force. `converge` wakes
    /// the engine. True when the answer may go out.
    pub(super) fn commit(&self, answer: Observation, current: &dyn Fn() -> bool, converge: impl Fn()) -> bool {
        let Observation { name, entry, addresses, mut direct, .. } = answer;
        if !direct.is_empty() {
            if let Some(own) = direct_routes::assigned_ipv4() { direct.retain(|ip| !own.contains(ip)); }
        }
        let mut ledger = self.ledger();
        if ledger.access == Access::Closed || !current() { return false; }
        let full = ledger.policy.is_saturated();
        // Running out of room shows in the panel, so the engine hears of it too.
        let changed = ledger.policy.observe(name, &addresses, &direct) || full != ledger.policy.is_saturated();
        if let Some(entry) = entry {
            ledger.hits.retain(|known| *known != entry);
            ledger.hits.insert(0, entry);
            ledger.hits.truncate(HITS);
        }
        let settled = ledger.settled(&addresses);
        if settled && !changed { return true; }
        ledger.revision += u64::from(changed);
        ledger.asked += 1;
        let ticket = ledger.asked;
        converge();
        if settled { return true; }
        let (ledger, _) = self.round_over.wait_timeout_while(ledger, PATIENCE, |ledger| {
            ledger.done < ticket && ledger.access != Access::Closed
        }).unwrap();
        current() && ledger.settled(&addresses)
    }

    /// The rules changed. The caller has retired the old rules' queries.
    pub(super) fn revalidate(&self, rules: &dns_forwarder::SplitRules) {
        let mut ledger = self.ledger();
        ledger.policy.revalidate(rules);
        ledger.revision += 1;
    }

    /// The engine takes up everything asked so far.
    pub(super) fn begin(&self) -> u64 {
        let mut ledger = self.ledger();
        ledger.begun = ledger.asked;
        ledger.revision
    }

    /// The addresses to route directly, announced before the first of them
    /// is touched, and the revision they stand for.
    pub(super) fn wanted(&self) -> (HashSet<String>, u64) {
        let mut ledger = self.ledger();
        let wanted = ledger.policy.direct();
        let addresses: Vec<Ipv4Addr> = wanted.iter().filter_map(|ip| ip.parse().ok()).collect();
        ledger.live.extend(addresses);
        (wanted, ledger.revision)
    }

    /// What holds after an event: `granted` is confirmed, `live` is
    /// everything with a route or a firewall entry left.
    pub(super) fn settle(&self, access: Access, granted: HashSet<Ipv4Addr>, live: HashSet<Ipv4Addr>) {
        let mut ledger = self.ledger();
        ledger.access = if ledger.stopped { Access::Closed } else { access };
        ledger.granted = granted;
        ledger.live = live;
        ledger.done = ledger.begun;
        drop(ledger);
        self.round_over.notify_all();
    }

    /// The session ends: whoever waits is let go at once.
    pub(super) fn stop(&self) {
        let mut ledger = self.ledger();
        ledger.stopped = true;
        ledger.access = Access::Closed;
        drop(ledger);
        self.round_over.notify_all();
    }

    pub(super) fn forget(&self) {
        let mut ledger = self.ledger();
        ledger.policy = SplitPolicy::default();
        ledger.hits.clear();
        ledger.revision += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SITE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);

    fn answer(name: &str, ip: Ipv4Addr, direct: bool) -> Observation {
        Observation { epoch: 1, name: name.into(), entry: direct.then(|| name.into()), addresses: vec![ip],
                      direct: if direct { vec![ip] } else { vec![] } }
    }
    fn open(gate: &DirectGate, granted: &[Ipv4Addr], live: &[Ipv4Addr]) {
        gate.settle(Access::Open, granted.iter().copied().collect(), live.iter().copied().collect());
    }

    #[test]
    fn a_name_that_changes_nothing_never_asks_the_engine() {
        let gate = DirectGate::default();
        open(&gate, &[SITE], &[SITE]);
        assert!(gate.commit(answer("direct.example", SITE, true), &|| true, || ()));
        for n in 0..50 {
            let asked = std::cell::Cell::new(false);
            assert!(gate.commit(answer(&format!("vpn{n}.example"), Ipv4Addr::new(198, 51, 100, n), false), &|| true, || asked.set(true)));
            assert!(!asked.get(), "an unrelated name must not wait for route work");
        }
    }

    #[test]
    fn a_vpn_name_waits_for_an_address_that_is_about_to_go_direct() {
        // The engine has read what to add and not reported yet: the claim
        // must neither be answered early nor lost.
        let gate = Arc::new(DirectGate::default());
        open(&gate, &[], &[]);
        gate.ledger().policy.observe("direct.example".into(), &[SITE], &[SITE]);
        assert!(gate.wanted().0.contains(&SITE.to_string()));
        let (worker, engine) = (gate.clone(), gate.clone());
        let (woken, wake) = mpsc::channel();
        let vpn = std::thread::spawn(move || worker.commit(answer("vpn.example", SITE, false), &|| true, || woken.send(()).unwrap()));
        wake.recv_timeout(Duration::from_secs(2)).unwrap();
        open(&engine, &[SITE], &[SITE]); // the round that was under way: too early for this claim
        std::thread::sleep(Duration::from_millis(30));
        assert!(!vpn.is_finished(), "answered while the address is still direct");
        engine.begin();
        assert!(engine.wanted().0.is_empty(), "the claim is on record at once");
        open(&engine, &[], &[]);
        assert!(vpn.join().unwrap());
    }

    #[test]
    fn a_failed_round_refuses_only_the_address_it_failed_for() {
        let gate = Arc::new(DirectGate::default());
        open(&gate, &[], &[]);
        let engine = gate.clone();
        let refused = gate.commit(answer("direct.example", SITE, true), &|| true, move || {
            let engine = engine.clone();
            std::thread::spawn(move || { engine.begin(); open(&engine, &[], &[]); });
        });
        assert!(!refused);
        assert!(gate.commit(answer("vpn.example", Ipv4Addr::new(198, 51, 100, 7), false), &|| true, || ()));
    }

    #[test]
    fn stopping_lets_every_waiter_go_and_nothing_reopens_it() {
        let gate = Arc::new(DirectGate::default());
        let waiting = { let gate = gate.clone(); std::thread::spawn(move || gate.commit(answer("direct.example", SITE, true), &|| true, || ())) };
        std::thread::sleep(Duration::from_millis(30));
        let began = Instant::now();
        gate.stop();
        assert!(!waiting.join().unwrap() && began.elapsed() < Duration::from_secs(1));
        open(&gate, &[SITE], &[SITE]);
        assert!(!gate.commit(answer("vpn.example", SITE, false), &|| true, || ()), "an event still under way must not reopen it");
        let outdated = DirectGate::default();
        open(&outdated, &[], &[]);
        assert!(!outdated.commit(answer("old.example", SITE, false), &|| false, || ()));
        assert!(!outdated.ledger().policy.allows(&SITE));
    }

    #[test]
    fn revalidate_and_forget_advance_revision_monotonically_and_dedup_hits() {
        let gate = DirectGate::default();
        open(&gate, &[SITE], &[SITE]);
        assert!(gate.commit(answer("direct.example", SITE, true), &|| true, || ()));
        assert!(gate.commit(answer("other.example", SITE, true), &|| true, || ()));
        assert!(gate.commit(answer("direct.example", SITE, true), &|| true, || ()));
        assert_eq!(gate.ledger().hits, vec!["direct.example".to_string(), "other.example".to_string()]);

        let r0 = gate.begin();
        let rules = dns_forwarder::SplitRules::new::<&str>(&[]);
        gate.revalidate(&rules);
        let r1 = gate.begin();
        gate.revalidate(&rules);
        let r2 = gate.begin();
        assert_eq!(r1, r0 + 1);
        assert_eq!(r2, r1 + 1, "consecutive revalidate must increment revision (not *= 1)");

        gate.forget();
        let r3 = gate.begin();
        gate.forget();
        let r4 = gate.begin();
        assert_eq!(r3, r2 + 1);
        assert_eq!(r4, r3 + 1, "consecutive forget must increment revision (not *= 1)");
        assert!(gate.ledger().hits.is_empty());
    }

    #[test]
    fn commit_converges_on_new_observation_and_wakes_immediately_when_done_equals_ticket() {
        let gate = Arc::new(DirectGate::default());
        open(&gate, &[SITE], &[SITE]);
        let asked = std::cell::Cell::new(false);
        assert!(gate.commit(answer("direct.example", SITE, true), &|| true, || asked.set(true)));
        assert!(asked.get(), "new policy observation must converge even when already settled");
        assert_eq!(gate.begin(), 1, "revision must increment from 0 to 1 (kills += -> *=)");

        // Settled & unchanged observation must NOT converge (kills && -> || on settled && !changed).
        let asked2 = std::cell::Cell::new(false);
        assert!(gate.commit(answer("direct.example", SITE, true), &|| true, || asked2.set(true)));
        assert!(!asked2.get(), "unchanged settled observation must not wake engine");

        // Waiting for unsettled address wakes promptly when done == ticket (kills < -> <=).
        let gate2 = Arc::new(DirectGate::default());
        open(&gate2, &[], &[]);
        let eng = gate2.clone();
        let started = Instant::now();
        assert!(gate2.commit(answer("new.example", SITE, true), &|| true, move || {
            let eng = eng.clone();
            std::thread::spawn(move || {
                eng.begin();
                open(&eng, &[SITE], &[SITE]);
            });
        }));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "done == ticket must wake immediately instead of waiting PATIENCE"
        );
    }

    #[test]
    fn commit_strips_hosts_own_ipv4_from_direct_observations() {
        let own_set = direct_routes::assigned_ipv4().expect("host interface list available");
        let own_ip = *own_set
            .iter()
            .next()
            .expect("test host has at least one assigned non-loopback IPv4");
        let gate = DirectGate::default();
        open(&gate, &[own_ip], &[own_ip]);
        assert!(gate.commit(answer("self.example", own_ip, true), &|| true, || ()));
        let (wanted, _) = gate.wanted();
        assert!(
            !wanted.contains(&own_ip.to_string()),
            "DirectGate::commit must filter out the machine's own IPv4 {own_ip} from direct targets"
        );
    }
}
