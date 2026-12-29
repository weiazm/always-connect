//! Does the Mac get anywhere through what we run (DESIGN §134.5, §26.11)?
//! Being logged in and being able to use the network are two things: on
//! 2026-12-29 the icon kept its green lock while no site opened.
//!
//! No probing in the background. A check follows an event: the connection
//! came up, the network changed, the Mac woke, or names people asked for
//! went unanswered. Only a session that has never worked is watched for two
//! minutes, and only a Mac that is cut off is checked again and again.

use super::{flag, json, Deserialize, Serialize, Value};

/// How long a session that has not worked yet is watched.
const WINDOW: f64 = 120.0;
/// Not one answer for this long, over several rounds: it never worked.
const SILENCE: f64 = 30.0;
const SILENT_ROUNDS: u32 = 3;
/// Between two rounds that are still finding out.
const AGAIN: f64 = 2.0;
/// Routes and names settle after a change of network.
const SETTLE: f64 = 3.0;
/// While cut off.
const RECHECK: [f64; 4] = [5.0, 10.0, 20.0, 30.0];
/// A suspicion that turned out wrong is not looked into again before.
const CALM: f64 = 15.0;

#[derive(Debug, Default, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict { #[default] Unknown, Ok, Down }

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Reachability {
    pub verdict: Verdict,
    watching: bool,
    /// Never worked so far: may end in giving up.
    unproven: bool,
    probing: bool,
    /// This round was started by names without answers.
    suspected: bool,
    /// Identity of the running round or timer; an older one is stale.
    token: u64,
    failed: u32,
    started: f64,
    answered: f64,
    checked: f64,
}

impl Reachability {
    fn probe(&mut self, suspected: bool, out: &mut Vec<Value>) {
        self.token = self.token.wrapping_add(1);
        self.probing = true;
        self.suspected = suspected;
        // Names of its own, never asked before, tell a dead resolver from
        // answers the system still remembers.
        out.push(json!({"kind":"probe", "token":self.token, "names":suspected || self.verdict == Verdict::Down}));
    }
    fn wait(&mut self, seconds: f64, out: &mut Vec<Value>) {
        self.token = self.token.wrapping_add(1);
        self.probing = false;
        out.push(json!({"kind":"arm", "token":self.token, "seconds":seconds}));
    }
    fn say(&mut self, verdict: Verdict, out: &mut Vec<Value>) {
        if self.verdict == verdict { return; }
        self.verdict = verdict;
        out.push(json!({"kind":"verdict", "value":verdict}));
    }
    fn stop(&mut self, out: &mut Vec<Value>) {
        *self = Self { token: self.token.wrapping_add(1), verdict: self.verdict, ..Default::default() };
        self.say(Verdict::Unknown, out);
    }

    pub fn event(&mut self, event: &Value, out: &mut Vec<Value>) {
        let now = event["now"].as_f64().unwrap_or(0.0);
        let current = event["token"].as_u64() == Some(self.token);
        match event["kind"].as_str().unwrap_or("") {
            "up" if !self.watching => {
                *self = Self { token: self.token, verdict: self.verdict, watching: true, unproven: flag(event, "unproven"),
                               started: now, answered: now, checked: now, ..Default::default() };
                self.probe(false, out);
            }
            "gone" => self.stop(out),
            // The network under us changed, or the Mac woke.
            "changed" if self.watching => { self.failed = 0; self.wait(SETTLE, out); }
            "suspect" if self.watching && !self.probing && self.verdict == Verdict::Ok && now - self.checked >= CALM => {
                self.probe(true, out);
            }
            "due" if self.watching && current && !self.probing => self.probe(false, out),
            "probed" if self.watching && current && self.probing => self.probed(event, now, out),
            _ => (),
        }
    }

    fn probed(&mut self, event: &Value, now: f64, out: &mut Vec<Value>) {
        self.probing = false;
        self.checked = now;
        if flag(event, "offline") {
            // No Wi-Fi, no cable: not ours to report. The next network starts over.
            self.failed = 0;
            self.answered = now;
            self.say(Verdict::Unknown, out);
            return;
        }
        let watched = self.unproven && now - self.started < WINDOW;
        if flag(event, "ok") {
            self.failed = 0;
            self.answered = now;
            self.say(Verdict::Ok, out);
            if watched { self.wait(AGAIN, out); }
            return;
        }
        self.failed += 1;
        if watched && self.failed >= SILENT_ROUNDS && now - self.answered >= SILENCE {
            self.stop(out);
            out.push(json!({"kind":"give_up"}));
            return;
        }
        // One slow round is no verdict, unless names had already gone
        // unanswered before it.
        if self.failed >= 2 || self.suspected { self.say(Verdict::Down, out); }
        let recheck = RECHECK[(self.failed.saturating_sub(2) as usize).min(RECHECK.len() - 1)];
        self.wait(if watched || self.verdict != Verdict::Down { AGAIN } else { recheck }, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Mac { state: Reachability, now: f64, out: Vec<Value> }
    impl Mac {
        fn up(unproven: bool) -> Self {
            let mut mac = Mac { state: Default::default(), now: 100.0, out: vec![] };
            mac.send(json!({"kind":"up", "unproven":unproven}));
            mac
        }
        fn send(&mut self, mut event: Value) -> Vec<String> {
            event["now"] = json!(self.now);
            self.out.clear();
            self.state.event(&event, &mut self.out);
            self.out.iter().map(|a| match a["kind"].as_str().unwrap() {
                "verdict" => a["value"].as_str().unwrap().into(),
                "arm" => format!("in {}", a["seconds"]),
                "probe" if a["names"] == true => "probe names".into(),
                kind => kind.into(),
            }).collect()
        }
        fn probed(&mut self, ok: bool) -> Vec<String> {
            self.now += if ok { 0.3 } else { 5.0 };
            let token = self.state.token;
            self.send(json!({"kind":"probed", "token":token, "ok":ok}))
        }
        fn due(&mut self, seconds: f64) -> Vec<String> {
            self.now += seconds;
            let token = self.state.token;
            self.send(json!({"kind":"due", "token":token}))
        }
    }

    #[test]
    fn a_proven_session_is_checked_once_and_then_left_alone() {
        let mut mac = Mac::up(false);
        assert_eq!(mac.probed(true), ["ok"]);
        assert!(!mac.state.probing, "nothing runs while names are answered");
        assert!(mac.send(json!({"kind":"up"})).is_empty(), "the same session again changes nothing");
    }

    #[test]
    fn unanswered_names_turn_it_down_after_one_real_check_and_back_on_recovery() {
        let mut mac = Mac::up(false);
        mac.probed(true);
        mac.now += 3600.0;
        assert_eq!(mac.send(json!({"kind":"suspect"})), ["probe names"]);
        assert_eq!(mac.probed(false), ["down", "in 5.0"]);
        assert!(mac.send(json!({"kind":"suspect"})).is_empty(), "already known");
        let mut waits = vec![];
        for _ in 0..5 {
            assert_eq!(mac.due(5.0), ["probe names"]);
            waits.push(mac.probed(false).join(" "));
        }
        assert_eq!(waits, ["in 5.0", "in 10.0", "in 20.0", "in 30.0", "in 30.0"]);
        mac.due(30.0);
        assert_eq!(mac.probed(true), ["ok"]);
        assert!(!mac.state.probing && mac.state.failed == 0);
    }

    #[test]
    fn a_wrong_suspicion_changes_nothing_and_rests() {
        let mut mac = Mac::up(false);
        mac.probed(true);
        mac.now += 60.0;
        assert_eq!(mac.send(json!({"kind":"suspect"})), ["probe names"]);
        assert!(mac.probed(true).is_empty());
        mac.now += 8.0;
        assert!(mac.send(json!({"kind":"suspect"})).is_empty());
        mac.now += 8.0;
        assert_eq!(mac.send(json!({"kind":"suspect"})), ["probe names"]);
    }

    #[test]
    fn one_slow_round_is_no_verdict() {
        let mut mac = Mac::up(false);
        assert_eq!(mac.probed(false), ["in 2.0"]);
        mac.due(2.0);
        assert_eq!(mac.probed(true), ["ok"]);
        mac.send(json!({"kind":"changed"}));
        mac.due(3.0);
        assert_eq!(mac.probed(false), ["in 2.0"], "still ok after a change of network");
        mac.due(2.0);
        assert_eq!(mac.probed(false), ["down", "in 5.0"]);
    }

    #[test]
    fn a_session_that_never_worked_is_given_up_after_half_a_minute() {
        let mut mac = Mac::up(true);
        let mut said = vec![];
        for _ in 0..8 {
            said.extend(mac.probed(false));
            if said.last().is_some_and(|last| last == "give_up") { break; }
            mac.due(2.0);
        }
        assert_eq!(said.first().unwrap(), "in 2.0");
        assert!(said.contains(&"down".into()) && said.ends_with(&["unknown".into(), "give_up".into()]), "{said:?}");
        assert!((130.0..140.0).contains(&mac.now), "{}", mac.now);
        assert!(!mac.state.watching);
    }

    #[test]
    fn a_working_session_is_watched_two_minutes_and_never_given_up_afterwards() {
        let mut mac = Mac::up(true);
        let mut rounds = 0;
        while mac.probed(true).iter().any(|a| a == "in 2.0") { rounds += 1; mac.due(2.0); }
        assert!((45..=55).contains(&rounds) && mac.now - 100.0 >= WINDOW);
        mac.send(json!({"kind":"suspect"}));
        mac.now += CALM;
        mac.send(json!({"kind":"suspect"}));
        for _ in 0..20 { assert!(!mac.probed(false).iter().any(|a| a == "give_up")); mac.due(30.0); }
    }

    #[test]
    fn answers_of_an_earlier_round_or_session_are_ignored() {
        let mut mac = Mac::up(false);
        let old = mac.state.token;
        mac.send(json!({"kind":"changed"}));
        assert!(mac.send(json!({"kind":"probed", "token":old, "ok":false})).is_empty());
        mac.probed(true);
        mac.send(json!({"kind":"gone"}));
        assert!(mac.send(json!({"kind":"suspect"})).is_empty());
        assert_eq!(mac.state.verdict, Verdict::Unknown);
    }

    #[test]
    fn a_mac_without_any_network_is_not_ours_to_report() {
        let mut mac = Mac::up(false);
        mac.probed(true);
        mac.send(json!({"kind":"changed"}));
        mac.due(3.0);
        let token = mac.state.token;
        assert_eq!(mac.send(json!({"kind":"probed", "token":token, "ok":false, "offline":true})), ["unknown"]);
        assert_eq!(mac.send(json!({"kind":"changed"})), ["in 3.0"]);
    }
}
