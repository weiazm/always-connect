//! What becomes of a login after something cancelled or outdated one of its
//! steps (DESIGN §175). Every such place in the App asks here, with the facts
//! it has, and gets one of three answers: connect now, somebody is already on
//! it, or stop and say why. There is no fourth one: "not mine any more" used
//! to be a plain return, and then nobody went on.
use serde::Deserialize;
use serde_json::{json, Value};

/// The way out every held-network sentence names.
const HELD: &str = "。网络仍处拦截，可点「断开 Cisco，恢复直连网络」";

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    /// The service runs no session.
    #[default]
    Idle,
    /// The App shows 正在重连 for a session that went away with the service;
    /// no engine stands behind it, so it needs a driver like `Idle` does.
    LostWithService,
    /// The engine runs, but the App has stopped the relay it reached the
    /// gateway through: it cannot come back before it gets another one.
    CutOff,
    /// The service is logging in or reconnecting by itself.
    Working,
    Connected,
}

/// Read by the App at the moment it asks. A request or timer counts only
/// while it belongs to the current session.
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Facts {
    /// The user wants the connection: the App's one record of it.
    pub wanted: bool,
    /// This login already ended and said why; only a new start clears it.
    pub settled: bool,
    pub ending: bool,
    pub resetting: bool,
    /// The service went away; the App is asking for it on a timer.
    pub recovering: bool,
    pub service_available: bool,
    pub engine: Engine,
    pub held: bool,
    /// Waiting for the service's answer about the login firewall.
    pub pending: bool,
    /// That answer has not come at all: whoever replaced the login takes over
    /// when it does, knowing whether the network is closed by then.
    pub asking: bool,
    /// The service may still close the network for a start nobody finished.
    pub unfinished: bool,
    /// A timer will try again (it also covers the network and the previous stop).
    pub retrying: bool,
    /// Reading the password or preparing the relay.
    pub preparing: bool,
    /// The login watch is armed, or a keychain dialog is open.
    pub watched: bool,
    /// The connect is sent and not answered: the service is at it.
    pub connecting: bool,
    /// It was connected since the user last asked for it.
    pub was_up: bool,
    /// Ending one session to start another.
    pub restarting: bool,
    /// The on-demand rules are being evaluated or its disconnect is running.
    pub on_demand_busy: bool,
    pub permitted: bool,
    pub auth_refused: bool,
    pub trust_failed: bool,
    pub credentials: bool,
    /// The keychain did not give out the password; asking again puts its
    /// question on screen once more, so only the user starts that.
    pub keychain_refused: bool,
    /// Only for `failed`: another try can help.
    pub retryable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum How {
    /// Start the login; a hold in place stays.
    Start,
    /// End what runs first, then start.
    Restart,
    /// Let the service open the network, then start (protection went off).
    Release,
    /// Start again after a pause.
    Later,
    /// Ask the restarted service for its state again.
    Recover,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Connect(How),
    /// Somebody else moves it on: a request, a timer, the service.
    Wait,
    Stop(Reason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Off is what the user asked for.
    NotWanted,
    /// It already said why.
    Settled,
    AuthRefused,
    TrustFailed,
    OnDemand,
    NoCredentials,
    Keychain,
    /// The step's own failure text is the reason.
    Failed,
}

impl Facts {
    /// The service drives a session.
    fn engine_runs(&self) -> bool {
        matches!(self.engine, Engine::Working | Engine::Connected)
    }
    /// A timer or request that will move this login on by itself.
    fn driven(&self) -> bool {
        self.pending || self.retrying || self.preparing || self.connecting || self.watched || self.restarting || self.on_demand_busy
    }

    pub fn decide(&self, after: &str) -> Outcome {
        use Outcome::{Connect, Stop, Wait};
        if self.ending {
            return Stop(Reason::NotWanted);
        }
        if self.resetting {
            return Wait; // The dialog's end asks again.
        }
        if after == "resumed" && (self.recovering || !self.service_available) {
            // Its timers ended behind the dialog. This only asks for the state
            // and tells the settings; what follows is decided on the answer.
            return Connect(How::Recover);
        }
        if !self.wanted {
            return Stop(Reason::NotWanted);
        }
        if self.auth_refused {
            return Stop(Reason::AuthRefused);
        }
        if self.trust_failed && after != "server_switched" {
            // A tunnel that is up keeps its relay and its own way back (§68).
            return if self.engine_runs() { Wait } else { Stop(Reason::TrustFailed) };
        }
        if !self.permitted {
            return if self.on_demand_busy { Wait } else { Stop(Reason::OnDemand) };
        }
        if self.recovering {
            return Wait;
        }
        if !self.credentials && !self.engine_runs() {
            return Stop(Reason::NoCredentials);
        }
        if self.keychain_refused && !self.engine_runs() {
            return Stop(Reason::Keychain);
        }
        let waiting = self.pending || self.retrying;
        match after {
            "server_switched" | "account_saved" if self.asking => Wait,
            "server_switched" => {
                if self.settled && !self.held && !self.engine_runs() {
                    Stop(Reason::Settled) // Off on the panel: only the choice changes.
                } else if self.engine != Engine::Idle
                    || self.restarting
                    || (self.pending || self.unfinished) && !self.held
                    || self.held && !waiting && !self.preparing
                {
                    Connect(How::Restart)
                } else {
                    // Waiting behind a hold: it stays closed (§155).
                    Connect(How::Start)
                }
            }
            // The running session takes a saved account over by itself (F-09).
            "account_saved" if self.engine_runs() || self.restarting => Wait,
            "account_saved" if waiting || self.preparing || self.watched => Connect(self.again()),
            // Still on screen as 正在重连, stopped for what was just put right.
            "account_saved" if self.engine == Engine::CutOff => Connect(How::Start),
            "protection_on" if self.engine == Engine::Connected => Wait,
            "protection_on" if self.settled => Stop(Reason::Settled),
            // No login goes on over a path nobody has checked.
            "protection_on" => Connect(How::Start),
            // A session still on screen as 正在重连 was stopped by the hold that goes now.
            "protection_off"
                if !(self.engine_runs() || self.preparing || self.restarting || self.on_demand_busy)
                    && (!self.settled || self.engine == Engine::CutOff) =>
            {
                Connect(How::Release)
            }
            "failed" if !self.retryable => Stop(Reason::Failed),
            // A session that was up is brought back however long it takes, less and less often.
            "failed" if self.was_up || matches!(self.engine, Engine::LostWithService | Engine::CutOff) => {
                Connect(How::Later)
            }
            "failed" if self.watched => Wait, // The watch tries again or gives up.
            "failed" => Stop(Reason::Failed),
            _ if self.engine_runs() || self.driven() => Wait,
            _ if self.settled => Stop(Reason::Settled),
            _ => Connect(self.again()),
        }
    }

    /// A start the service may still time out is cancelled there first.
    fn again(&self) -> How {
        if self.unfinished && !self.held {
            How::Restart
        } else {
            How::Start
        }
    }

    fn notice(&self, reason: Reason) -> Option<String> {
        let text = match reason {
            Reason::NoCredentials => "还没有填写账号或密码，已停止登录",
            Reason::Keychain => "未能读取钥匙串中的登录密码",
            Reason::OnDemand if self.held => "按需连接规则已暂停连接",
            // The panel has its own line for each of these.
            _ => return None,
        };
        Some(format!("{text}{}", if self.held { HELD } else { "" }))
    }
}

pub(super) fn step(request: &Value) -> Value {
    let facts: Facts = serde_json::from_value(request["context"].clone()).unwrap_or_default();
    let action = match facts.decide(request["event"]["kind"].as_str().unwrap_or("")) {
        Outcome::Connect(how) => json!({"kind":"connect", "how": match how {
            How::Start => "start", How::Restart => "restart", How::Release => "release",
            How::Later => "later", How::Recover => "recover",
        }}),
        Outcome::Wait => json!({"kind":"wait"}),
        Outcome::Stop(reason) => json!({"kind":"stop",
            // Over and explained already, or off: nothing on screen changes.
            "quiet": matches!(reason, Reason::NotWanted | Reason::Settled),
            "notice": facts.notice(reason)}),
    };
    json!({"state":{}, "actions":[action], "allowed":true})
}

#[cfg(test)]
mod tests {
    use super::*;
    use Outcome::{Connect, Stop, Wait};

    fn login() -> Facts {
        Facts { wanted: true, permitted: true, credentials: true, service_available: true, ..Facts::default() }
    }

    #[test]
    fn a_wanted_login_nobody_moves_on_starts_again() {
        for after in ["late", "resumed", "recovered"] {
            assert_eq!(login().decide(after), Connect(How::Start));
            assert_eq!(Facts { held: true, ..login() }.decide(after), Connect(How::Start), "the hold stays");
            assert_eq!(Facts { unfinished: true, ..login() }.decide(after), Connect(How::Restart));
            let lost = Facts { engine: Engine::LostWithService, ..login() };
            assert_eq!(lost.decide(after), Connect(How::Start), "正在重连 needs somebody behind it");
        }
    }

    #[test]
    fn one_driver_is_enough() {
        let drivers: [fn(&mut Facts); 8] = [
            |f| f.pending = true,
            |f| f.retrying = true,
            |f| f.preparing = true,
            |f| f.watched = true,
            |f| f.connecting = true,
            |f| f.restarting = true,
            |f| f.on_demand_busy = true,
            |f| f.engine = Engine::Working,
        ];
        for driver in drivers {
            let mut facts = login();
            driver(&mut facts);
            assert_eq!(facts.decide("late"), Wait);
            assert_eq!(facts.decide("recovered"), Wait);
        }
    }

    /// Nothing connects after the user's disconnect, a refused password or quitting.
    #[test]
    fn off_and_refused_stay_off_whatever_happens() {
        for after in ["late", "resumed", "recovered", "server_switched", "account_saved", "protection_on",
                      "protection_off", "failed"] {
            for bits in 0..64u32 {
                let bit = |n: u32| bits & (1 << n) != 0;
                let facts = Facts {
                    held: bit(0), pending: bit(1), retrying: bit(2), preparing: bit(3), unfinished: bit(4),
                    retryable: bit(5), ..login()
                };
                let off = Facts { wanted: false, ..facts.clone() };
                assert_eq!(off.decide(after), Stop(Reason::NotWanted));
                assert_eq!(Facts { auth_refused: true, ..facts.clone() }.decide(after), Stop(Reason::AuthRefused));
                assert_eq!(Facts { ending: true, ..facts.clone() }.decide(after), Stop(Reason::NotWanted));
                assert_eq!(Facts { permitted: false, ..facts.clone() }.decide(after), Stop(Reason::OnDemand));
                assert_eq!(Facts { resetting: true, ..facts }.decide(after), Wait);
            }
        }
    }

    /// A login that ended with its reason on screen starts again only when
    /// asked: another phone confirmation needs the user.
    #[test]
    fn a_login_that_said_why_is_not_repeated() {
        for held in [false, true] {
            let ended = Facts { settled: true, held, ..login() };
            for after in ["late", "resumed", "recovered", "account_saved", "protection_on", "protection_off"] {
                assert_eq!(ended.decide(after), Stop(Reason::Settled), "{after} held={held}");
            }
        }
        let ended = Facts { settled: true, ..login() };
        assert_eq!(ended.decide("server_switched"), Stop(Reason::Settled));
        assert_eq!(Facts { held: true, ..ended }.decide("server_switched"), Connect(How::Restart));
    }

    #[test]
    fn another_server_is_connected_from_every_step() {
        let of = |change: fn(&mut Facts)| {
            let mut facts = login();
            change(&mut facts);
            facts.decide("server_switched")
        };
        assert_eq!(of(|f| f.engine = Engine::Connected), Connect(How::Restart));
        assert_eq!(of(|f| f.restarting = true), Connect(How::Restart));
        assert_eq!(of(|f| f.pending = true), Connect(How::Restart));
        assert_eq!(of(|f| f.retrying = true), Connect(How::Start));
        assert_eq!(of(|f| f.preparing = true), Connect(How::Start));
        assert_eq!(of(|f| f.trust_failed = true), Connect(How::Start));
        // Waiting behind a hold never opens it (§155).
        assert_eq!(of(|f| (f.pending, f.held) = (true, true)), Connect(How::Start));
        assert_eq!(of(|f| (f.retrying, f.held) = (true, true)), Connect(How::Start));
        assert_eq!(of(|f| (f.preparing, f.held) = (true, true)), Connect(How::Start));
    }

    #[test]
    fn a_saved_account_moves_a_waiting_login_and_leaves_a_running_one() {
        assert_eq!(Facts { retrying: true, held: true, ..login() }.decide("account_saved"), Connect(How::Start));
        assert_eq!(Facts { preparing: true, ..login() }.decide("account_saved"), Connect(How::Start));
        assert_eq!(Facts { engine: Engine::Working, ..login() }.decide("account_saved"), Wait);
        // Its answer is on the way and finds the login replaced.
        let asking = Facts { pending: true, asking: true, ..login() };
        assert_eq!(asking.decide("account_saved"), Wait);
        assert_eq!(asking.decide("server_switched"), Wait);
    }

    #[test]
    fn protection_changes_keep_the_login() {
        assert_eq!(Facts { retrying: true, held: true, ..login() }.decide("protection_off"), Connect(How::Release));
        assert_eq!(Facts { preparing: true, ..login() }.decide("protection_off"), Wait);
        assert_eq!(Facts { engine: Engine::Working, ..login() }.decide("protection_on"), Connect(How::Start));
        assert_eq!(Facts { engine: Engine::Connected, ..login() }.decide("protection_on"), Wait);
    }

    #[test]
    fn a_failed_step_is_retried_or_explained() {
        let lost = Facts { engine: Engine::LostWithService, retryable: true, ..login() };
        assert_eq!(lost.decide("failed"), Connect(How::Later));
        assert_eq!(Facts { retryable: false, ..lost }.decide("failed"), Stop(Reason::Failed));
        // The service stops its old engine for the next login: "idle", yet still that session.
        let up = Facts { was_up: true, retryable: true, held: true, ..login() };
        assert_eq!(up.decide("failed"), Connect(How::Later));
        assert_eq!(Facts { watched: true, ..up }.decide("failed"), Connect(How::Later));
        assert_eq!(Facts { retryable: true, ..login() }.decide("failed"), Stop(Reason::Failed));
        assert_eq!(Facts { watched: true, retryable: true, ..login() }.decide("failed"), Wait);
        assert_eq!(Facts { watched: true, ..login() }.decide("failed"), Stop(Reason::Failed), "a refusal is not tried again");
    }

    /// The service says 正在重连, its relay is gone: that is nobody.
    #[test]
    fn an_engine_without_its_relay_needs_somebody() {
        let cut = Facts { engine: Engine::CutOff, retryable: true, ..login() };
        assert_eq!(cut.decide("failed"), Connect(How::Later));
        assert_eq!(cut.decide("late"), Connect(How::Start));
        assert_eq!(cut.decide("server_switched"), Connect(How::Restart));
        assert_eq!(Facts { settled: true, ..cut.clone() }.decide("protection_off"), Connect(How::Release));
        assert_eq!(Facts { settled: true, ..cut.clone() }.decide("account_saved"), Connect(How::Start));
        assert_eq!(Facts { settled: true, auth_refused: true, ..cut.clone() }.decide("account_saved"), Stop(Reason::AuthRefused));
        assert_eq!(Facts { settled: true, wanted: false, ..cut.clone() }.decide("account_saved"), Stop(Reason::NotWanted));
        assert_eq!(Facts { preparing: true, ..cut.clone() }.decide("late"), Wait);
        assert_eq!(Facts { retrying: true, ..cut }.decide("late"), Wait);
    }

    #[test]
    fn a_refused_keychain_waits_for_the_user() {
        for after in ["late", "resumed", "recovered", "account_saved", "protection_on", "protection_off", "failed"] {
            for engine in [Engine::Idle, Engine::LostWithService, Engine::CutOff] {
                let refused = Facts { keychain_refused: true, engine, ..login() };
                assert_eq!(refused.decide(after), Stop(Reason::Keychain), "{after}");
            }
        }
        let running = Facts { keychain_refused: true, engine: Engine::Working, ..login() };
        assert_eq!(running.decide("late"), Wait, "the running session has its password");
    }

    #[test]
    fn a_closed_dialog_asks_a_restarted_service_again() {
        assert_eq!(Facts { recovering: true, ..login() }.decide("resumed"), Connect(How::Recover));
        assert_eq!(Facts::default().decide("resumed"), Connect(How::Recover), "off, and its settings are due");
        assert_eq!(Facts { service_available: false, ..login() }.decide("resumed"), Connect(How::Recover));
        assert_eq!(Facts { recovering: true, ..login() }.decide("late"), Wait);
        // The answer then decides: a refused password stays off.
        assert_eq!(Facts { auth_refused: true, ..login() }.decide("recovered"), Stop(Reason::AuthRefused));
    }

    #[test]
    fn a_stop_with_the_network_held_names_the_way_out() {
        let ask = |context: Value| {
            step(&json!({"event":{"kind":"late"}, "context":context}))["actions"][0].clone()
        };
        let held = json!({"wanted":true, "service_available":true, "held":true, "permitted":true});
        let answer = ask(held);
        assert_eq!(answer["kind"], "stop");
        assert_eq!(answer["quiet"], false);
        let notice = answer["notice"].as_str().unwrap();
        assert!(notice.contains("账号") && notice.contains("恢复直连网络"));
        let keychain = Facts { held: true, ..Facts::default() }.notice(Reason::Keychain).unwrap();
        for notice in [notice, &keychain, "按需连接规则已暂停连接。网络仍处拦截，可点「断开 Cisco，恢复直连网络」"] {
            assert_eq!(crate::app_notice::known(notice).as_deref(), Some(notice));
        }
        // The engine's names are the App's words for its states.
        for (name, kind) in [("idle", "connect"), ("lost_with_service", "connect"), ("cut_off", "connect"), ("working", "wait"), ("connected", "wait")] {
            let context = json!({"wanted":true, "service_available":true, "permitted":true, "credentials":true, "engine":name});
            assert_eq!(ask(context)["kind"], kind, "{name}");
        }
    }
}
