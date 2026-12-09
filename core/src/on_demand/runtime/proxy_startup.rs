use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const RETRY_SECONDS: [u64; 6] = [1, 2, 4, 6, 8, 8];

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Startup {
    token: u64,
    attempt: usize,
    phase: Phase,
}

#[derive(Default, PartialEq, Serialize, Deserialize)]
enum Phase {
    #[default]
    Idle,
    Applying,
    Waiting,
}

pub(super) fn step(request: &Value) -> Value {
    let mut state: Startup = serde_json::from_value(request["state"].clone()).unwrap_or_default();
    let event = &request["event"];
    let current = event["token"].as_u64() == Some(state.token);
    let mut actions = Vec::new();
    let mut allowed = false;
    match event["kind"].as_str() {
        Some("begin") => {
            state.attempt = 0;
            state.apply(&mut actions);
        }
        Some("cancel") => state.phase = Phase::Idle,
        Some("is_current") => allowed = current && state.phase == Phase::Applying,
        Some("finish") if current && state.phase == Phase::Applying => state.phase = Phase::Idle,
        Some("timeout") if current && state.phase == Phase::Applying => {
            if let Some(seconds) = RETRY_SECONDS.get(state.attempt) {
                state.attempt += 1;
                state.phase = Phase::Waiting;
                actions.push(json!({"kind":"schedule","token":state.token,"seconds":seconds}));
            } else {
                state.phase = Phase::Idle;
                actions.push(json!({"kind":"exhausted"}));
            }
        }
        Some("retry") if current && state.phase == Phase::Waiting => state.apply(&mut actions),
        _ => (),
    }
    json!({"state":state,"actions":actions,"allowed":allowed})
}

impl Startup {
    fn apply(&mut self, actions: &mut Vec<Value>) {
        self.token = self.token.wrapping_add(1);
        self.phase = Phase::Applying;
        actions.push(json!({"kind":"apply","token":self.token}));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn send(state: &mut Value, kind: &str, token: u64) -> Value {
        let result = step(&json!({"state":state,"event":{"kind":kind,"token":token}}));
        *state = result["state"].clone();
        result
    }

    #[test]
    fn login_retry_restages_after_timeout_and_ignores_old_callbacks() {
        let mut state = Value::Null;
        let first = send(&mut state, "begin", 0)["actions"][0]["token"].as_u64().unwrap();
        assert_eq!(send(&mut state, "timeout", first)["actions"][0]["seconds"], 1);
        assert_eq!(send(&mut state, "is_current", first)["allowed"], false);
        let next = send(&mut state, "retry", first)["actions"][0]["token"].as_u64().unwrap();
        assert_ne!(first, next);
        assert_eq!(send(&mut state, "is_current", next)["allowed"], true);
        assert_eq!(send(&mut state, "timeout", first)["actions"], json!([]));
        send(&mut state, "finish", next);
        assert_eq!(send(&mut state, "timeout", next)["actions"], json!([]));
    }

    #[test]
    fn pause_cancels_pending_work_and_boot_retries_are_bounded() {
        let mut state = Value::Null;
        let token = send(&mut state, "begin", 0)["actions"][0]["token"].as_u64().unwrap();
        send(&mut state, "timeout", token);
        send(&mut state, "cancel", 0);
        assert_eq!(send(&mut state, "retry", token)["actions"], json!([]));
        let mut token = send(&mut state, "begin", 0)["actions"][0]["token"].as_u64().unwrap();
        for seconds in RETRY_SECONDS {
            assert_eq!(send(&mut state, "timeout", token)["actions"][0]["seconds"], seconds);
            token = send(&mut state, "retry", token)["actions"][0]["token"].as_u64().unwrap();
        }
        assert_eq!(send(&mut state, "timeout", token)["actions"], json!([{"kind":"exhausted"}]));
        assert_eq!(send(&mut state, "retry", token)["actions"], json!([]));
    }
}
