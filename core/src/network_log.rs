//! Write-operation evidence for the private service log.

use crate::network_guard::{log, Inputs};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::marker::PhantomData;

pub(crate) fn digest(text: &str) -> String {
    let hash = Sha256::digest(text.as_bytes());
    hash[..6].iter().map(|byte| format!("{byte:02x}")).collect()
}

fn guard_line(rules: &str, connected: bool, inputs: &Inputs, ok: bool) -> String {
    let (kind, port) = if connected {
        ("connected", None)
    } else if let Some(port) = inputs.login_port.filter(|_| inputs.tunnel_if.is_empty()) {
        ("login", Some(port))
    } else {
        ("block", None)
    };
    format!(
        "[guard] load kind={kind} rules={} gateways={} port={} digest={} result={}",
        rules.lines().filter(|line| {
            let line = line.trim();
            !line.is_empty() && !line.starts_with('#')
        }).count(),
        inputs.gateway_ips.iter().filter(|ip| crate::network_guard::is_ip(ip.trim())).count(),
        port.map_or_else(|| "-".into(), |port| port.to_string()),
        digest(rules),
        if ok { "ok" } else { "failed" },
    )
}

pub(crate) fn guard_load(rules: &str, connected: bool, inputs: &Inputs, ok: bool) {
    log(&guard_line(rules, connected, inputs, ok));
    use crate::event_history::{record, Code};
    let code = if !ok { Code::GuardFailed } else if connected { Code::GuardConnected }
        else if inputs.login_port.is_some() && inputs.tunnel_if.is_empty() { Code::GuardLogin }
        else { Code::GuardBlock };
    record(code, None, None);
}

#[derive(Clone, Copy)]
pub(crate) enum RouteScope { Direct, Owner, Proxy }

struct Batch {
    scope: RouteScope,
    successes: BTreeMap<(&'static str, &'static str), usize>,
}

thread_local! {
    static BATCH: RefCell<Option<Batch>> = const { RefCell::new(None) };
}

/// Keep successful commands together for the ledger group that issued them.
/// Errors go to stderr as they happen, before the next readback or write.
pub(crate) struct RouteBatch {
    previous: Option<Batch>,
    _this_thread: PhantomData<*const ()>,
}

impl RouteBatch {
    pub(crate) fn begin(scope: RouteScope) -> Self {
        let previous = BATCH.replace(Some(Batch { scope, successes: BTreeMap::new() }));
        Self { previous, _this_thread: PhantomData }
    }
}

impl Drop for RouteBatch {
    fn drop(&mut self) {
        if let Some(batch) = BATCH.replace(self.previous.take()) {
            for ((action, role), count) in batch.successes {
                log_folded(&success_line(action, role, count));
            }
        }
    }
}

/// A line that repeats within a minute is counted instead: 1,800 copies of
/// one line once pushed the start of an incident out of the log (§134.5).
#[derive(Default)]
struct Folded { line: String, since: Option<std::time::Instant>, more: usize }

impl Folded {
    fn admit(&mut self, line: &str, now: std::time::Instant) -> Vec<String> {
        let recent = self.since.is_some_and(|at| now.duration_since(at) < std::time::Duration::from_secs(60));
        if recent && self.line == line { self.more += 1; return Vec::new(); }
        let mut out = Vec::new();
        if self.more > 0 { out.push(format!("{} (repeated {} times)", self.line, self.more)); }
        *self = Self { line: line.into(), since: Some(now), more: 0 };
        out.push(line.into());
        out
    }
}

fn log_folded(line: &str) {
    static LAST: std::sync::Mutex<Folded> = std::sync::Mutex::new(Folded { line: String::new(), since: None, more: 0 });
    let lines = LAST.lock().unwrap().admit(line, std::time::Instant::now());
    for line in lines { log(&line); }
}

fn success_line(action: &str, role: &str, count: usize) -> String {
    format!("[route] {action} {role} ok={count}")
}

fn route_detail<'a>(args: &'a [&str], scope: RouteScope) -> Option<(&'static str, &'static str, &'a str)> {
    let ["-n", action, rest @ ..] = args else { return None };
    let action = match *action {
        "add" => "add",
        "change" => "change",
        "delete" => "delete",
        _ => return None,
    };
    let (role, destination) = match rest {
        ["default", ..] | ["-ifscope", _, "default", ..] => ("default", "default"),
        [kind @ ("-host" | "-net"), destination, ..] => {
            let ip = destination.split('/').next()?;
            if !crate::network_guard::is_ip(ip) || destination.contains(|ch: char| ch.is_whitespace()) {
                return None;
            }
            let role = match (scope, *kind) {
                (RouteScope::Proxy, _) => "proxy-tun",
                (RouteScope::Owner, "-host") => "vpn-gateway",
                (_, "-net") if !destination.ends_with("/32") => "direct-network",
                _ => "direct-host",
            };
            (role, *destination)
        }
        _ => return None,
    };
    Some((action, role, destination))
}

pub(crate) fn route_result(
    args: &[&str], fallback_scope: RouteScope, acknowledged: bool, output: &std::io::Result<std::process::Output>,
) {
    BATCH.with_borrow_mut(|batch| {
        let scope = batch.as_ref().map_or(fallback_scope, |batch| batch.scope);
        let Some((action, role, destination)) = route_detail(args, scope) else { return };
        if acknowledged {
            if let Some(batch) = batch {
                *batch.successes.entry((action, role)).or_default() += 1;
            } else {
                log_folded(&success_line(action, role, 1));
            }
            return;
        }
        let result = match output {
            Ok(output) => route_error(&output.stderr, output.status.success()),
            Err(_) => "command-failed",
        };
        log(&format!("[route] {action} {role} destination={destination} result={result}"));
    });
}

fn route_error(stderr: &[u8], ok: bool) -> &'static str {
    let error = String::from_utf8_lossy(stderr);
    if error.contains("File exists") {
        "already-exists"
    } else if error.contains("not in table") || error.contains("No such process") {
        "not-found"
    } else if ok && stderr.is_empty() {
        "unconfirmed"
    } else {
        "failed"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn logs_rule_kind_counts_and_digest_without_rules() {
        let inputs = Inputs {
            login_port: Some(443),
            gateway_ips: vec!["203.0.113.2".into()],
            ..Inputs::default()
        };
        assert_eq!(digest("abc"), "ba7816bf8f01");
        let line = guard_line("# comment\nblock all\npass out\n", false, &inputs, true);
        assert!(line.starts_with("[guard] load kind=login rules=2 gateways=1 port=443 digest="));
        assert!(line.ends_with("result=ok"));
        assert!(!line.contains("203.0.113.2"));
    }

    #[test]
    fn a_repeating_line_is_counted_and_never_hides_another() {
        let mut folded = Folded::default();
        let start = std::time::Instant::now();
        assert_eq!(folded.admit("a", start), ["a"]);
        for n in 1..=240 { assert!(folded.admit("a", start + std::time::Duration::from_millis(200 * n)).is_empty()); }
        assert_eq!(folded.admit("b", start), ["a (repeated 240 times)", "b"]);
        assert_eq!(folded.admit("a", start), ["a"]);
        assert_eq!(folded.admit("a", start + std::time::Duration::from_secs(61)), ["a"], "once a minute it shows again");
    }

    #[test]
    fn groups_successes_by_role_and_action_and_distinguishes_conflicts() {
        let ok = Ok(std::process::Output {
            status: std::process::ExitStatus::from_raw(0), stdout: vec![], stderr: vec![],
        });
        let _batch = RouteBatch::begin(RouteScope::Direct);
        route_result(&["-n", "add", "-host", "203.0.113.1"], RouteScope::Direct, true, &ok);
        route_result(&["-n", "add", "-host", "203.0.113.2"], RouteScope::Direct, true, &ok);
        route_result(&["-n", "delete", "-ifscope", "utun7", "default"], RouteScope::Owner, true, &ok);
        BATCH.with_borrow(|batch| {
            let successes = &batch.as_ref().unwrap().successes;
            assert_eq!(successes[&("add", "direct-host")], 2);
            assert_eq!(successes[&("delete", "default")], 1);
        });
        let args = ["-n", "change", "-host", "203.0.113.2"];
        assert_eq!(route_detail(&args, RouteScope::Owner), Some(("change", "vpn-gateway", "203.0.113.2")));
        assert_eq!(route_detail(&args, RouteScope::Proxy), Some(("change", "proxy-tun", "203.0.113.2")));
        assert_eq!(route_error(b"route: writing to routing socket: File exists\n", true), "already-exists");
        assert_eq!(route_error(b"route: not in table\n", false), "not-found");
    }
}
