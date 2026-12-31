//! `pfctl` subprocess wrapper and 3-state PF status tracking for `NetworkGuard`.

use super::{log, Inputs, ANCHOR, DIRECT_TABLE, UNCONFIRMED_ERROR};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Wall-clock ceiling for normal `pfctl` mutations and fast `disconnect` flushes (§141).
pub(super) const PFCTL_LIMIT: Duration = Duration::from_secs(5);
pub(super) const PFCTL_UNLOAD_LIMIT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum PfStatus {
    Enabled,
    Disabled,
    Unknown,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ConfirmError {
    Disabled,
    StatusUnknown,
    AnchorMissing,
}

impl ConfirmError {
    pub(super) fn log_reason(self) -> &'static str {
        match self {
            Self::Disabled => "pf is not enabled after load",
            Self::StatusUnknown => "pf status could not be verified after load",
            Self::AnchorMissing => "pf anchor rules not active after load",
        }
    }

    pub(super) fn user_error(self) -> &'static str {
        match self {
            Self::StatusUnknown => UNCONFIRMED_ERROR,
            Self::Disabled | Self::AnchorMissing => "pf 兜底未生效，断线时无法封网",
        }
    }
}

pub(super) struct Pfctl {
    pub(super) path: Option<String>,
    pub(super) token: Option<String>,
    #[cfg(test)]
    pub(super) bounded_load_attempts: usize,
    #[cfg(test)]
    pub(super) audit_child_timed_out: std::cell::Cell<bool>,
}

impl Pfctl {
    pub(super) fn audit(&self, args: &[&str], deadline: Instant) -> Result<crate::pf_verify::PfOutput, ()> {
        self.audit_input(args, None, deadline)
    }

    pub(super) fn audit_input(
        &self,
        args: &[&str],
        input: Option<&str>,
        deadline: Instant,
    ) -> Result<crate::pf_verify::PfOutput, ()> {
        use std::io::Read;
        if Instant::now() >= deadline {
            return Err(());
        }
        let mut cmd = Command::new(self.path.as_deref().ok_or(())?);
        let mut child = crate::child_io::spawn(
            cmd.args(args)
                .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )
        .map_err(|_| ())?;
        fn read(pipe: impl Read) -> Result<String, ()> {
            let mut bytes = Vec::new();
            pipe.take(512 * 1024 + 1).read_to_end(&mut bytes).map_err(|_| ())?;
            if bytes.len() > 512 * 1024 {
                return Err(());
            }
            String::from_utf8(bytes).map_err(|_| ())
        }
        // Without a helper thread each pipe is served here instead: rules and
        // answers fit in the pipe, and giving the network back must still work
        // when no thread can start (§169).
        let stdin = std::sync::Mutex::new(child.stdin.take());
        let stdout = std::sync::Mutex::new(child.stdout.take());
        let stderr = std::sync::Mutex::new(child.stderr.take());
        let write = || match (stdin.lock().unwrap().take(), input) {
            (Some(mut pipe), Some(input)) => pipe.write_all(input.as_bytes()).map_err(|_| ()),
            _ => Ok(()),
        };
        let read_out = || read(stdout.lock().unwrap().take().ok_or(())?);
        let read_err = || read(stderr.lock().unwrap().take().ok_or(())?);
        std::thread::scope(|scope| {
            let writer = input.map(|_| crate::threads::start_scoped(scope, "ac-pfctl-in", write).map_err(|_| write()));
            let out = crate::threads::start_scoped(scope, "ac-pfctl-out", read_out);
            let err = crate::threads::start_scoped(scope, "ac-pfctl-err", read_err);
            let ok = loop {
                match child.try_wait() {
                    Ok(Some(status)) => break status.success(),
                    Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(3)),
                    _status => {
                        let _ = child.kill();
                        let _ = child.wait();
                        #[cfg(test)]
                        if matches!(_status, Ok(None)) {
                            self.audit_child_timed_out.set(true);
                        }
                        break false;
                    }
                }
            };
            if !ok {
                return Err(());
            }
            match writer {
                Some(Ok(writer)) => writer.join().map_err(|_| ())??,
                Some(Err(written)) => written?,
                None => (),
            }
            Ok(crate::pf_verify::PfOutput {
                stdout: out.map_or_else(|_| read_out(), |out| out.join().map_err(|_| ())?)?,
                stderr: err.map_or_else(|_| read_err(), |err| err.join().map_err(|_| ())?)?,
            })
        })
    }

    /// stderr on success, Err(stderr) on failure.
    pub(super) fn run(&self, args: &[&str]) -> Result<String, String> {
        self.run_input(args, None)
    }

    pub(super) fn run_timeout(&self, args: &[&str], limit: Duration) -> Result<String, String> {
        self.run_output_timeout(args, None, limit).map(|(_, stderr)| stderr)
    }

    pub(super) fn run_output(&self, args: &[&str], input: Option<&str>) -> Result<(String, String), String> {
        self.run_output_timeout(args, input, PFCTL_LIMIT)
    }

    pub(super) fn run_output_timeout(
        &self,
        args: &[&str],
        input: Option<&str>,
        limit: Duration,
    ) -> Result<(String, String), String> {
        let Some(path) = &self.path else {
            return Err("pfctl not available on this host".into());
        };
        let mut command = Command::new(path);
        command.args(args);
        let out = crate::child_io::run_bounded(&mut command, input.map(str::as_bytes), limit)
            .map_err(|e| e.to_string())?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        if out.status.success() {
            Ok((stdout, stderr))
        } else {
            Err(stderr.trim().to_string())
        }
    }

    pub(super) fn run_input(&self, args: &[&str], input: Option<&str>) -> Result<String, String> {
        self.run_output(args, input).map(|(_, stderr)| stderr)
    }

    pub(super) fn status_of(stdout: &str, stderr: &str) -> PfStatus {
        if stdout.contains("Status: Enabled") || stderr.contains("Status: Enabled") {
            PfStatus::Enabled
        } else if stdout.contains("Status: Disabled") || stderr.contains("Status: Disabled") {
            PfStatus::Disabled
        } else {
            PfStatus::Unknown
        }
    }

    pub(super) fn has_active_rules(text: &str) -> bool {
        text.lines().map(str::trim).any(|line| !line.is_empty() && !line.starts_with('#'))
    }

    pub(super) fn pf_status(&self) -> PfStatus {
        self.run_output(&["-s", "info"], None)
            .map_or(PfStatus::Unknown, |(o, e)| Self::status_of(&o, &e))
    }

    pub(super) fn pf_status_before(&self, deadline: Instant) -> PfStatus {
        self.audit(&["-s", "info"], deadline)
            .map_or(PfStatus::Unknown, |out| Self::status_of(&out.stdout, &out.stderr))
    }

    pub(super) fn anchor_loaded(&self) -> bool {
        self.run_output(&["-a", ANCHOR, "-s", "rules"], None)
            .is_ok_and(|(stdout, _)| Self::has_active_rules(&stdout))
    }

    pub(super) fn parse_token(text: &str) -> Option<String> {
        text.lines().filter(|l| l.contains("Token")).find_map(|l| {
            let v = l.rsplit(':').next()?.trim();
            (!v.is_empty()).then(|| v.to_string())
        })
    }

    /// Acquire or reuse a PF reference token (`pfctl -E`). If a previous
    /// `-X <token>` failed, `self.token` is still held and reused here without
    /// calling `-E` again (preventing leaked kernel tokens, §145.3). Only an
    /// explicit `Status: Disabled` drops the stale token.
    pub(super) fn acquire_enable(&mut self) -> Result<(), String> {
        if self.token.is_some() {
            match self.pf_status() {
                PfStatus::Enabled | PfStatus::Unknown => return Ok(()),
                PfStatus::Disabled => {
                    log("guard: pf was disabled outside AlwaysConnect; dropping stale token and re-enabling");
                    self.token = None;
                }
            }
        }
        let out = self.run(&["-E"])?;
        self.token = Self::parse_token(&out);
        if self.token.is_none() {
            log("PfController: pfctl -E gave no token; pf enabled without a releasable reference");
        }
        Ok(())
    }

    /// Release the PF enable reference (`pfctl -X <token>`). Keeps `self.token`
    /// if `-X` fails or times out so a later enable reuses it instead of leaking
    /// the kernel reference (§145.3).
    pub(super) fn release_enable_timeout(&mut self, limit: Duration) {
        if let Some(token) = self.token.clone() {
            if self.run_timeout(&["-X", &token], limit).is_ok() {
                self.token = None;
            }
        }
    }

    pub(super) fn load_rules_only(
        &mut self,
        anchor_text: &str,
        connected: bool,
        inputs: &Inputs,
    ) -> Result<(), String> {
        let result = self.run_input(&["-a", ANCHOR, "-o", "none", "-f", "-"], Some(anchor_text));
        crate::network_log::guard_load(anchor_text, connected, inputs, result.is_ok());
        result.map(|_| ())
    }

    pub(super) fn load(&mut self, anchor_text: &str, connected: bool, inputs: &Inputs) -> Result<(), String> {
        self.acquire_enable()?;
        self.load_rules_only(anchor_text, connected, inputs)
    }

    pub(super) fn confirm_active(&mut self, anchor_text: &str) -> Result<(), ConfirmError> {
        match self.pf_status() {
            PfStatus::Enabled => {}
            PfStatus::Disabled => {
                self.token = None;
                return Err(ConfirmError::Disabled);
            }
            PfStatus::Unknown => return Err(ConfirmError::StatusUnknown),
        }
        if Self::has_active_rules(anchor_text) && !self.anchor_loaded() {
            return Err(ConfirmError::AnchorMissing);
        }
        Ok(())
    }

    pub(super) fn acquire_enable_before(&mut self, deadline: Instant) -> Result<(), ()> {
        #[cfg(test)]
        {
            self.bounded_load_attempts += 1;
        }
        if self.token.is_some() && self.pf_status_before(deadline) == PfStatus::Disabled {
            log("guard: pf was disabled outside AlwaysConnect; dropping stale token and re-enabling");
            self.token = None;
        }
        if self.token.is_none() {
            let out = self.audit(&["-E"], deadline)?;
            self.token = Self::parse_token(&out.stderr);
            if self.token.is_none() {
                log("guard: pfctl -E did not return a releasable reference");
                return Err(());
            }
        }
        Ok(())
    }

    pub(super) fn load_rules_before(
        &mut self,
        anchor_text: &str,
        inputs: &Inputs,
        deadline: Instant,
    ) -> Result<(), ()> {
        // Callers follow load_rules_before with verify_login_locked, which confirms
        // both `pfctl -s info` (Status: Enabled) and exact anchor readback.
        let result = self.audit_input(&["-a", ANCHOR, "-o", "none", "-f", "-"], Some(anchor_text), deadline);
        crate::network_log::guard_load(anchor_text, false, inputs, result.is_ok());
        result.map(|_| ())
    }

    #[cfg(test)]
    pub(super) fn load_before(&mut self, anchor_text: &str, inputs: &Inputs, deadline: Instant) -> Result<(), ()> {
        self.acquire_enable_before(deadline)?;
        self.load_rules_before(anchor_text, inputs, deadline)
    }

    pub(super) fn unload(&mut self, why: &str) -> Result<(), String> {
        let result = self.run_timeout(&["-a", ANCHOR, "-F", "rules"], PFCTL_UNLOAD_LIMIT);
        log(&format!(
            "[guard] flush reason={why} result={}",
            if result.is_ok() { "ok" } else { "failed" }
        ));
        result?;
        // The anchor's tables too, scoped to our anchor; never `-F all`.
        let _ = self.run_timeout(&["-a", ANCHOR, "-F", "Tables"], PFCTL_UNLOAD_LIMIT);
        self.release_enable_timeout(PFCTL_UNLOAD_LIMIT);
        Ok(())
    }

    pub(super) fn table(&self, op: &str, addresses: &[String]) -> Result<(), String> {
        let mut args = vec!["-a", ANCHOR, "-t", DIRECT_TABLE, "-T", op];
        args.extend(addresses.iter().map(String::as_str));
        self.run(&args).map(|_| ())
    }
}
