//! OpenConnect child setup and output handling.

use super::super::*;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CookieRecord {
    cookie: String,
    gateway: String,
    server_fingerprint: String,
    saved_at_unix: i64,
}

fn cookie_load(path: &str, gateway: &str) -> Option<String> {
    let record: CookieRecord = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    (record.gateway == gateway && !record.cookie.is_empty()).then_some(record.cookie)
}

fn cookie_save(path: &str, cookie: &str, gateway: &str) {
    use std::os::unix::fs::PermissionsExt;
    let record = CookieRecord {
        cookie: cookie.to_string(),
        gateway: gateway.to_string(),
        server_fingerprint: String::new(),
        saved_at_unix: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0),
    };
    let p = Path::new(path);
    let ok = (|| -> std::io::Result<()> {
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let tmp = p.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(&record)?)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&tmp, p)
    })();
    if ok.is_err() {
        network_guard::log("CookieStore: save failed, continuing without cache");
    }
}
impl Shared {
    // MARK: Spawn

    pub(in crate::oc_engine) fn executable(
        config: &Config, root: bool, verify_bundle: impl FnOnce() -> bool,
    ) -> Option<String> {
        let override_path = config.openconnect_path.as_ref().filter(|p| !p.is_empty());
        // Only in-process Rust tests may exercise fixture executables as
        // root. The installed service must use its verified component.
        if root && !(cfg!(test) && config.test_active) {
            return (override_path.is_none_or(|p| p == BUNDLED_OPENCONNECT) && verify_bundle())
                .then(|| BUNDLED_OPENCONNECT.into());
        }
        if let Some(p) = override_path {
            return Some(p.clone());
        }
        if config.test_active {
            return Some(config.test_openconnect.clone().unwrap_or_else(|| "/usr/bin/false".into()));
        }
        if bundled_is_trusted(BUNDLED_OPENCONNECT) {
            return Some(BUNDLED_OPENCONNECT.into());
        }
        for candidate in ["/opt/homebrew/bin/openconnect", "/usr/local/bin/openconnect", "/usr/sbin/openconnect", "/usr/bin/openconnect"] {
            if is_executable(candidate) {
                return Some(candidate.into());
            }
        }
        Some("/usr/bin/env".into())
    }

    pub(in crate::oc_engine) fn prepare_datagram(&self, c: &mut Core) {
        let Some(flow) = &c.datagram else { return; };
        if c.datagram_started || !c.config.drop_protection || c.hook_fired || c.stop_requested || c.recovery_suspended()
            || !c.child_alive() || c.cstp_dns.listener() != Some(flow.listener)
            || c.config.relay.as_ref().and_then(|r| r.gateway_ip.parse().ok()) != Some(*flow.peer.ip())
            || c.direct_certificate_error.is_some() || c.gate_lost || c.finished { return; }
        c.datagram_started = self.guard.allow_login_flow(&self.holder, flow);
    }

    pub(in crate::oc_engine) fn retire_datagram(&self, c: &mut Core) {
        if let Some(flow) = c.datagram.take() {
            if std::mem::take(&mut c.datagram_started) {
                self.guard.expire_login_flow(&self.holder, &flow);
            }
        }
    }

    pub(in crate::oc_engine) fn require_login_hold(&self, c: &mut Core) -> bool {
        let Some(port) = c.config.login_port.filter(|_| c.config.drop_protection) else { return true; };
        let inputs = Inputs::login(&c.config.physical_if, c.config.login_gateways.clone(), port);
        match self.guard.install_and_verify_login(&self.holder, &inputs) {
            Ok(false) => {
                // Drop protection was turned off under the guard lock (§144.4):
                // skip without setting pf_error or triggering retries.
                c.pf_error = None;
                c.pf_needs_load = false;
                return true;
            }
            Ok(true) => {}
            Err(error) => {
                c.pf_needs_load = true;
                c.pf_error = Some(error.clone());
                self.report(c, &error);
                return false;
            }
        }
        c.pf_error = None;
        // Login goes ahead even when old connections were not all cleared;
        // say so on the panel instead of stopping (§94.2).
        if let Some(notice) = self.guard.old_state_notice() {
            self.report(c, &notice);
        }
        let ok = !inputs.gateway_ips.is_empty();
        c.pf_needs_load = !ok;
        if ok {
            c.last_pf_audit = Instant::now();
        }
        ok
    }

    pub(in crate::oc_engine) fn spawn_next(self: &Arc<Self>, c: &mut Core) {
        if c.stop_requested || c.network.paused || c.child.is_some() || c.finished {
            return;
        }
        // Debounce before interrupting a running child. With nothing to
        // interrupt, an elapsed retry must still check the physical path.
        if !(self.hooks.network_available)() {
            c.network.pause();
            self.suspend_offline(c);
            return;
        }
        if c.physical_gateway.is_some() && c.last_path_check.is_none_or(|at| at.elapsed() >= Duration::from_secs(10)) {
            self.check_paths(c, "重试前", false);
        }
        if self.guard.was_superseded_locked(&self.holder) {
            // A delayed backoff timer may outlive the handover to another
            // engine: its stop arrives at once. Never wait here in silence —
            // without a stop this is the engine in use (§171).
            if std::mem::replace(&mut c.superseded_once, true) {
                network_guard::log("[engine] login stopped: its network hold was given to another connection");
                c.last_error = Some(LOGIN_SUPERSEDED.to_owned());
                self.finish_terminal(c, Terminal::AttemptsExhausted, LOGIN_SUPERSEDED);
            } else {
                network_guard::log("[engine] login paused: its network hold is not current, checking again");
                self.respawn_after(c, SUPERSEDED_RECHECK_SECS);
            }
            return;
        }
        c.superseded_once = false;
        if !self.require_login_hold(c) {
            self.respawn_after(c, 5.0);
            return;
        }
        // An inherited or dropped session may have failed to install its
        // blocking rules. Retry that operation before opening another login.
        if c.config.login_port.is_none() && c.config.drop_protection && c.last_pf.is_some() && c.pf_needs_load {
            c.last_allow_direct_egress = false;
            if !self.apply_base_pf(c) {
                // The bounded command-line runner must finish even when it
                // cannot install PF. The resident engine has no attempt limit.
                if let Some(max) = c.config.max_attempts {
                    c.attempts = c.attempts.saturating_add(1);
                    if c.attempts >= max {
                        self.finish_terminal(c, Terminal::AttemptsExhausted, "attempt limit reached while installing protection");
                        return;
                    }
                }
                self.respawn_after(c, 5.0);
                return;
            }
        }
        if let Some(max) = c.config.max_attempts {
            if c.attempts >= max {
                self.finish_terminal(c, Terminal::AttemptsExhausted, "attempt limit reached");
                return;
            }
        }
        // No generation may inherit output suppression for a previous child.
        c.resume_after_exit = false;
        c.attempts += 1;
        self.retire_datagram(c);
        c.proxy_routes_ready = false;
        c.hook_fired = false;
        c.tunnel_retrying = false;
        c.script_tun = false;
        c.saw_login_failed = false;
        c.saw_password_reprompt = false;
        c.saw_stdin_eof = false;
        c.auth_error = None;
        c.credential_sent_in_attempt = false;
        c.credential_sent_at_ms = None;
        c.credential_sent_awake_ms = None;
        c.approval_probe_deadline_ms = None;
        c.approval_unanswered_armed = false;
        c.approval_unanswered_expired = false;
        c.connect_hook_deadline_ms = None;
        c.connect_hook_timed_out = false;
        c.tunnel_connected_at_ms = None;
        c.server_disconnected = false;
        c.server_disconnect_reason = None;
        self.cancel(c, Timer::ConnectHook);
        self.close_login_input(c);
        c.challenge = Default::default();
        c.transport_error = None;
        c.gateway_reply = hand_back::GatewayReply::None;
        c.gateway_retry_after = None;
        c.captured_cookie_in_attempt = false;
        c.gave_back_in_login = false;
        c.tunnel_dns.clear();
        c.cstp_dns = Default::default();
        c.out_redactor.reset();
        c.err_redactor.reset();
        c.tunnel_lease = None;
        c.tunnel_if = None;
        self.update_forwarder(c);
        if c.in_drop_episode {
            c.episode_retries += 1;
        }
        let force_password = std::mem::take(&mut c.force_password_once);
        let cookie = if force_password {
            None
        } else {
            cookie_load(&c.config.cookie_store_path, &c.config.server)
        };
        if let Err(detail) = super::redact::validate_login_inputs(
            &c.config.username,
            &c.config.group,
            cookie.is_none().then_some(c.config.password.as_str()),
        ) {
            self.stop_split(c);
            c.last_error = Some(detail.into());
            c.driver.on_manual_disconnect();
            self.finish_terminal(c, Terminal::AuthFailure, detail);
            return;
        }
        let root = unsafe { libc::geteuid() } == 0;
        let Some(executable) = Self::executable(&c.config, root, || {
            verify_openconnect_bundle(&*self.hooks.verify_bundled_code)
        }) else {
            let detail = LOGIN_COMPONENT_UNTRUSTED;
            self.stop_split(c);
            c.last_error = Some(detail.into());
            c.driver.on_manual_disconnect();
            self.finish_terminal(c, Terminal::ComponentMissing, detail);
            return;
        };
        let mut args: Vec<String> = Vec::new();
        if executable == "/usr/bin/env" {
            args.push("openconnect".into());
        }
        args.push(format!("--server={}", c.config.server));
        if !c.config.group.is_empty() {
            args.push(format!("--authgroup={}", c.config.group));
        }
        args.push(format!("--user={}", c.config.username));
        if let Some(cafile) = c.config.cafile.as_ref().filter(|f| !f.is_empty()) {
            args.push(format!("--cafile={cafile}"));
        } else if c.config.relay.is_none() && !c.config.test_active {
            // Straight to the gateway: the bundled GnuTLS has no trust
            // store of its own on other Macs (§27.3).
            if let Some(roots) = (self.hooks.system_roots)() {
                args.push(format!("--cafile={roots}"));
            }
        }
        if let Some(relay) = &c.config.relay {
            args.extend(relay.arguments.iter().cloned());
        } else if c.config.drop_protection && c.config.login_port.is_some() && !c.config.login_gateways.is_empty() {
            let index = c.attempts.saturating_sub(1) as usize % c.config.login_gateways.len();
            args.push(format!("--resolve={}:{}", c.config.login_host, c.config.login_gateways[index]));
        }
        let mut credential = match cookie {
            Some(cookie) => {
                args.push("--cookie-on-stdin".into());
                c.fed = Credential::Cookie;
                cookie
            }
            None => {
                args.push("--passwd-on-stdin".into());
                c.fed = Credential::Password;
                c.config.password.clone()
            }
        };
        // openconnect hands --script to /bin/sh -c as a command line, and
        // the installed path has a space ("Application Support").
        let gate = if egress_active(&c.config) {
            match self.start_egress(c) {
                Ok(g) => Some(g),
                Err(detail) => {
                    self.stop_split(c);
                    c.last_error = Some(detail.clone());
                    c.driver.on_manual_disconnect();
                    self.finish_terminal(c, Terminal::ComponentMissing, &detail);
                    return;
                }
            }
        } else {
            None
        };
        c.script_tun = gate.is_some();
        if let Some(gate) = &gate {
            // §66.5: the gate owns the utun and runs the same vpnc-script,
            // whose path stays on openconnect's command line.
            args.push("--script-tun".into());
            args.push(format!("--script={} {}", shell_quoted(gate), shell_quoted(&c.config.script_path)));
        } else {
            args.push(format!("--script={}", shell_quoted(&c.config.script_path)));
        }
        args.push("--dump-http-traffic".into());
        // Never a browser started by root; a gateway that wants one is told
        // from its form (§126.4).
        args.push("--external-browser=/usr/bin/false".into());

        let support = c.support();
        let mut cmd = Command::new(&executable);
        crate::reset_child_signals(&mut cmd);
        // A process group of its own. launchd ends whatever a crashed daemon
        // leaves in its group with SIGTERM, on which openconnect signs the
        // session off: the login after it took another approval (§125.15). The
        // next daemon ends it without that (HelperDaemon+ProcessCleanup).
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        cmd.args(&args)
            .env("LC_MESSAGES", "C")
            .env("LANGUAGE", "C")
            .env_remove("ALWAYSCONNECT_MANUAL_DISCONNECT")
            // The script's disconnect branch reads a FILE (stop() creates
            // it before terminating the child); a stale one is removed now.
            .env("ALWAYSCONNECT_MANUAL_FLAG_PATH", c.manual_flag_path())
            .env_remove("ALWAYSCONNECT_GATEWAY_IP")
            .env_remove("ALWAYSCONNECT_DNS_FIRST")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        self.remove_manual_flag(c);
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::create_dir_all(&support);
            let _ = std::fs::set_permissions(&support, std::fs::Permissions::from_mode(0o700));
        }
        if c.config.no_routes {
            cmd.env("ALWAYSCONNECT_NO_ROUTES", "1");
        }
        if let Some(relay) = &c.config.relay {
            cmd.env("ALWAYSCONNECT_GATEWAY_IP", &relay.gateway_ip);
        }
        if c.forwarder.is_some() {
            cmd.env("ALWAYSCONNECT_DNS_FIRST", "127.0.0.1");
        }
        cmd.env_remove("AC_GATE_CONTROL").env_remove("AC_GATE_TUN").env_remove("AC_GATE_VPNC_SCRIPT");
        if gate.is_some() {
            cmd.env("AC_GATE_CONTROL", egress_socket(&support)).env("AC_GATE_TUN", "utun");
        }
        c.driver.on_authenticated();
        let label = if c.fed == Credential::Cookie { "cookie" } else { "password" };
        self.report(c, &format!("spawning openconnect (attempt {}, credential {label})", c.attempts));
        // The thread that notices openconnect's end comes first: without it a
        // child would run that this engine can never see finish (§169).
        type Running = (std::process::Child, u64, Arc<AtomicBool>, mpsc::Receiver<()>);
        let (running_tx, running_rx) = mpsc::channel::<Running>();
        let me = Arc::downgrade(self);
        let waiter = crate::threads::start("ac-engine-wait", 64 * 1024, move || {
            let Ok((mut child, generation, alive, done_rx)) = running_rx.recv() else { return };
            let _ = child.wait();
            alive.store(false, Ordering::SeqCst);
            // What the pipes still hold first — but never wait on a write
            // end something else inherited (a hang is worse than a lost
            // straggler line; the deciding lines come well before exit).
            let deadline = Instant::now() + Duration::from_millis(500);
            for _ in 0..2 {
                let left = deadline.saturating_duration_since(Instant::now());
                if done_rx.recv_timeout(left).is_err() {
                    break;
                }
            }
            if let Some(me) = me.upgrade() {
                me.send(Event::Exited { generation });
            }
        });
        let mut child = match waiter.and_then(|()| crate::child_io::spawn(&mut cmd)) {
            Ok(child) => child,
            Err(e) => {
                wipe(&mut credential);
                self.handle_post_auth_failure(c, &format!("spawn failed: {e}"));
                return;
            }
        };
        c.generation += 1;
        let generation = c.generation;
        let alive = Arc::new(AtomicBool::new(true));
        let pid = child.id() as i32;
        c.child = Some(Child { pid, generation, alive: Arc::clone(&alive) });
        *self.child_pid.lock().unwrap() = Some(LiveChild {
            pid,
            generation,
            alive: Arc::clone(&alive),
            has_tunnel: false,
            stop_signaled: false,
            kill_unarmed: false,
        });
        c.out_buffer.clear();
        c.err_buffer.clear();
        // Feed the credential once. A cookie closes stdin at once: a second
        // read (a re-prompt) sees EOF and the child exits instead of
        // hanging (measured 2026-10-31). A password keeps it until the
        // gateway's reply shows whether it asks one more question (§126).
        if let Some(mut stdin) = child.stdin.take() {
            // macOS only: elsewhere the Rust runtime already ignores SIGPIPE.
            #[cfg(target_os = "macos")]
            unsafe { libc::fcntl(stdin.as_raw_fd(), libc::F_SETNOSIGPIPE, 1) };
            credential.push('\n');
            let fed = stdin.write_all(credential.as_bytes()).is_ok();
            if fed && c.fed == Credential::Password {
                self.begin_login_input(c, stdin);
            }
        }
        wipe(&mut credential);
        let (done_tx, done_rx) = mpsc::channel::<()>();
        for (stream, is_stdout) in [
            (child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>), true),
            (child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>), false),
        ] {
            let Some(mut stream) = stream else { let _ = done_tx.send(()); continue };
            let me = Arc::downgrade(self);
            let done = done_tx.clone();
            let _ = std::thread::Builder::new().name("ac-engine-pipe".into()).stack_size(64 * 1024).spawn(move || {
                let mut buffer = [0u8; 8192];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let Some(me) = me.upgrade() else { break };
                            let read_at_ms = me.now_ms();
                            let read_at_awake_ms = me.awake_ms();
                            me.send(Event::Output {
                                generation,
                                stdout: is_stdout,
                                bytes: buffer[..n].to_vec(),
                                read_at_ms,
                                read_at_awake_ms,
                            });
                        }
                    }
                }
                let _ = done.send(());
            });
        }
        drop(done_tx);
        let _ = running_tx.send((child, generation, alive, done_rx));
    }

    // MARK: Output

    pub(in crate::oc_engine) fn consume(
        self: &Arc<Self>, c: &mut Core, stdout: bool, bytes: &[u8], read_at_ms: u64, read_at_awake_ms: u64,
    ) {
        const MAX_CHILD_LINE_BYTES: usize = 64 * 1024;
        fn bounded_line_split(buf: &[u8], limit: usize) -> usize {
            let mut cut = limit.min(buf.len());
            if cut == buf.len() {
                return cut;
            }
            // Do not split mid-UTF-8 character.
            let mut utf8_cut = cut;
            let mut steps = 0;
            while utf8_cut > 0 && steps < 4 && (buf[utf8_cut] & 0b1100_0000) == 0b1000_0000 {
                utf8_cut -= 1;
                steps += 1;
            }
            if utf8_cut > 0 {
                cut = utf8_cut;
            }
            // Avoid splitting across an open XML tag (<password>/<auth>) or cookie token near the boundary.
            let window_start = cut.saturating_sub(32);
            let window = &buf[window_start..cut];
            if let Some(lt) = window.iter().rposition(|&b| b == b'<') {
                if !window[lt..].contains(&b'>') && window_start + lt > 0 {
                    cut = window_start + lt;
                }
            }
            let window_start = cut.saturating_sub(32);
            if let Some(pos) = buf[window_start..cut].windows(6).rposition(|w| w == b"webvpn") {
                if window_start + pos > 0 {
                    cut = window_start + pos;
                }
            }
            cut
        }

        let buffer = if stdout { &mut c.out_buffer } else { &mut c.err_buffer };
        buffer.extend_from_slice(bytes);
        let mut lines = Vec::new();
        loop {
            if let Some(i) = buffer.iter().position(|&b| b == b'\n') {
                if i < MAX_CHILD_LINE_BYTES {
                    let line: Vec<u8> = buffer.drain(..=i).collect();
                    lines.push(String::from_utf8_lossy(&line).trim_matches(|ch| ch == '\n' || ch == '\r').to_string());
                    continue;
                }
            }
            if buffer.len() > MAX_CHILD_LINE_BYTES {
                let cut = bounded_line_split(buffer, MAX_CHILD_LINE_BYTES);
                let chunk: Vec<u8> = buffer.drain(..cut).collect();
                lines.push(String::from_utf8_lossy(&chunk).trim_matches(|ch| ch == '\n' || ch == '\r').to_string());
                continue;
            }
            break;
        }
        if buffer.capacity() > MAX_CHILD_LINE_BYTES * 2 {
            buffer.shrink_to(MAX_CHILD_LINE_BYTES);
        }
        for line in lines {
            self.handle_line_at(c, &line, stdout, read_at_ms, read_at_awake_ms);
        }
        if !stdout {
            self.observe_prompt(c);
        }
    }

    #[cfg(test)]
    pub(in crate::oc_engine) fn handle_line(self: &Arc<Self>, c: &mut Core, line: &str, stdout: bool) {
        self.handle_line_at(c, line, stdout, self.now_ms(), self.awake_ms());
    }

    pub(in crate::oc_engine) fn handle_line_at(
        self: &Arc<Self>, c: &mut Core, line: &str, stdout: bool, read_at_ms: u64, read_at_awake_ms: u64,
    ) {
        if !stdout && !c.hook_fired && !c.stop_requested {
            use crate::event_history::{record, Code, Detail};
            use crate::network_snapshot::{request, Reason};
            let line = line.trim_end_matches('.');
            let kind = if line.ends_with("No route to host") { Some(Detail::HostUnreachable) }
                else if line.ends_with("Network is unreachable") { Some(Detail::NetworkUnreachable) }
                else if line.ends_with("Connection refused") { Some(Detail::ConnectionRefused) }
                else if line.ends_with("Operation timed out") || line.ends_with("Connection timed out") { Some(Detail::ConnectionTimeout) }
                else { None };
            if let Some(kind) = kind {
                c.transport_error = Some(match kind {
                    Detail::ConnectionRefused => LOGIN_REFUSED,
                    Detail::ConnectionTimeout => LOGIN_TIMEOUT,
                    _ => LOGIN_UNREACHABLE,
                });
                record(Code::GatewayUnreachable, Some(kind), None);
                if matches!(kind, Detail::HostUnreachable | Detail::NetworkUnreachable) {
                    request(Reason::GatewayUnreachable);
                }
            }
            if line.starts_with("Auth choice \"") && line.ends_with("\" not available") {
                c.auth_error = Some(LOGIN_BAD_GROUP);
                self.close_login_input(c);
            } else if c.config.relay.is_none()
                && (line.contains("A TLS fatal alert has been received") || line.contains("certificate required"))
            {
                c.transport_error = Some(LOGIN_CLIENT_CERT_REQUIRED);
            } else if line.starts_with("No SSO handler") {
                c.auth_error = Some(LOGIN_SSO);
            } else if line.contains("asked us to run CSD hostscan") {
                c.auth_error = Some(LOGIN_POSTURE);
            } else if line.starts_with("Multiple-certificate authentication requires a second certificate") {
                c.auth_error = Some(LOGIN_SECOND_CERT);
            } else if line.contains("Certificate Validation Failure") {
                c.auth_error = Some(LOGIN_CLIENT_CERT_FAILED);
                self.close_login_input(c);
            } else if line.contains("fgets (stdin):") {
                c.saw_stdin_eof = true;
            }
        }
        // The CLI emits this final verification error before aborting the TLS
        // handshake. A warning alone can precede successful pin verification.
        if !stdout && c.config.relay.is_none()
            && line.starts_with("Certificate from VPN server \"") && line.ends_with("\" failed verification.") {
            crate::event_history::record(crate::event_history::Code::CertificateRejected, None, None);
            self.close_login_input(c);
            self.reject_certificate(c, 0, true);
            return;
        }
        if !c.hook_fired { c.note_gateway_answer(line); }
        let redacted = if stdout {
            c.out_redactor.redact_line(line)
        } else {
            c.err_redactor.redact_line(line)
        };
        if cstp_dns::transport_event(line) {
            let now = Instant::now();
            if cstp_dns::log_transport_event(&c.transport_logged, &redacted, now) {
                crate::network_guard::log(&format!("[engine] openconnect: {redacted}"));
                c.transport_logged = Some((redacted.clone(), now));
            }
        }
        if let Some(reason) = cstp_dns::server_disconnect(line) {
            c.server_disconnected = true;
            if let Some(reason) = reason {
                c.server_disconnect_reason = Some(redact(&reason));
            }
        }
        if c.config.debug_child_output {
            let _ = std::io::stderr().write_all(format!("CHILD {}: {}\n", if stdout { "out" } else { "err" }, redacted).as_bytes());
        }
        c.tail.push(redacted);
        if c.tail.len() > 40 {
            let extra = c.tail.len() - 40;
            c.tail.drain(..extra);
        }
        if let Some(payload) = line.strip_prefix("AC_HOOK ") {
            self.close_login_input(c);
            self.handle_hook(c, payload);
            return;
        }
        if stdout && c.script_tun && c.hook_fired && !c.tunnel_retrying && !c.stop_requested && c.child_alive()
            && !c.recovery_suspended() && (line == cstp_dns::CONNECT_REQUEST || cstp_dns::is_retry_wait(line)) {
            self.begin_script_tun_reconnect(c);
            self.tunnel_broke(c, false);
        }
        let negotiated = stdout && c.cstp_dns.observe(line);
        if negotiated { self.prepare_datagram(c); }
        if negotiated && !c.hook_fired && !c.stop_requested && !c.recovery_suspended()
            && matches!(c.driver.state, SessionStatus::Authenticating | SessionStatus::AwaitingApproval) {
            self.report(c, TUNNEL_NEGOTIATED);
            self.arm_connect_hook_timer(c);
        }
        if negotiated && c.hook_fired {
            // A script-tun gate survives an internal transport reconnect.
            // Its previous checks no longer describe the new connection.
            self.egress_invalidate();
            let servers = c.cstp_dns.accepted().expect("completed CSTP negotiation");
            if c.script_tun && c.tunnel_retrying && !c.stop_requested && c.child_alive()
                && !c.recovery_suspended() && !c.gate_lost && c.direct_certificate_error.is_none() {
                c.tunnel_dns = servers.to_vec();
                self.finish_script_tun_reconnect(c);
            } else if servers != c.tunnel_dns {
                c.tunnel_dns = servers.to_vec();
                self.update_forwarder(c);
                // Script-tun gets no reconnect hook. The gate's confirmed
                // interface remains the owner; utun mode rearms in its hook.
                if !c.tunnel_retrying && !c.recovery_suspended() && c.child_alive() {
                    if let (Some(tun), Some((_, gateways))) = (c.tunnel_if.clone(), c.last_pf.clone()) {
                        self.load_pf(c, Some(tun), gateways, c.last_allow_direct_egress);
                    }
                }
            }
        }
        if let Some(cookie) = capture_cookie(line) {
            // SH-1: do not write session.json back while a stop/disconnect is already in flight.
            if !c.stop_requested && !self.stopping.load(Ordering::SeqCst) {
                cookie_save(&c.config.cookie_store_path, &cookie, &c.config.server);
                c.captured_cookie_in_attempt = true;
            }
            return;
        }
        if Self::carries_login_input(c, line) {
            self.login_input_sent(c);
            self.credential_sent(c, read_at_ms, read_at_awake_ms);
        } else if line.starts_with("Got HTTP response:") {
            self.gateway_reply_began(c);
            if c.credential_sent_at_ms.is_some() {
                self.credential_answered(c, read_at_ms);
            }
        }
        if stdout {
            self.observe_auth_reply(c, line);
        }
        if !stdout && line.contains("Login failed.") {
            // The child re-prompts after this line; stdin closes, so it exits; a terminate 3 s later is the backstop.
            c.saw_login_failed = true;
            self.close_login_input(c);
            self.timer(c, Timer::ForceKill, 3.0);
        }
    }
}
fn wipe(s: &mut String) {
    unsafe {
        for b in s.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    s.clear();
}

#[cfg(test)]
mod line_buffer_cap_tests {
    use crate::network_guard::{self, Guard};
    use crate::oc_engine::{Config, Engine, Hooks};
    use std::sync::Arc;
    use std::time::Duration;

    #[test]
    fn unbounded_newline_free_output_is_bounded_and_still_redacts_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.path().to_path_buf(),
            boot: Some("test-boot".into()),
            grace: Duration::from_secs(120),
            pfctl: None,
        }));
        let hooks = Hooks {
            state: Box::new(|_, _| {}),
            terminal: Box::new(|_| {}),
            network_available: Box::new(|| true),
            physical_network: Box::new(|_| None),
            local_dns: Box::new(|_| vec![]),
            system_roots: Box::new(|| None),
            verify_bundled_code: Box::new(|_| false),
            stopped: Box::new(|| {}),
        };
        let engine = Engine::new(
            Config {
                no_routes: true,
                test_active: true,
                support_dir: dir.path().to_string_lossy().into_owned(),
                boot_session: "test-boot".into(),
                script_path: "/usr/bin/true".into(),
                ..Config::default()
            },
            hooks,
            guard,
        );
        let mut core = engine.shared.core.lock().unwrap();
        // Feed 200 KiB without any newline, including a secret right across the 64 KiB boundary.
        let mut chunk = vec![b'x'; 65_530];
        chunk.extend_from_slice(b"<password>TOPSECRET99</password>");
        chunk.extend(std::iter::repeat(b'y').take(140_000));
        engine.shared.consume(&mut core, true, &chunk, 1000, 1000);
        assert!(
            core.out_buffer.len() <= 64 * 1024,
            "out_buffer grew unbounded to {} bytes",
            core.out_buffer.len()
        );
        assert!(
            core.tail.iter().all(|l| !l.contains("TOPSECRET99")),
            "secret leaked across chunk boundary: {:?}",
            core.tail
        );
    }
}
