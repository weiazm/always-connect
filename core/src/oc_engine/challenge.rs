//! The gateway's extra login questions (DESIGN.md §126): a one-time code, a
//! text-message code, whatever it wants besides the user name and password.
//! It may ask in the password's own form or in a second one after it, under
//! any form id and field name. openconnect says so in one way only: it stops
//! at a prompt on stdin. A prompt that a form explains goes to the user in the
//! gateway's words; a login that never prompts never shows an input box.
//!
//! Anti-lockout stays as before (§30.9): the login password is given once. A
//! form that asks for it again is a refusal and must read EOF, so that the
//! child exits instead of waiting or sending anything twice. So must a prompt
//! no form explains. Every state that could wait on stdin has a limit,
//! whatever the reply looks like. A question waits for the user at most
//! `CHALLENGE_WAIT_SECS`; an answer is written once and never stored.

use super::*;
use std::collections::VecDeque;
use std::io::Write;
use std::process::ChildStdin;

/// The state detail while the gateway waits for the answer. The App asks
/// the service for the gateway's own wording; this fixed text is what the
/// logs and diagnostics see.
pub(crate) const CHALLENGE_DETAIL: &str = "网关要求输入验证码";
pub(super) const CHALLENGE_ANSWERED: &str = "challenge answered";
/// The form carried no readable message.
pub(super) const CHALLENGE_FALLBACK: &str = "网关要求再输入一项验证，例如动态口令或短信验证码。";
/// Until the gateway says anything at all: connecting can be slow, and
/// openconnect has nothing to ask yet.
const CONNECT_SECS: f64 = 120.0;
/// Between the gateway's first form and the password going out.
const FORM_SECS: f64 = 30.0;
/// From the first line of the gateway's reply to the end of its form, and
/// from the user's answer to openconnect sending it.
const REPLY_SECS: f64 = 10.0;
/// openconnect prompts on stderr, the form is on stdout: how long a prompt
/// may stand before it counts as one that no form explains.
const PROMPT_SECS: f64 = 3.0;
/// AlwaysConnect's own limit for a pending question; the gateway may expire
/// it earlier, then the answer is refused like a wrong one.
pub(super) const CHALLENGE_WAIT_SECS: f64 = 300.0;
const MAX_MESSAGE_CHARS: usize = 600;
const MAX_ANSWER_CHARS: usize = 64;
const MAX_REPLY_BYTES: usize = 16 * 1024;

#[derive(Default)]
pub(super) struct State {
    pub(super) stdin: Option<ChildStdin>,
    /// Accumulated `< ` body lines of the current HTTP reply.
    reply: String,
    /// The password inputs the login password goes into: the first one of a
    /// form before it is out. The same input asked for again is a refusal.
    login: Vec<Input>,
    /// What openconnect will prompt for next, in its order.
    ahead: VecDeque<String>,
    /// Fields the answers go into, to know the request that carries them.
    answer_fields: Vec<String>,
    /// The form has a menu of login groups; openconnect asks for one only
    /// when the account names none.
    group_menu: bool,
    /// The timer runs for a prompt no form has explained yet.
    prompt_check: bool,
    /// The gateway's question, waiting for the user.
    pub(super) pending: Option<String>,
    /// An answer went to openconnect in this attempt.
    answered: bool,
    /// One went out together with the password: a refusal can mean either.
    with_password: bool,
    /// Nobody answered in time; stdin was closed for it.
    timed_out: bool,
    /// Sleep-inclusive deadline for the active Challenge timer (§136.1).
    pub(super) deadline_ms: Option<u64>,
}

/// An input of a form that openconnect fills in or prompts for.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Input {
    secret: bool,
    name: String,
    label: String,
}

impl Input {
    /// openconnect fills these in from `--user`.
    fn is_username(&self) -> bool {
        !self.secret && self.name.starts_with("user")
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum Form {
    /// Nothing to type, or only what openconnect already has.
    Plain,
    /// It wants the login password (again), where it must not go.
    Password,
    /// No answer of the user's gets past this one; the login stops with this.
    Unsupported(&'static str),
    /// The questions, in the order openconnect asks them.
    Questions(Vec<String>),
}

#[cfg(test)]
impl State {
    pub(super) fn open(&self) -> bool {
        self.stdin.is_some()
    }
}

/// Where the gateway's form ends in what has arrived so far. Not every
/// gateway wraps it in `<config-auth>`; openconnect takes a bare `<auth>`.
fn reply_end(xml: &str) -> Option<usize> {
    let close = if xml.contains("<config-auth") { "</config-auth>" } else { "</auth>" };
    xml.find(close).map(|at| at + close.len())
}

/// The first `<name ...>` in `xml`: its open tag without the `>`, and what
/// follows. `<messages>` is no `<message>`; a `>` inside quotes is text.
fn element<'a>(xml: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    let open = format!("<{name}");
    let mut from = 0;
    while let Some(i) = xml[from..].find(&open) {
        let start = from + i;
        let rest = &xml[start..];
        let after = rest.as_bytes().get(open.len()).copied()?;
        if matches!(after, b'>' | b'/') || after.is_ascii_whitespace() {
            let mut quote = None;
            let end = rest.bytes().position(|byte| match quote {
                Some(open) => { if byte == open { quote = None; } false }
                None => { if matches!(byte, b'"' | b'\'') { quote = Some(byte); } byte == b'>' }
            })?;
            return Some((&rest[..end], &rest[end + 1..]));
        }
        from = start + open.len();
    }
    None
}

/// The `<auth>` form of a reply: its open tag and its content.
fn auth_form(xml: &str) -> Option<(&str, &str)> {
    let (tag, rest) = element(xml, "auth")?;
    Some((tag, rest.split("</auth>").next().unwrap_or("")))
}

fn inputs(form: &str) -> Vec<Input> {
    let mut found = Vec::new();
    let mut rest = form;
    while let Some((tag, after)) = element(rest, "input") {
        let kind = attribute(tag, "type").unwrap_or("text");
        if matches!(kind, "text" | "password") {
            let text = |name| attribute(tag, name).map(|value| decode_entities(value).trim().to_string()).unwrap_or_default();
            found.push(Input { secret: kind == "password", name: text("name"), label: text("label") });
        }
        rest = after;
    }
    found
}

/// What a login form means for the user. `login`: the password inputs seen so
/// far; before the password is out (`sent`) this form's first one joins them,
/// because openconnect puts the password there whatever its name.
pub(super) fn read_form(xml: &str, sent: bool, login: &mut Vec<Input>) -> Form {
    let Some((tag, form)) = auth_form(xml) else { return Form::Plain };
    if ["sso-v2-login", "sso-login"].iter().any(|name| element(form, name).is_some()) {
        return Form::Unsupported(LOGIN_SSO);
    }
    if tag_text(form, "error")
        .is_some_and(|err| err.to_ascii_lowercase().contains("certificate validation failure"))
    {
        return Form::Unsupported(LOGIN_CLIENT_CERT_FAILED);
    }
    let challenge = attribute(tag, "id") == Some("challenge");
    let mut inputs = inputs(form);
    if inputs.iter().any(|input| input.secret && input.name == "new_password") {
        return Form::Unsupported(LOGIN_NEW_PASSWORD);
    }
    if !sent || challenge {
        inputs.retain(|input| !input.is_username());
    }
    if !sent {
        if let Some(first) = inputs.iter().position(|input| input.secret) {
            let password = inputs.remove(first);
            if !login.contains(&password) {
                login.push(password);
            }
        }
        // Another field for the password: it went into the wrong one.
        if inputs.iter().any(|input| input.secret && input.name == "password") {
            return Form::Password;
        }
    } else if !challenge && inputs.iter().any(|input| input.is_username() || login.contains(input)
            || (login.is_empty() && input.name == "password")) {
        return Form::Password;
    }
    if inputs.is_empty() {
        return Form::Plain;
    }
    let text = form_text(form);
    // A lone field after the password needs no name: the text explains it.
    let named = !sent || inputs.len() > 1;
    Form::Questions(inputs.iter().map(|input| {
        let label = input.label.trim_end_matches([':', '：']).trim();
        match &text {
            Some(text) if named && !label.is_empty() => bounded(&format!("{text}\n{label}")),
            Some(text) => text.clone(),
            None if label.is_empty() => CHALLENGE_FALLBACK.to_string(),
            None => bounded(label),
        }
    }).collect())
}

/// What a form tells the user: its error and its message.
fn form_text(form: &str) -> Option<String> {
    let text = match (tag_text(form, "error"), tag_text(form, "message")) {
        (Some(error), Some(message)) if error != message => format!("{error}\n{message}"),
        (error, message) => error.or(message)?,
    };
    Some(bounded(&text))
}

fn bounded(text: &str) -> String {
    text.chars().take(MAX_MESSAGE_CHARS).collect::<String>().trim().to_string()
}

/// The user-facing text of a `<message>` or `<error>` element: the inner
/// text, with Cisco's `%s` filled from `param1`, entities decoded.
pub(super) fn tag_text(xml: &str, name: &str) -> Option<String> {
    let (tag, rest) = element(xml, name)?;
    if tag.ends_with('/') {
        return None;
    }
    let inner = rest.split(&format!("</{name}>")).next().unwrap_or("").trim();
    if let Some(text) = inner.strip_prefix("<![CDATA[").and_then(|text| text.strip_suffix("]]>")) {
        return visible(text);
    }
    if inner.contains("%s") {
        plain(&inner.replacen("%s", attribute(tag, "param1").unwrap_or(""), 1))
    } else {
        plain(inner)
    }
}

fn plain(text: &str) -> Option<String> {
    visible(&decode_entities(text))
}

/// Control characters dropped, bounded; `None` when empty.
fn visible(text: &str) -> Option<String> {
    let text: String = text.chars().filter(|ch| *ch == '\n' || !ch.is_control()).collect();
    let text = bounded(&text);
    (!text.is_empty()).then_some(text)
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    for quote in ['"', '\''] {
        let key = format!("{name}={quote}");
        for (i, _) in tag.match_indices(&key) {
            if tag[..i].ends_with(|ch: char| ch.is_ascii_whitespace()) {
                let value = &tag[i + key.len()..];
                return value.find(quote).map(|end| &value[..end]);
            }
        }
    }
    None
}

fn decode_entities(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';').filter(|end| *end <= 10) else {
            out.push('&');
            rest = &rest[1..];
            continue;
        };
        let entity = &rest[1..end];
        let decoded = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .map(|hex| u32::from_str_radix(hex, 16))
                .or_else(|| entity.strip_prefix('#').map(str::parse::<u32>))
                .and_then(Result::ok)
                .and_then(char::from_u32),
        };
        match decoded {
            Some(ch) => {
                out.push(ch);
                rest = &rest[end + 1..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// The fields of a login request, as (name, where its value is). openconnect
/// names them after the form's inputs, except `answer`, which it sends as
/// `password`.
fn sent_fields(line: &str) -> Vec<(&str, std::ops::Range<usize>)> {
    let mut fields = Vec::new();
    let Some(start) = line.find("<auth>") else { return fields };
    let end = line.rfind("</auth>").unwrap_or(line.len());
    if end < start + "<auth>".len() {
        return fields;
    }
    let mut at = start + "<auth>".len();
    while let Some(open) = line.get(at..end).and_then(|rest| rest.find('<')).map(|i| at + i) {
        let Some(close) = line[open..end].find('>').map(|i| open + i) else { break };
        let inner = &line[open + 1..close];
        let value = close + 1;
        if inner.is_empty() || inner.starts_with('/') || inner.ends_with('/') {
            at = value;
            continue;
        }
        let name = inner.split_whitespace().next().unwrap_or("");
        if name.is_empty() {
            at = value;
            continue;
        }
        if let Some(stop) = line[value..end].find(&format!("</{name}>")).map(|i| value + i) {
            fields.push((name, value..stop));
            at = stop + name.len() + "</>".len();
        } else {
            // Unclosed field inside an outgoing <auth> block: mask through end of block.
            fields.push((name, value..end));
            break;
        }
    }
    fields
}

/// A login request with every value but the user name masked: a code can
/// travel in a field of any name, case, or attribute set (review-a #4).
#[cfg(test)]
pub(super) fn mask_request(line: &str) -> String {
    let mut in_auth = false;
    let mut in_secret_tag = None;
    redact::scan_and_mask_xml(line, &mut in_auth, &mut in_secret_tag)
}

/// A one-line answer the gateway form can take.
fn usable_answer(code: &str) -> Option<&str> {
    let code = code.trim();
    let ok = !code.is_empty() && code.chars().count() <= MAX_ANSWER_CHARS && !code.chars().any(char::is_control);
    ok.then_some(code)
}

impl Shared {
    fn arm_challenge_timer(self: &Arc<Self>, c: &mut Core, secs: f64) {
        c.challenge.deadline_ms = Some(self.now_ms().saturating_add(secs_to_ms(secs)));
        self.timer(c, Timer::Challenge, secs);
    }

    /// A password attempt keeps stdin until the gateway's reply shows
    /// whether a second answer is wanted.
    pub(super) fn begin_login_input(self: &Arc<Self>, c: &mut Core, stdin: ChildStdin) {
        c.challenge = State { stdin: Some(stdin), ..State::default() };
        let limit = c.input_limit(CONNECT_SECS);
        self.arm_challenge_timer(c, limit);
    }

    /// No more input for this child: a later prompt reads EOF.
    pub(super) fn close_login_input(&self, c: &mut Core) {
        c.challenge.stdin = None;
        c.challenge.reply.clear();
        c.challenge.ahead.clear();
        c.challenge.pending = None;
        c.challenge.deadline_ms = None;
        self.cancel(c, Timer::Challenge);
    }

    /// The password, or an answer, is on its way. The gateway may hold its
    /// reply for the phone, so nothing limits the wait for it here.
    pub(super) fn login_input_sent(&self, c: &mut Core) {
        c.challenge.ahead.clear();
        c.challenge.prompt_check = false;
        c.challenge.deadline_ms = None;
        self.cancel(c, Timer::Challenge);
    }

    /// A reply begins (`Got HTTP response:`).
    pub(super) fn gateway_reply_began(self: &Arc<Self>, c: &mut Core) {
        if c.challenge.stdin.is_none() {
            return;
        }
        c.challenge.reply.clear();
        c.challenge.ahead.clear();
        c.challenge.prompt_check = false;
        if c.challenge.pending.take().is_some() {
            // openconnect went on without the answer; nothing waits for it.
            self.report(c, "approval answered");
        }
        let limit = c.input_limit(if c.credential_sent_in_attempt { REPLY_SECS } else { FORM_SECS });
        self.arm_challenge_timer(c, limit);
    }

    /// `< ` lines of `--dump-http-traffic` (the gateway's replies). Works
    /// for both multi-line and single-line XML.
    pub(super) fn observe_auth_reply(self: &Arc<Self>, c: &mut Core, line: &str) {
        let Some(xml) = line.strip_prefix("< ") else { return };
        if c.challenge.stdin.is_none() {
            return;
        }
        if !c.challenge.reply.is_empty() {
            c.challenge.reply.push('\n');
        }
        c.challenge.reply.push_str(xml.trim());
        let sent = c.credential_sent_in_attempt;
        if let Some(end) = reply_end(&c.challenge.reply) {
            let doc = std::mem::take(&mut c.challenge.reply);
            c.challenge.group_menu = !sent && element(&doc[..end], "select")
                .is_some_and(|(tag, _)| attribute(tag, "name") == Some("group_list"));
            match read_form(&doc[..end], sent, &mut c.challenge.login) {
                Form::Questions(questions) => {
                    c.challenge.answer_fields = auth_form(&doc[..end])
                        .map(|(_, form)| inputs(form).into_iter().map(|input| input.name).collect()).unwrap_or_default();
                    c.challenge.ahead = questions.into();
                    self.observe_prompt(c);
                }
                Form::Password => {
                    if sent {
                        c.saw_password_reprompt = true;
                        self.timer(c, Timer::ForceKill, 3.0);
                    }
                    self.close_login_input(c);
                }
                Form::Unsupported(why) => {
                    c.auth_error = Some(why);
                    self.close_login_input(c);
                    // Before openconnect turns to a browser and waits for it.
                    self.timer(c, Timer::ForceKill, 0.0);
                }
                // Signed in. Before that the next form may still have more.
                Form::Plain if sent => self.close_login_input(c),
                // The prompt for the login group can be read before its form,
                // the two come through different pipes (§181.1). Its "[a|b]:"
                // tells it from half a line.
                Form::Plain if c.challenge.group_menu && c.err_buffer.ends_with(b"]:") => self.observe_prompt(c),
                Form::Plain => {}
            }
        } else if c.challenge.reply.len() >= MAX_REPLY_BYTES {
            // Too long for a login form.
            if sent { self.close_login_input(c) } else { c.challenge.reply.clear() }
        }
    }

    /// Text left standing on stderr without a line end is openconnect asking
    /// for input. One a form explains is the user's to answer; any other must
    /// read EOF.
    pub(super) fn observe_prompt(self: &Arc<Self>, c: &mut Core) {
        if c.challenge.stdin.is_none() || c.challenge.pending.is_some() || c.err_buffer.is_empty() {
            return;
        }
        if let Some(question) = c.challenge.ahead.pop_front() {
            c.challenge.with_password |= !c.credential_sent_in_attempt;
            self.challenge_asked(c, question);
        } else if c.challenge.group_menu {
            c.auth_error = Some(LOGIN_NEED_GROUP);
            self.close_login_input(c);
        } else if !c.challenge.prompt_check {
            c.challenge.prompt_check = true;
            let limit = c.input_limit(PROMPT_SECS);
            self.arm_challenge_timer(c, limit);
        }
    }

    /// Whether a line of the client's is the request with the password or
    /// with an answer in it.
    pub(super) fn carries_login_input(c: &Core, line: &str) -> bool {
        line.starts_with("> ") && sent_fields(line).iter().any(|(name, _)| {
            ["password", "secondary_password"].contains(name)
                || c.challenge.login.iter().any(|input| input.name == *name)
                || (*name != "username" && c.challenge.answered && c.challenge.answer_fields.iter().any(|field| field == name))
        })
    }

    fn challenge_asked(self: &Arc<Self>, c: &mut Core, question: String) {
        if c.driver.state == SessionStatus::AwaitingApproval {
            self.cancel(c, Timer::ApprovalTimeout);
            c.driver.on_approval_timeout();
        }
        c.challenge.prompt_check = false;
        c.challenge.pending = Some(question);
        network_guard::log("[engine] the gateway asked for a verification code");
        self.report(c, CHALLENGE_DETAIL);
        let wait = c.challenge_wait_secs();
        self.arm_challenge_timer(c, wait);
    }

    /// The user's answer, written once to the waiting openconnect. False
    /// when nothing waits for one or the answer cannot be sent.
    pub(super) fn answer_challenge(self: &Arc<Self>, c: &mut Core, code: &str) -> bool {
        if c.challenge.pending.is_none() || c.stop_requested || !c.child_alive() {
            return false;
        }
        let Some(code) = usable_answer(code) else { return false };
        let Some(stdin) = c.challenge.stdin.as_mut() else { return false };
        let mut line = format!("{code}\n");
        let written = stdin.write_all(line.as_bytes()).and_then(|()| stdin.flush()).is_ok();
        unsafe {
            for b in line.as_bytes_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        if !written {
            self.close_login_input(c);
            return false;
        }
        c.challenge.pending = None;
        c.challenge.prompt_check = false;
        c.challenge.answered = true;
        // The prompt it answers has no line end; the next one is new.
        c.err_buffer.clear();
        network_guard::log("[engine] the answer went to openconnect");
        self.report(c, CHALLENGE_ANSWERED);
        // openconnect sends it, or prompts for the form's next input.
        let limit = c.input_limit(REPLY_SECS);
        self.arm_challenge_timer(c, limit);
        true
    }

    pub(super) fn challenge_timer(self: &Arc<Self>, c: &mut Core) {
        if std::mem::take(&mut c.challenge.prompt_check) && c.err_buffer.is_empty() {
            // Half a line that has its end now, not a prompt.
            let limit = c.input_limit(FORM_SECS);
            self.arm_challenge_timer(c, limit);
            return;
        }
        if c.challenge.pending.is_some() {
            c.challenge.timed_out = true;
            network_guard::log("[engine] nobody answered the gateway's question in time");
        }
        self.close_login_input(c);
    }

    /// The child is gone: retire the input and say whether the question
    /// decided the outcome (never retried: anti-lockout).
    pub(super) fn challenge_exit(&self, c: &mut Core) -> Option<&'static str> {
        let state = std::mem::take(&mut c.challenge);
        self.cancel(c, Timer::Challenge);
        if c.auth_error.is_some() {
            None // Something else ended it, and says so.
        } else if state.timed_out {
            Some(LOGIN_CHALLENGE_TIMEOUT)
        } else if state.answered && c.credential_sent_in_attempt && !c.hook_fired
            && (c.saw_login_failed || c.saw_password_reprompt || c.saw_stdin_eof) {
            Some(if state.with_password { LOGIN_PASSWORD_OR_CODE_REJECTED } else { LOGIN_CHALLENGE_REJECTED })
        } else {
            None
        }
    }
}

impl Core {
    /// The user answered in this attempt: a slow reply is the gateway
    /// checking the code, not a request on the phone.
    pub(super) fn code_answered(&self) -> bool {
        self.challenge.answered
    }

    fn input_limit(&self, secs: f64) -> f64 {
        #[cfg(test)]
        if let Some(limit) = self.config.test_input_limit {
            return limit;
        }
        secs
    }

    fn challenge_wait_secs(&self) -> f64 {
        #[cfg(test)]
        if let Some(wait) = self.config.test_challenge_wait {
            return wait;
        }
        CHALLENGE_WAIT_SECS
    }
}

#[cfg(test)]
#[path = "challenge_tests.rs"]
mod tests;
