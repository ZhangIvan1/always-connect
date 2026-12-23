//! The gateway's extra login question (DESIGN.md §126): after taking the
//! password, some gateways answer with a second form (`<auth id="challenge">`)
//! that asks for one more value, such as a one-time code. openconnect then
//! prompts on stdin. Only then does the App show an input box; a login that
//! needs no second answer never sees one.
//!
//! Anti-lockout stays as before (§30.9): stdin is kept open only while the
//! password is on its way. The first gateway reply to it that is not such a
//! form closes stdin, so a re-prompt (a rejected password) reads EOF and the
//! child exits at once. A pending question waits for the user at most
//! `CHALLENGE_WAIT_SECS`; the answer is written once and never stored.

use super::*;
use std::io::Write;
use std::process::ChildStdin;

/// The state detail while the gateway waits for the answer. The App asks
/// the service for the gateway's own wording; this fixed text is what the
/// logs and diagnostics see.
pub(crate) const CHALLENGE_DETAIL: &str = "网关要求输入验证码";
pub(super) const CHALLENGE_ANSWERED: &str = "challenge answered";
/// The form carried no readable message.
pub(super) const CHALLENGE_FALLBACK: &str = "网关要求再输入一项验证，例如动态口令或短信验证码。";
/// No password sent by then: nothing may still read stdin (a server
/// certificate or group prompt must end at once, as before).
const INPUT_GUARD_SECS: f64 = 30.0;
/// AlwaysConnect's own limit for a pending question; the gateway may expire
/// it earlier, then the answer is refused like a wrong one.
pub(super) const CHALLENGE_WAIT_SECS: f64 = 300.0;
const MAX_MESSAGE_CHARS: usize = 600;
const MAX_ANSWER_CHARS: usize = 64;
const MAX_REPLY_BYTES: usize = 16 * 1024;

#[derive(Default)]
pub(super) struct State {
    stdin: Option<ChildStdin>,
    /// Accumulated `< ` body lines of the current HTTP reply after the password.
    reply: String,
    /// The gateway's question, waiting for the user.
    pub(super) pending: Option<String>,
    /// An answer went to the gateway in this attempt.
    answered: bool,
    /// Nobody answered in time; stdin was closed for it.
    timed_out: bool,
}

impl State {
    pub(super) fn reset_reply(&mut self) {
        self.reply.clear();
    }
}

#[cfg(test)]
impl State {
    pub(super) fn open(&self) -> bool {
        self.stdin.is_some()
    }
}

/// Parse a completed `<config-auth>...</config-auth>` reply: returns the
/// prompt text if it contains an interactive `<auth id="challenge">` form,
/// or `None` for any other reply (normal completion, password re-prompt).
pub(super) fn parse_challenge_reply(xml: &str) -> Option<String> {
    let auth_start = xml.find("<auth")?;
    let auth_tail = &xml[auth_start..];
    let open_end = auth_tail.find('>')?;
    let open_tag = &auth_tail[..open_end];
    if !has_attribute(open_tag, "id", "challenge") {
        return None;
    }
    let body = auth_tail[open_end + 1..].split("</auth>").next().unwrap_or("");
    // Only open an input prompt when the gateway form actually asks for one.
    if !body.contains("<input") {
        return None;
    }
    let error = extract_tag_text(body, "error");
    let message = extract_tag_text(body, "message");
    let combined = match (error, message) {
        (Some(err), Some(msg)) if err != msg => format!("{err}\n{msg}"),
        (Some(err), _) => err,
        (None, Some(msg)) => msg,
        (None, None) => CHALLENGE_FALLBACK.to_string(),
    };
    let bounded: String = combined.chars().take(MAX_MESSAGE_CHARS).collect();
    let trimmed = bounded.trim();
    Some(if trimmed.is_empty() { CHALLENGE_FALLBACK.to_string() } else { trimmed.to_string() })
}

fn has_attribute(tag: &str, name: &str, expected: &str) -> bool {
    attribute(tag, name) == Some(expected)
}

fn extract_tag_text(xml: &str, name: &str) -> Option<String> {
    let open = format!("<{name}");
    let close = format!("</{name}>");
    let start = xml.find(&open)?;
    let rest = &xml[start..];
    // Reject prefix matches like `<messages` when searching for `<message`.
    let after = rest.as_bytes().get(open.len()).copied()?;
    if !(after == b'>' || after.is_ascii_whitespace()) {
        return None;
    }
    let end = rest.find(&close).map(|i| i + close.len()).unwrap_or(rest.len());
    tag_message(&rest[..end], name)
}

/// The user-facing text of a challenge form's `<message>` (or `<error>`)
/// element: the inner text, with Cisco's `%s` filled from `param1`, entities
/// decoded.
#[cfg(test)]
pub(super) fn challenge_message(xml: &str) -> Option<String> {
    tag_message(xml, "message")
}

fn tag_message(xml: &str, name: &str) -> Option<String> {
    let xml = xml.trim();
    let open = format!("<{name}");
    if !xml.starts_with(&open) {
        return None;
    }
    let open_end = xml.find('>')?;
    let tag = &xml[..open_end];
    let close = format!("</{name}>");
    let inner = xml[open_end + 1..].split(&close).next().unwrap_or("");
    let text = if inner.contains("%s") {
        inner.replacen("%s", attribute(tag, "param1").unwrap_or(""), 1)
    } else {
        inner.to_string()
    };
    let text: String = decode_entities(&text)
        .chars()
        .filter(|ch| *ch == '\n' || !ch.is_control())
        .take(MAX_MESSAGE_CHARS)
        .collect();
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn attribute<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    for quote in ['"', '\''] {
        let key = format!(" {name}={quote}");
        if let Some(i) = tag.find(&key) {
            let start = i + key.len();
            if let Some(end) = tag[start..].find(quote) {
                return Some(&tag[start..start + end]);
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

/// A one-line answer the gateway form can take.
fn usable_answer(code: &str) -> Option<&str> {
    let code = code.trim();
    let ok = !code.is_empty() && code.chars().count() <= MAX_ANSWER_CHARS && !code.chars().any(char::is_control);
    ok.then_some(code)
}

impl Shared {
    /// A password attempt keeps stdin until the gateway's reply shows
    /// whether a second answer is wanted.
    pub(super) fn begin_login_input(self: &Arc<Self>, c: &mut Core, stdin: ChildStdin) {
        c.challenge = State { stdin: Some(stdin), ..State::default() };
        self.timer(c, Timer::Challenge, INPUT_GUARD_SECS);
    }

    /// No more input for this child: a later prompt reads EOF.
    pub(super) fn close_login_input(&self, c: &mut Core) {
        c.challenge.stdin = None;
        c.challenge.reply.clear();
        c.challenge.pending = None;
        Self::cancel(c, Timer::Challenge);
    }

    /// `< ` lines of `--dump-http-traffic` (the gateway's replies), after
    /// the password went out. Works for both multi-line and single-line XML.
    pub(super) fn observe_auth_reply(self: &Arc<Self>, c: &mut Core, line: &str) {
        let Some(xml) = line.strip_prefix("< ") else { return };
        if c.challenge.stdin.is_none() || !c.credential_sent_in_attempt {
            return;
        }
        if !c.challenge.reply.is_empty() {
            c.challenge.reply.push('\n');
        }
        c.challenge.reply.push_str(xml.trim());
        if let Some(end) = c.challenge.reply.find("</config-auth>") {
            let doc = c.challenge.reply[..end + "</config-auth>".len()].to_string();
            c.challenge.reply.clear();
            match parse_challenge_reply(&doc) {
                Some(message) => self.challenge_asked(c, message),
                None => self.close_login_input(c),
            }
        } else if c.challenge.reply.len() >= MAX_REPLY_BYTES {
            // An oversized non-XML reply cannot be a Cisco challenge form.
            self.close_login_input(c);
        }
    }

    fn challenge_asked(self: &Arc<Self>, c: &mut Core, message: String) {
        if c.driver.state == SessionStatus::AwaitingApproval {
            Self::cancel(c, Timer::ApprovalTimeout);
            c.driver.on_approval_timeout();
        }
        c.challenge.pending = Some(message);
        network_guard::log("[engine] the gateway asked for one more answer after the password");
        self.report(c, CHALLENGE_DETAIL);
        let wait = c.challenge_wait_secs();
        self.timer(c, Timer::Challenge, wait);
    }

    /// The user's answer, written once to the waiting openconnect. False
    /// when nothing waits for one or the answer cannot be sent.
    pub(super) fn answer_challenge(&self, c: &mut Core, code: &str) -> bool {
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
        c.challenge.answered = true;
        c.challenge.reply.clear();
        Self::cancel(c, Timer::Challenge);
        network_guard::log("[engine] the answer went to the gateway");
        self.report(c, CHALLENGE_ANSWERED);
        true
    }

    pub(super) fn challenge_timer(&self, c: &mut Core) {
        if c.challenge.pending.is_some() {
            c.challenge.timed_out = true;
            network_guard::log("[engine] nobody answered the gateway's question in time");
            self.close_login_input(c);
        } else if !c.credential_sent_in_attempt {
            self.close_login_input(c);
        }
    }

    /// The child is gone: retire the input and say whether the question
    /// decided the outcome (never retried: anti-lockout).
    pub(super) fn challenge_exit(&self, c: &mut Core) -> Option<&'static str> {
        let state = std::mem::take(&mut c.challenge);
        Self::cancel(c, Timer::Challenge);
        if state.timed_out {
            Some(LOGIN_CHALLENGE_TIMEOUT)
        } else if state.answered && !c.hook_fired && (c.saw_login_failed || c.saw_stdin_eof) {
            Some(LOGIN_CHALLENGE_REJECTED)
        } else {
            None
        }
    }
}

impl Core {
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
