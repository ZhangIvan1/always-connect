//! The gateway's extra question after the password (§126), through the real
//! queue, child pipes and a scripted openconnect stand-in.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::sync::mpsc::Receiver;

/// The stand-in prints what openconnect's `--dump-http-traffic` shows for a
/// gateway that takes the password and then sends a challenge form, waits
/// for the answer on stdin like openconnect's prompt, and connects only for
/// 123456. `$root/mode` = `plain`: no challenge, a refused password instead.
const SCRIPT: &str = r#"#!/bin/sh
root=$(dirname "$0")
mode=$(cat "$root/mode" 2>/dev/null)
read -r password
printf '> <config-auth client="vpn" type="auth-reply"><auth><username>staff</username><password>%s</password></auth></config-auth>\n' "$password"
printf 'Got HTTP response: HTTP/1.1 200 OK\n'
if [ "$mode" = plain ]; then
    printf '< <?xml version="1.0" encoding="UTF-8"?>\n'
    printf '< <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">\n'
    printf '< <auth id="main">\n'
    printf '< <error id="15" param1="" param2="">Login failed.</error>\n'
    printf '< <input type="password" name="password" label="Password:"></input>\n'
    printf '< </auth>\n'
    printf '< </config-auth>\n'
    printf 'Login failed.\n' >&2
    printf 'Password:' >&2
    if read -r again; then touch "$root/read-more"; fi
    printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
    exit 1
fi
if [ "$mode" = oneline ]; then
    printf '< <?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-request" aggregate-auth-version="2"><auth id="challenge"><message id="2" param1="Open your authenticator app -&#x3E; enter the six-digit code." param2="">%%s</message><form><input type="password" name="answer" label="Response:"></input></form></auth></config-auth>\n'
else
    printf '< <?xml version="1.0" encoding="UTF-8"?>\n'
    printf '< <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">\n'
    printf '< <auth id="challenge">\n'
    printf '< <title>Login</title>\n'
    printf '< <message id="2" param1="Open your authenticator app -&#x3E; enter the six-digit code." param2="">%%s</message>\n'
    printf '< <form>\n'
    printf '< <input type="password" name="answer" label="Response:"></input>\n'
    printf '< </form>\n'
    printf '< </auth>\n'
    printf '< </config-auth>\n'
fi
printf 'Response:' >&2
if ! read -r answer; then
    printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
    exit 1
fi
printf '%s\n' "$answer" > "$root/answer"
if [ "$mode" = oneline ]; then
    printf '> <config-auth client="vpn" type="auth-reply"><auth><password>%s</password></auth></config-auth>\n' "$answer"
else
    printf '> <config-auth client="vpn" type="auth-reply"><auth><answer>%s</answer></auth></config-auth>\n' "$answer"
fi
printf 'Got HTTP response: HTTP/1.1 200 OK\n'
if [ "$answer" = 123456 ]; then
    printf '< <config-auth client="vpn" type="complete" aggregate-auth-version="2"></config-auth>\n'
    printf 'AC_HOOK connect tun=utun99 gateway=198.51.100.7\n'
    while [ ! -f "$root/finish" ]; do sleep 0.01; done
    exit 0
fi
printf '< <config-auth client="vpn" type="auth-request" aggregate-auth-version="2">\n'
printf '< <auth id="main">\n'
printf '< <error id="15" param1="" param2="">Login failed.</error>\n'
printf '< </auth>\n'
printf '< </config-auth>\n'
printf 'Login failed.\n' >&2
printf 'Password:' >&2
if read -r again; then touch "$root/read-more"; fi
printf '\nfgets (stdin): Inappropriate ioctl for device\n' >&2
exit 1
"#;

struct Fixture {
    engine: Engine,
    dir: PathBuf,
    details: Arc<Mutex<Vec<String>>>,
    terminal: Receiver<i32>,
    stopped: Receiver<()>,
}

fn wait_until(mut condition: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    true
}

impl Fixture {
    fn new(mode: &str, wait: Option<f64>) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!("ac-challenge-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        std::fs::create_dir(&dir).unwrap();
        let cli = dir.join("openconnect");
        std::fs::write(&cli, SCRIPT).unwrap();
        std::fs::write(dir.join("mode"), mode).unwrap();
        let pfctl = dir.join("pfctl");
        std::fs::write(&pfctl, "#!/bin/sh\ncat >/dev/null\necho 'Token : 123' >&2\n").unwrap();
        for file in [&cli, &pfctl] {
            std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let guard = Arc::new(Guard::new(network_guard::Settings {
            support_dir: dir.clone(),
            boot: Some("test".into()),
            grace: Duration::from_secs(120),
            pfctl: Some(pfctl.to_string_lossy().into()),
        }));
        guard.owner_attached();
        let details = Arc::new(Mutex::new(Vec::new()));
        let seen = details.clone();
        let (terminal_tx, terminal) = mpsc::channel();
        let terminal_tx = Mutex::new(terminal_tx);
        let (stopped_tx, stopped) = mpsc::channel();
        let stopped_tx = Mutex::new(stopped_tx);
        let config = Config {
            no_routes: true,
            test_active: true,
            test_openconnect: Some(cli.to_string_lossy().into()),
            script_path: "/usr/bin/true".into(),
            support_dir: dir.to_string_lossy().into(),
            cookie_store_path: dir.join("cookie.json").to_string_lossy().into(),
            physical_if: "en0".into(),
            drop_protection: true,
            password: "secret-password".into(),
            server: "https://vpn.example".into(),
            approval_quiet_secs: 30.0,
            approval_expiry_minimum: 20.0,
            test_challenge_wait: wait,
            ..Config::default()
        };
        let engine = Engine::new(
            config,
            Hooks {
                state: Box::new(move |_, detail| seen.lock().unwrap().push(detail.to_owned())),
                terminal: Box::new(move |reason| { let _ = terminal_tx.lock().unwrap().send(reason); }),
                physical_network: Box::new(|_| Some(("192.168.1.1".into(), "en0".into()))),
                network_available: Box::new(|| true),
                local_dns: Box::new(|_| vec![]),
                system_roots: Box::new(|| None),
                verify_bundled_code: Box::new(|_| false),
                stopped: Box::new(move || { let _ = stopped_tx.lock().unwrap().send(()); }),
            },
            guard,
        );
        Self { engine, dir, details, terminal, stopped }
    }

    fn question(&self) -> Option<String> {
        self.engine.info().challenge
    }

    fn saw(&self, detail: &str) -> bool {
        self.details.lock().unwrap().iter().any(|d| d == detail)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::write(self.dir.join("finish"), "");
        if !self.engine.shared.core.lock().unwrap().finished {
            self.engine.stop(false, true);
            let _ = self.stopped.recv_timeout(Duration::from_secs(5));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn the_gateways_question_waits_for_the_users_answer_and_connects() {
    let f = Fixture::new("challenge", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()), "the gateway's question reaches the service");
    let question = f.question().unwrap();
    assert_eq!(question, "Open your authenticator app -> enter the six-digit code.");
    assert!(f.saw(challenge::CHALLENGE_DETAIL), "the panel and the bubble hear about it");
    assert!(f.engine.shared.core.lock().unwrap().child_alive(), "openconnect waits, it does not exit on EOF");
    assert!(!f.engine.answer_challenge(" \n "), "an empty answer is refused");
    assert!(!f.engine.answer_challenge("12\n34"), "a second line is never sent");
    assert!(f.engine.answer_challenge(" 123456 "));
    assert!(!f.engine.answer_challenge("123456"), "one answer per question");
    assert!(wait_until(|| f.engine.shared.core.lock().unwrap().hook_fired), "the answer completes the login");
    assert_eq!(std::fs::read_to_string(f.dir.join("answer")).unwrap(), "123456\n");
    assert!(f.question().is_none());
    assert!(f.saw(challenge::CHALLENGE_ANSWERED));
    let core = f.engine.shared.core.lock().unwrap();
    assert!(core.tail.iter().any(|l| l.contains("<answer>***</answer>")), "the answer is masked in the log tail");
    assert!(core.tail.iter().all(|l| !l.contains("123456") && !l.contains("secret-password")));
    assert_eq!(core.attempts, 1);
    assert!(!core.challenge.open(), "no input stays open once connected");
}

#[test]
fn a_login_without_a_question_closes_stdin_and_stops_on_the_refusal() {
    // Anti-lockout (§30.9): a refused password re-prompts; the prompt must
    // read EOF at once and the engine must stop, as before §126.
    let f = Fixture::new("plain", None);
    f.engine.start();
    assert_eq!(f.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::AuthFailure as i32));
    assert!(!f.dir.join("read-more").exists(), "nothing more is ever written after the password");
    assert!(f.question().is_none() && !f.saw(challenge::CHALLENGE_DETAIL), "no input box for a plain login");
    let core = f.engine.shared.core.lock().unwrap();
    assert_eq!(core.last_error.as_deref(), Some("账号或密码被拒绝，请检查凭据"));
    assert_eq!(core.attempts, 1);
}

#[test]
fn a_refused_code_stops_without_another_login() {
    let f = Fixture::new("challenge", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()));
    assert!(f.engine.answer_challenge("000000"));
    assert_eq!(f.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::AuthFailure as i32));
    assert!(!f.dir.join("read-more").exists(), "the re-prompt after a refused code reads EOF");
    let core = f.engine.shared.core.lock().unwrap();
    assert_eq!(core.last_error.as_deref(), Some(LOGIN_CHALLENGE_REJECTED));
    assert_eq!(core.attempts, 1, "no automatic retry: the next code needs the user");
    assert!(core.info_challenge_cleared());
}

#[test]
fn an_unanswered_question_ends_the_login_after_the_wait() {
    let f = Fixture::new("challenge", Some(0.3));
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()));
    assert_eq!(f.terminal.recv_timeout(Duration::from_secs(5)).ok(), Some(Terminal::AuthFailure as i32));
    assert!(!f.dir.join("answer").exists());
    assert!(f.question().is_none());
    assert_eq!(f.engine.shared.core.lock().unwrap().last_error.as_deref(), Some(LOGIN_CHALLENGE_TIMEOUT));
    assert!(!f.engine.answer_challenge("123456"), "too late: nothing waits any more");
}

#[test]
fn a_manual_stop_retires_a_pending_question() {
    let f = Fixture::new("challenge", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()));
    f.engine.stop(false, true);
    assert!(f.stopped.recv_timeout(Duration::from_secs(5)).is_ok());
    assert!(f.question().is_none());
    assert!(!f.engine.answer_challenge("123456"));
    assert!(!f.dir.join("answer").exists());
}

#[test]
fn the_question_text_comes_from_the_form() {
    let msg = |xml| challenge::challenge_message(xml);
    assert_eq!(
        msg(r#"<message id="2" param1="Line one.&#x0A;Line two &#x3E; next &amp; last" param2="">%s</message>"#).as_deref(),
        Some("Line one.\nLine two > next & last")
    );
    assert_eq!(msg("<message>Enter the code from your token.</message>").as_deref(), Some("Enter the code from your token."));
    assert_eq!(msg(r#"<message id="2" param1="" param2="">%s</message>"#), None, "empty: the fallback text is used");
    assert_eq!(msg("<title>Login</title>"), None);
    assert_eq!(msg("<message>a &bogus; b &#9; c</message>").as_deref(), Some("a &bogus; b  c"), "unknown entities stay, controls go");
    let long = format!("<message>{}</message>", "x".repeat(2000));
    assert_eq!(msg(&long).map(|m| m.chars().count()), Some(600));
}

#[test]
fn single_line_challenge_xml_also_opens_and_connects() {
    let f = Fixture::new("oneline", None);
    f.engine.start();
    assert!(wait_until(|| f.question().is_some()), "single-line challenge XML reaches the service");
    assert_eq!(f.question().unwrap(), "Open your authenticator app -> enter the six-digit code.");
    assert!(f.engine.answer_challenge("123456"));
    assert!(wait_until(|| f.engine.shared.core.lock().unwrap().hook_fired));
    let core = f.engine.shared.core.lock().unwrap();
    assert!(core.tail.iter().all(|l| !l.contains("123456") && !l.contains("secret-password")));
    assert!(!core.challenge.open());
}

#[test]
fn parse_challenge_reply_requires_challenge_form_with_input() {
    let valid = r#"<config-auth><auth id="challenge"><error>Try again.</error><message>Enter OTP.</message><form><input type="password" name="answer"/></form></auth></config-auth>"#;
    assert_eq!(challenge::parse_challenge_reply(valid).as_deref(), Some("Try again.\nEnter OTP."));

    let no_input = r#"<config-auth><auth id="challenge"><message>Notice only.</message></auth></config-auth>"#;
    assert_eq!(challenge::parse_challenge_reply(no_input), None);

    let main_form = r#"<config-auth><auth id="main"><message>Login failed.</message><form><input type="password" name="password"/></form></auth></config-auth>"#;
    assert_eq!(challenge::parse_challenge_reply(main_form), None);
}

#[test]
fn the_answer_is_masked_like_the_password() {
    assert_eq!(redact("> <auth><answer>123456</answer></auth>"), "> <auth><answer>***</answer></auth>");
    assert_eq!(
        redact("<password>p</password><answer>1</answer><secondary_password>2</secondary_password>"),
        "<password>***</password><answer>***</answer><secondary_password>***</secondary_password>"
    );
    assert_eq!(
        crate::diagnostics::detail(&serde_json::json!(challenge::CHALLENGE_DETAIL)),
        challenge::CHALLENGE_DETAIL
    );
    assert_eq!(
        crate::diagnostics::detail(&serde_json::json!(LOGIN_CHALLENGE_REJECTED)),
        LOGIN_CHALLENGE_REJECTED
    );
    assert_eq!(
        crate::diagnostics::detail(&serde_json::json!(LOGIN_CHALLENGE_TIMEOUT)),
        LOGIN_CHALLENGE_TIMEOUT
    );
}

impl Core {
    fn info_challenge_cleared(&self) -> bool {
        self.challenge.pending.is_none() && !self.challenge.open()
    }
}
