//! Cisco Secure Client on the same Mac: one VPN at a time (DESIGN.md §124).
//! Its packet filter blocks any other tunnel, so a session it still holds is
//! ended before AlwaysConnect connects. Nothing here logs in through it.

use crate::network_check::read_command;
use std::path::Path;
use std::time::Duration;

/// Current and older install locations of the client's command line.
const CLI_PATHS: [&str; 2] = ["/opt/cisco/secureclient/bin/vpn", "/opt/cisco/anyconnect/bin/vpn"];
const STATE_LIMIT: Duration = Duration::from_secs(8);
const DISCONNECT_LIMIT: Duration = Duration::from_secs(20);

/// Ends the client's own session when one is up. True when there was one.
/// Blocks for up to 28 s: call it off the main thread.
pub fn release_session() -> bool {
    release_session_of(&CLI_PATHS)
}

fn release_session_of(paths: &[&str]) -> bool {
    let Some(cli) = paths.iter().find(|path| Path::new(path).is_file()) else { return false };
    if !is_connected(&read_command(cli, &["state".into()], STATE_LIMIT).text) {
        return false;
    }
    let _ = read_command(cli, &["disconnect".into()], DISCONNECT_LIMIT);
    true
}

/// The client prints one ">> state: X" per step; the last one is current.
fn is_connected(output: &str) -> bool {
    output
        .split(['\n', '\r'])
        .filter_map(|line| line.split_once(">> state:"))
        .next_back()
        .is_some_and(|(_, state)| state.trim() == "Connected")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A stand-in client: answers `state` with `state`, notes every call.
    fn client(state: &str) -> (tempfile::TempDir, String, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let (cli, calls) = (dir.path().join("vpn"), dir.path().join("calls"));
        std::fs::write(
            &cli,
            format!(
                "#!/bin/sh\necho \"$1\" >> '{}'\nif [ \"$1\" = state ]; then printf '  >> state: Unknown\\n  >> state: {state}\\n\\rVPN> '; fi\n",
                calls.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700)).unwrap();
        (dir, cli.display().to_string(), calls)
    }

    #[test]
    fn a_session_the_client_still_holds_is_ended_before_connecting() {
        let (_dir, cli, calls) = client("Connected");
        assert!(release_session_of(&["/nonexistent/vpn", &cli]));
        assert_eq!(std::fs::read_to_string(calls).unwrap(), "state\ndisconnect\n");
    }

    #[test]
    fn an_idle_or_missing_client_is_left_alone() {
        let (_dir, cli, calls) = client("Disconnected");
        assert!(!release_session_of(&[&cli]));
        assert_eq!(std::fs::read_to_string(calls).unwrap(), "state\n");
        assert!(!release_session_of(&["/nonexistent/vpn"]));
    }

    #[test]
    fn only_the_last_state_counts() {
        assert!(is_connected(">> state: Disconnected\r\n>> state: Connected\r\n"));
        assert!(!is_connected(">> state: Connected\n>> state: Disconnecting\n"));
        assert!(!is_connected(""));
    }
}
