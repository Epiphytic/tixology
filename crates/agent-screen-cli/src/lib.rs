//! Local, audited screen capture for a supervisor-owned terminal. A screen
//! request carries a reader's signed authorization. Only the supervisor
//! chooses the terminal, redaction policy, and live authority inputs.

mod path;
mod wire;

use std::{
    fmt,
    io::Read,
    os::{
        fd::AsRawFd,
        unix::net::{UnixListener, UnixStream},
    },
    path::Path,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use tixology_agent_capture::{
    Access, AccessQuery, CaptureJournal, MAX_SCREEN_BYTES, MAX_SCREEN_LINES, ReadKind, ScreenFrame,
    ScreenPolicy,
};
use tixology_agent_terminal::{Observation, Session};
use tixology_workflow::{
    managed_authority::{
        Admission, AuthorityPolicy, Permission, RevocationSnapshot, SignedGrant, SignedRequest,
    },
    managed_events::Envelope,
};
use unicode_width::UnicodeWidthChar;

pub type Result<T> = std::result::Result<T, Error>;
const CONNECTION_LIMIT: Duration = Duration::from_secs(10);
const FRAMING_LIMIT: Duration = Duration::from_millis(500);
const MESSAGE_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Error {
    Invalid,
    Denied,
    Unsupported,
    Unavailable,
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Invalid => "invalid screen policy or request",
            Self::Denied => "screen access denied",
            Self::Unsupported => "screen capture is unsupported for native pipe sessions",
            Self::Unavailable => "screen capture is unavailable",
        })
    }
}

impl std::error::Error for Error {}

/// Pre-signed reader proof. The signed query binds the line count and the
/// host journal's next access sequence to its exact capture assignment.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenRequest {
    pub query: AccessQuery,
    pub envelope: Envelope,
    pub authorization: SignedRequest,
    pub grants: Vec<SignedGrant>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ScreenResponse {
    pub assignment: u64,
    pub access_sequence: u64,
    pub lines: Vec<String>,
    pub hidden: u32,
    pub truncated: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Reply {
    Screen(ScreenResponse),
    Error(Error),
}

/// The single screen endpoint for one enrolled terminal and capture journal.
pub struct ScreenHost {
    journal: CaptureJournal,
    terminal: Option<Session>,
    screen_policy: ScreenPolicy,
}

impl ScreenHost {
    /// Bind the terminal once during trusted supervisor enrollment. Use None
    /// for the native pipe backend, which has no interactive screen.
    pub fn new(
        journal: CaptureJournal,
        terminal: Option<Session>,
        screen_policy: ScreenPolicy,
    ) -> Self {
        Self {
            journal,
            terminal,
            screen_policy,
        }
    }

    pub fn journal(&self) -> &CaptureJournal {
        &self.journal
    }

    pub fn journal_mut(&mut self) -> &mut CaptureJournal {
        &mut self.journal
    }

    pub fn terminal_mut(&mut self) -> Option<&mut Session> {
        self.terminal.as_mut()
    }

    /// Bind a fresh socket in a supervisor-owned mode 0700 directory.
    pub fn bind(path: &Path) -> Result<UnixListener> {
        path::bind(path)
    }

    /// Serve one bounded request on a private connection. Run this on a
    /// dedicated serving thread rather than a supervisor lifecycle thread.
    /// The callback loads current authority after the request is framed.
    pub fn serve_one(
        &mut self,
        mut connection: UnixStream,
        authority: impl FnOnce() -> Option<(AuthorityPolicy, RevocationSnapshot)>,
    ) -> Result<()> {
        connection
            .set_nonblocking(true)
            .map_err(|_| Error::Unavailable)?;
        let start = Instant::now();
        let deadline = start + CONNECTION_LIMIT;
        let request = wire::read(&mut connection, start + FRAMING_LIMIT)?;
        let reply = match authority() {
            Some((policy, revocations)) => self.read_screen(request, policy, &revocations),
            None => Err(Error::Denied),
        };
        wire::write(
            &mut connection,
            &reply.map_or_else(Reply::Error, Reply::Screen),
            deadline,
        )
    }

    fn read_screen(
        &mut self,
        request: ScreenRequest,
        policy: AuthorityPolicy,
        revocations: &RevocationSnapshot,
    ) -> Result<ScreenResponse> {
        let query = request.query;
        let pin = self.journal.pin();
        let assignment = pin.assignment;
        let payload = query.payload(pin).map_err(|_| Error::Invalid)?;
        let mut unsupported = false;
        let mut truncated = false;
        let access = Access {
            policy,
            revocations,
            admission: Admission {
                permission: Permission::Screen,
                envelope: &request.envelope,
                request: &request.authorization,
                chain: &request.grants,
                payload: &payload,
            },
        };
        let ScreenFrame { lines, hidden } =
            self.journal
                .screen(query, access, now_ms()?, &self.screen_policy, || {
                    let Some(terminal) = &mut self.terminal else {
                        unsupported = true;
                        return Err(tixology_agent_capture::Error::Invalid);
                    };
                    let observation = terminal
                        .screen(query.limit)
                        .map_err(|_| tixology_agent_capture::Error::Invalid)?;
                    let (text, clipped) = clip(observation)?;
                    truncated = clipped;
                    Ok(text)
                })
                .map_err(|error| match error {
                    _ if unsupported => Error::Unsupported,
                    tixology_agent_capture::Error::Denied
                    | tixology_agent_capture::Error::Sequence => Error::Denied,
                    _ => Error::Unavailable,
                })?;
        let response = ScreenResponse {
            assignment,
            access_sequence: query.access_sequence,
            lines,
            hidden,
            truncated,
        };
        if !valid_frame(&response, query.limit) {
            return Err(Error::Unavailable);
        }
        Ok(response)
    }
}

/// Send a previously signed proof to the pinned local host.
pub fn read_screen(
    policy: &Path,
    lines: u32,
    proof: impl Read + AsRawFd,
) -> Result<ScreenResponse> {
    let start = Instant::now();
    let deadline = start + CONNECTION_LIMIT;
    let policy = path::load(policy)?;
    if !(1..=MAX_SCREEN_LINES).contains(&lines) {
        return Err(Error::Invalid);
    }
    let input = wire::read_proof(proof, start + FRAMING_LIMIT)?;
    let request: ScreenRequest = serde_json::from_slice(&input).map_err(|_| Error::Invalid)?;
    if request.query.limit != lines
        || request.query.kind != ReadKind::Screen
        || request.query.after != 0
    {
        return Err(Error::Invalid);
    }
    let identity = path::socket_identity(&policy.socket)?;
    let mut connection = wire::connect(&policy.socket, deadline)?;
    if path::socket_identity(&policy.socket)? != identity {
        return Err(Error::Unavailable);
    }
    wire::write(&mut connection, &request, deadline)?;
    match wire::read::<Reply>(&mut connection, deadline)? {
        Reply::Screen(response)
            if response.assignment == policy.assignment
                && response.access_sequence == request.query.access_sequence
                && valid_frame(&response, lines) =>
        {
            Ok(response)
        }
        Reply::Screen(_) => Err(Error::Unavailable),
        Reply::Error(error) => Err(error),
    }
}

fn valid_frame(response: &ScreenResponse, limit: u32) -> bool {
    response
        .lines
        .len()
        .saturating_add(response.hidden as usize)
        <= limit as usize
        && response.lines.iter().all(|line| {
            !line.is_empty()
                && line.len() <= 512
                && !line.chars().any(|char| {
                    char.is_control()
                        || char.width() == Some(0)
                        || matches!(
                            char,
                            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                                | '\u{2066}'..='\u{2069}'
                        )
                })
        })
}

fn clip(observation: Observation) -> tixology_agent_capture::Result<(String, bool)> {
    let mut raw = observation.bytes;
    let mut truncated = observation.truncated;
    if raw.len() > MAX_SCREEN_BYTES {
        let overflow = raw.len() - MAX_SCREEN_BYTES;
        // Retain only complete rows. A clipped prefix must never turn a
        // sensitive line into a coincidentally allowlisted suffix.
        let skip = raw[overflow - 1..]
            .iter()
            .position(|&byte| byte == b'\n')
            .map_or(raw.len(), |end| overflow + end);
        raw.drain(..skip);
        truncated = true;
    }
    let text = String::from_utf8(raw).map_err(|_| tixology_agent_capture::Error::Invalid)?;
    Ok((text, truncated))
}

fn now_ms() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Unavailable)?
        .as_millis()
        .try_into()
        .map_err(|_| Error::Unavailable)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unicode_formatting_from_screen_replies() {
        for unsafe_char in [
            '\u{200b}', '\u{200d}', '\u{202e}', '\u{2067}', '\u{feff}', '\u{061c}',
        ] {
            let frame = ScreenResponse {
                assignment: 1,
                access_sequence: 1,
                lines: vec![format!("visible{unsafe_char}word")],
                hidden: 0,
                truncated: false,
            };
            assert!(!valid_frame(&frame, 1));
        }
    }
}
