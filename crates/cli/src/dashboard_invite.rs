use std::io::{self, Write};

use clap::{Args, Subcommand, ValueEnum};
use serde::Deserialize;
use serde_json::{Value, json};
use tixology_identity::client::canonical_origin;
use zeroize::Zeroizing;

use crate::{CliError, Credentials, Method, Request, failure, http_exchange, input_error};

const UNVERIFIED: &str = "dashboard invitation response failed verification";
const UNKNOWN: &str = "dashboard invitation status could not be confirmed";

#[derive(Clone, Copy, ValueEnum)]
enum Delivery {
    Chat,
    Terminal,
}

#[derive(Args)]
pub(super) struct Issue {
    /// Canonical task or specification branch to grant read access to
    ///
    /// Branch read access includes child observations. Keep sensitive reports outside this branch.
    #[arg(long)]
    scope: String,
    /// Private chat message via inherited FD 3, or a direct interactive terminal
    #[arg(long)]
    delivery: Delivery,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Issue a single-use dashboard invitation
    Issue(Issue),
    /// Cancel an outstanding dashboard invitation
    Cancel {
        #[arg(long)]
        invitation_id: String,
    },
    /// Cancel an outstanding dashboard invitation and issue its replacement
    Reissue {
        #[arg(long)]
        invitation_id: String,
        #[command(flatten)]
        issue: Issue,
    },
}

impl Command {
    pub(super) fn can_report_error(&self) -> bool {
        #[cfg(unix)]
        {
            !(self
                .parts()
                .1
                .is_some_and(|issue| matches!(issue.delivery, Delivery::Chat))
                && socket_alias(3, libc::STDERR_FILENO))
        }
        #[cfg(not(unix))]
        {
            true
        }
    }

    pub(super) fn prepare(&self, debug: bool) -> Result<Option<Sink>, CliError> {
        if debug {
            return Err(input_error("--debug is unavailable for dashboard-invite"));
        }
        let (id, issue) = self.parts();
        if id.is_some_and(|id| !lower_hex(id, 32)) {
            return Err(input_error("invalid dashboard invitation ID"));
        }
        issue
            .map(|issue| {
                if !(issue.scope.starts_with("/task/") || issue.scope.starts_with("/spec/"))
                    || matches!(issue.scope.as_str(), "/task/" | "/spec/")
                    || tixology::validate_path(&issue.scope).is_err()
                {
                    return Err(input_error(
                        "expected a canonical task or specification branch",
                    ));
                }
                Sink::open(issue.delivery)
            })
            .transpose()
    }

    fn parts(&self) -> (Option<&str>, Option<&Issue>) {
        match self {
            Self::Issue(issue) => (None, Some(issue)),
            Self::Cancel { invitation_id } => (Some(invitation_id), None),
            Self::Reissue {
                invitation_id,
                issue,
            } => (Some(invitation_id), Some(issue)),
        }
    }

    pub(super) fn run(
        &self,
        delivery: Option<Sink>,
        origin: &str,
        project: &str,
        credentials: &Credentials,
    ) -> Result<(), CliError> {
        let (origin, _) = canonical_origin(origin).map_err(input_error)?;
        tixology::validate_id(project).map_err(input_error)?;
        self.execute(
            origin,
            project,
            |action, body| exchange(action, body, origin, project, credentials),
            |receipt| {
                writeln!(io::stdout().lock(), "{receipt}")
                    .map_err(|_| failure("dashboard invitation receipt could not be written"))
            },
            delivery,
        )
    }

    fn execute(
        &self,
        origin: &str,
        project: &str,
        mut request: impl FnMut(&str, Value) -> Result<Zeroizing<Vec<u8>>, CliError>,
        mut receipt: impl FnMut(Value) -> Result<(), CliError>,
        delivery: Option<Sink>,
    ) -> Result<(), CliError> {
        let (id, issue) = self.parts();
        if let Some(id) = id {
            if issue.is_some() {
                delivery
                    .as_ref()
                    .expect("issue delivery was prepared")
                    .check()?;
            }
            let response = request("cancel", json!({"invitation_id": id}))?;
            let confirmation: Cancelled = decode(&response)?;
            if !confirmation.target.matches(origin, project)
                || confirmation.invitation_id != id
                || !confirmation.cancelled
            {
                return Err(failure(UNVERIFIED));
            }
            if issue.is_none() {
                return receipt(json!({"invitation_id": id, "cancelled": true}));
            }
        }
        let issue = issue.expect("issue or reissue");
        let mut delivery = delivery.expect("issue delivery was prepared");
        delivery.check()?;
        let response = request("issue", json!({"scope": issue.scope}))?;
        let issued: Issued = decode(&response)?;
        if !issued.target.matches(origin, project)
            || issued.scope != issue.scope
            || !lower_hex(issued.invitation_id, 32)
            || Some(issued.invitation_id) == id
            || !lower_hex(issued.secret, 64)
            || issued.expires_at <= time::OffsetDateTime::now_utc().unix_timestamp()
        {
            return Err(failure(UNVERIFIED));
        }
        let expires_at = time::OffsetDateTime::from_unix_timestamp(issued.expires_at)
            .map_err(|_| failure(UNVERIFIED))?
            .format(&time::format_description::well_known::Rfc3339)
            .map_err(|_| failure(UNVERIFIED))?;
        let fragment = Zeroizing::new(
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("origin", origin)
                .append_pair("project", project)
                .append_pair("invitation_id", issued.invitation_id)
                .append_pair("secret", issued.secret)
                .finish(),
        );
        let message = Zeroizing::new(format!(
            "[Open the Tix dashboard invitation]({origin}/dashboard/#{})

Project `{project}` · Read access to `{}` and its descendants

This link is single-use and expires at `{expires_at}`. Keep it private.

Check the project and read scope in the dashboard. Share the displayed browser fingerprint with the issuer through a separate trusted channel. Request access after you verify the fingerprint together. The issuer must verify the scope and explicitly approve the paired browser.

If the link expires, is shared by mistake, or the browser changes, contact the issuer for a replacement. The issuer can cancel an unexpired pending invitation before issuing a new one.
",
            fragment.as_str(), issued.scope,
        ));
        let written = receipt(json!({
            "invitation_id": issued.invitation_id,
            "origin": origin,
            "project": project,
            "scope": issued.scope,
            "expires_at": issued.expires_at,
        }));
        delivery.deliver(&message)?;
        written
    }
}

#[derive(Deserialize)]
struct Target<'a> {
    version: u8,
    // The current route binds both fields through the signed URL. Verify any
    // explicit echoes too, including rejecting null and non-string values.
    #[serde(default, borrow, deserialize_with = "target_field")]
    origin: Option<&'a str>,
    #[serde(default, borrow, deserialize_with = "target_field")]
    project: Option<&'a str>,
}

fn target_field<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<&'de str>, D::Error> {
    <&str>::deserialize(deserializer).map(Some)
}

impl Target<'_> {
    fn matches(&self, origin: &str, project: &str) -> bool {
        self.version == 1
            && self.origin.is_none_or(|value| value == origin)
            && self.project.is_none_or(|value| value == project)
    }
}

#[derive(Deserialize)]
struct Cancelled<'a> {
    #[serde(flatten, borrow)]
    target: Target<'a>,
    invitation_id: &'a str,
    cancelled: bool,
}

#[derive(Deserialize)]
struct Issued<'a> {
    #[serde(flatten, borrow)]
    target: Target<'a>,
    invitation_id: &'a str,
    secret: &'a str,
    scope: &'a str,
    expires_at: i64,
}

fn decode<'a, T: Deserialize<'a>>(bytes: &'a [u8]) -> Result<T, CliError> {
    serde_json::from_slice(bytes).map_err(|_| failure(UNVERIFIED))
}

fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn exchange(
    action: &str,
    body: Value,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    let request = Request::new(
        Method::POST,
        format!("/dashboard/invitations/{action}"),
        Some(serde_json::to_vec(&body).map_err(|_| failure("invalid invitation request"))?),
    );
    let url = request
        .url(origin, project)
        .map_err(|_| input_error("invalid invitation target"))?;
    // Issue is not idempotent. Do not use the generic response or retry path.
    let mut response = http_exchange(&request, &url, credentials, None, false)
        .map_err(|_| crate::unknown_outcome(UNKNOWN))?;
    let expected = if action == "issue" { 201 } else { 200 };
    let status = response.status().as_u16();
    if status != expected {
        return Err(if status >= 500 || (200..400).contains(&status) {
            crate::unknown_outcome(UNKNOWN)
        } else {
            failure("dashboard invitation request was rejected")
        });
    }
    let mut bytes = Zeroizing::new(Vec::new());
    use std::io::Read as _;
    response
        .body_mut()
        .as_reader()
        .take(4097)
        .read_to_end(&mut bytes)
        .map_err(|_| crate::unknown_outcome(UNKNOWN))?;
    if bytes.len() > 4096 {
        return Err(failure(UNVERIFIED));
    }
    Ok(bytes)
}

#[cfg(unix)]
use std::{
    fs::File,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::UnixStream,
    },
    time::Duration,
};

pub(super) enum Sink {
    #[cfg(unix)]
    Chat(UnixStream),
    #[cfg(unix)]
    Terminal(File),
}

impl Sink {
    fn open(delivery: Delivery) -> Result<Self, CliError> {
        #[cfg(unix)]
        match delivery {
            Delivery::Chat => chat_sink().map(Self::Chat).map_err(|_| {
                input_error("chat delivery requires a private connected Unix stream socket on FD 3")
            }),
            Delivery::Terminal => terminal_sink().map(Self::Terminal).map_err(|_| {
                input_error("terminal delivery requires a direct interactive terminal")
            }),
        }
        #[cfg(not(unix))]
        {
            let _ = delivery;
            Err(input_error(
                "protected dashboard invitation delivery is unavailable",
            ))
        }
    }

    fn check(&self) -> Result<(), CliError> {
        #[cfg(unix)]
        match self {
            Self::Chat(socket) => writable_socket(socket)
                .map_err(|_| input_error("private chat socket is unavailable")),
            Self::Terminal(terminal) => interactive_terminal(terminal.as_raw_fd())
                .map_err(|_| input_error("direct interactive terminal is unavailable")),
        }
        #[cfg(not(unix))]
        Err(input_error(
            "protected dashboard invitation delivery is unavailable",
        ))
    }

    fn deliver(&mut self, message: &str) -> Result<(), CliError> {
        #[cfg(unix)]
        {
            let result = match self {
                Self::Chat(socket) => socket.write_all(message.as_bytes()),
                Self::Terminal(terminal) => interactive_terminal(terminal.as_raw_fd())
                    .and_then(|()| terminal.write_all(message.as_bytes())),
            };
            result.map_err(|_| failure("dashboard invitation delivery failed. Cancel it using the invitation ID before replacing it"))
        }
        #[cfg(not(unix))]
        {
            let _ = message;
            Err(failure(
                "protected dashboard invitation delivery is unavailable",
            ))
        }
    }
}

#[cfg(unix)]
fn duplicate(fd: RawFd) -> io::Result<OwnedFd> {
    let duplicated = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 4) };
    if duplicated < 0 {
        return Err(io::Error::last_os_error());
    }
    // F_DUPFD_CLOEXEC returned a newly owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

#[cfg(unix)]
fn stat(fd: RawFd) -> io::Result<libc::stat> {
    let mut result = std::mem::MaybeUninit::uninit();
    if unsafe { libc::fstat(fd, result.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { result.assume_init() })
}

#[cfg(unix)]
fn unavailable() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

#[cfg(unix)]
fn socket_alias(left: RawFd, right: RawFd) -> bool {
    match (stat(left), stat(right)) {
        (Ok(left), Ok(right)) => {
            left.st_mode & libc::S_IFMT == libc::S_IFSOCK
                && right.st_mode & libc::S_IFMT == libc::S_IFSOCK
                && (left.st_dev, left.st_ino) == (right.st_dev, right.st_ino)
        }
        _ => false,
    }
}

#[cfg(unix)]
fn chat_sink() -> io::Result<UnixStream> {
    const CHAT_FD: RawFd = 3;
    let socket = socket2::Socket::from(duplicate(CHAT_FD)?);
    if socket.r#type()? != socket2::Type::STREAM || !socket.peer_addr()?.is_unix() {
        return Err(unavailable());
    }
    if [libc::STDOUT_FILENO, libc::STDERR_FILENO]
        .iter()
        .any(|&fd| socket_alias(socket.as_raw_fd(), fd))
    {
        return Err(unavailable());
    }
    if unsafe { libc::fcntl(CHAT_FD, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let socket = UnixStream::from(OwnedFd::from(socket));
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    writable_socket(&socket)?;
    Ok(socket)
}

#[cfg(unix)]
fn writable_socket(socket: &UnixStream) -> io::Result<()> {
    let mut poll = libc::pollfd {
        fd: socket.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    if unsafe { libc::poll(&mut poll, 1, 0) } != 1 || poll.revents != libc::POLLOUT {
        return Err(unavailable());
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn terminal_sink() -> io::Result<File> {
    let terminal = File::from(duplicate(libc::STDOUT_FILENO)?);
    interactive_terminal(terminal.as_raw_fd())?;
    Ok(terminal)
}

#[cfg(unix)]
fn interactive_terminal(output: RawFd) -> io::Result<()> {
    let input = libc::STDIN_FILENO;
    if unsafe { libc::isatty(input) } != 1
        || unsafe { libc::isatty(output) } != 1
        || unsafe { libc::tcgetpgrp(output) } != unsafe { libc::getpgrp() }
        || stat(input)?.st_rdev != stat(output)?.st_rdev
    {
        return Err(unavailable());
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests;
