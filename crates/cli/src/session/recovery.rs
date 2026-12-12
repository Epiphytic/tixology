use crate::execution_trace::recovery_event;
use std::{
    fs, io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::Path,
    time::{Duration, Instant},
};

const INITIAL_BACKOFF: Duration = Duration::from_millis(50);
const MAX_BACKOFF: Duration = Duration::from_secs(1);

#[derive(Clone, Copy)]
pub(crate) struct Deadline {
    started: Instant,
    end: Instant,
}

impl Deadline {
    pub(crate) fn new() -> Self {
        let started = Instant::now();
        Self {
            started,
            end: crate::recovery_budget::deadline(started),
        }
    }

    pub(crate) fn end(self) -> Instant {
        self.end
    }

    pub(crate) fn attempt(self, operation: &'static str) -> Recovery {
        Recovery {
            started: self.started,
            deadline: self.end(),
            operation,
            backoff: INITIAL_BACKOFF,
            last_reason: None,
        }
    }
}

pub(crate) struct Recovery {
    started: Instant,
    deadline: Instant,
    operation: &'static str,
    backoff: Duration,
    last_reason: Option<&'static str>,
}

impl Recovery {
    pub(crate) fn event(&self, reason: &'static str, outcome: &'static str) {
        recovery_event(self.operation, reason, self.started.elapsed(), outcome);
    }

    pub(crate) fn remaining(&self) -> Option<Duration> {
        // Disabling retries leaves the first connect/request available.
        if self.last_reason.is_none() && crate::recovery_budget::duration().is_zero() {
            return Some(Duration::from_secs(15));
        }
        let duration = self.deadline.saturating_duration_since(Instant::now());
        if duration.is_zero() {
            self.event(self.last_reason.unwrap_or("deadline"), "exhausted");
            return None;
        }
        Some(duration)
    }

    pub(crate) fn retry(&mut self, reason: &'static str) {
        self.retry_after(reason, Duration::ZERO);
    }

    pub(crate) fn retry_after(&mut self, reason: &'static str, after: Duration) {
        self.last_reason = Some(reason);
        let delay = self.backoff.max(after);
        self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
        self.wait(reason, delay);
    }

    fn wait(&self, reason: &'static str, delay: Duration) {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        if delay < remaining {
            self.event(reason, "retrying");
        }
        std::thread::sleep(
            self.deadline
                .saturating_duration_since(Instant::now())
                .min(delay),
        );
    }

    pub(crate) fn recovered(&self) {
        if let Some(reason) = self.last_reason {
            self.event(reason, "recovered");
        }
    }
}

pub(super) fn acquire<T>(
    recovery: &mut Recovery,
    mut connect: impl FnMut() -> io::Result<T>,
) -> io::Result<T> {
    while recovery.remaining().is_some() {
        match connect() {
            Ok(stream) => return Ok(stream),
            Err(error) => match error.kind() {
                io::ErrorKind::Interrupted
                | io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut => recovery.retry("socket_busy"),
                io::ErrorKind::ConnectionRefused => recovery.retry("connection_refused"),
                _ => {
                    recovery.event(
                        match error.kind() {
                            io::ErrorKind::NotFound => "socket_missing",
                            io::ErrorKind::PermissionDenied => "socket_permissions",
                            _ => "socket_invalid",
                        },
                        "permanent",
                    );
                    return Err(error);
                }
            },
        }
    }
    Err(io::ErrorKind::TimedOut.into())
}

pub(crate) fn connect(path: &Path, recovery: &mut Recovery) -> io::Result<UnixStream> {
    acquire(recovery, || {
        check_endpoint(path)?;
        open_socket(path)
    })
}

pub(super) type Endpoint = (u64, u64);

pub(super) fn connect_signer(
    path: &Path,
    recovery: &mut Recovery,
) -> io::Result<(UnixStream, Endpoint)> {
    acquire(recovery, || connect_once(path, None))
}

// A replacement listener is a new authority. Check again before sending any frame.
pub(super) fn connect_once(
    path: &Path,
    expected: Option<Endpoint>,
) -> io::Result<(UnixStream, Endpoint)> {
    let identity = check_endpoint(path)?;
    if expected.is_some_and(|id| id != identity) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let stream = open_socket(path)?;
    if check_endpoint(path)? != identity {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok((stream, identity))
}

fn open_socket(path: &Path) -> io::Result<UnixStream> {
    let address = socket2::SockAddr::unix(path)?;
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    // A full Unix listen queue can block connect on a blocking socket.
    socket.set_nonblocking(true)?;
    socket.connect(&address).map_err(|error| {
        if error.raw_os_error() == Some(libc::EINPROGRESS) {
            io::ErrorKind::WouldBlock.into()
        } else {
            error
        }
    })?;
    socket.set_nonblocking(false)?;
    Ok(socket.into())
}

fn check_endpoint(path: &Path) -> io::Result<Endpoint> {
    let invalid = || io::Error::from(io::ErrorKind::PermissionDenied);
    if !path.is_absolute() {
        return Err(invalid());
    }
    let directory = fs::symlink_metadata(path.parent().ok_or_else(invalid)?)?;
    // SAFETY: geteuid reads the effective user ID of this process.
    let uid = unsafe { libc::geteuid() };
    if !directory.is_dir() || directory.uid() != uid || directory.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let socket = fs::symlink_metadata(path)?;
    if !socket.file_type().is_socket() || socket.uid() != uid {
        return Err(invalid());
    }
    Ok((socket.dev(), socket.ino()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_endpoints_fail_after_one_attempt() {
        let mut attempts = 0;
        let mut recovery = Deadline::new().attempt("worker_socket");
        let error = acquire(&mut recovery, || {
            attempts += 1;
            Err::<(), _>(io::ErrorKind::NotFound.into())
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert_eq!(attempts, 1);
    }

    #[test]
    fn an_expired_window_stops_before_touching_the_endpoint() {
        let now = Instant::now();
        let mut recovery = Deadline {
            started: now,
            end: now,
        }
        .attempt("worker_socket");
        let error = acquire::<()>(&mut recovery, || panic!("attempt after expiry")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn an_insecure_directory_is_rejected_before_acquisition() {
        use std::os::unix::fs::PermissionsExt;
        let dir = super::super::Directory::new().unwrap();
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755)).unwrap();
        let mut recovery = Deadline::new().attempt("worker_socket");
        let error = connect(&dir.0.join("sock"), &mut recovery).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
