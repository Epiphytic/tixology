use std::{
    io::{self, Read},
    os::fd::{AsRawFd, RawFd},
    process::{Child, ChildStderr, ChildStdout, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};

use crate::{
    Error, Result,
    ledger::{CaptureSummary, Detail},
};

pub(crate) struct Output {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub summary: CaptureSummary,
}

pub(crate) enum Completion {
    Exited(Output),
    Interrupted(Detail),
}

struct Capture {
    count: usize,
    limit: usize,
    digest: Sha256,
    retained: Option<Vec<u8>>,
}

impl Capture {
    fn new(limit: usize, retain: bool) -> Self {
        Self {
            count: 0,
            limit,
            digest: Sha256::new(),
            retained: retain.then(Vec::new),
        }
    }

    fn read(&mut self, stream: &mut impl Read) -> Result<(bool, bool)> {
        let mut buffer = [0; 8192];
        match stream.read(&mut buffer) {
            Ok(0) => Ok((true, false)),
            Ok(length) => {
                self.count += length;
                if self.count > self.limit {
                    return Ok((false, true));
                }
                self.digest.update(&buffer[..length]);
                if let Some(bytes) = &mut self.retained {
                    bytes.extend_from_slice(&buffer[..length]);
                }
                Ok((false, false))
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                Ok((false, false))
            }
            Err(error) => Err(error.into()),
        }
    }
}

pub(crate) fn run(
    command: &mut Command,
    deadline: Duration,
    cancelled: Option<&AtomicBool>,
    stdout_limit: usize,
    stderr_limit: usize,
    metadata: bool,
) -> Result<Completion> {
    let mut child = Process(
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?,
    );
    let mut stdout: ChildStdout = child
        .0
        .stdout
        .take()
        .ok_or(Error("missing runtime stdout pipe"))?;
    let mut stderr: ChildStderr = child
        .0
        .stderr
        .take()
        .ok_or(Error("missing runtime stderr pipe"))?;
    nonblocking(stdout.as_raw_fd())?;
    nonblocking(stderr.as_raw_fd())?;
    let mut out = Capture::new(stdout_limit, metadata);
    let mut err = Capture::new(stderr_limit, false);
    let (mut out_eof, mut err_eof) = (false, false);
    let start = Instant::now();
    loop {
        if cancelled.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Ok(Completion::Interrupted(Detail::Interrupted));
        }
        if start.elapsed() >= deadline {
            return Ok(Completion::Interrupted(Detail::Deadline));
        }
        if !out_eof {
            let (eof, overflow) = out.read(&mut stdout)?;
            out_eof = eof;
            if overflow {
                return Ok(Completion::Interrupted(Detail::OutputLimit));
            }
        }
        if !err_eof {
            let (eof, overflow) = err.read(&mut stderr)?;
            err_eof = eof;
            if overflow {
                return Ok(Completion::Interrupted(Detail::OutputLimit));
            }
        }
        if out_eof
            && err_eof
            && let Some(status) = child.0.try_wait()?
        {
            let summary = CaptureSummary {
                stdout_bytes: out.count,
                stderr_bytes: err.count,
                stdout_sha256: out.digest.finalize().into(),
                stderr_sha256: err.digest.finalize().into(),
            };
            return Ok(Completion::Exited(Output {
                status,
                stdout: out.retained.unwrap_or_default(),
                summary,
            }));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn nonblocking(fd: RawFd) -> Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
