use std::{
    io::{self, Read},
    os::{fd::AsRawFd, unix::process::CommandExt},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use tixology_agent_adapters::AuthorityDenied;

// Tix writes the raw compact JSON body and a line ending. Its limit is
// on the canonical payload; the outer object and SHA-256 add under 128 bytes.
const LIMIT: usize = crate::MAX_BRIEF_BYTES + 128;
const DEADLINE: Duration = Duration::from_secs(5);

pub(crate) fn call(command: &mut Command) -> Result<Vec<u8>, AuthorityDenied> {
    let mut child = Check(
        command
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| AuthorityDenied)?,
    );
    let mut pipe = child.0.stdout.take().ok_or(AuthorityDenied)?;
    let fd = pipe.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(AuthorityDenied);
    }
    let until = Instant::now() + DEADLINE;
    let mut output = Vec::new();
    let mut buffer = [0; 8192];
    let mut eof = false;
    while Instant::now() < until {
        match pipe.read(&mut buffer) {
            Ok(0) => eof = true,
            Ok(count) if (output.len() + count) <= LIMIT => {
                output.extend_from_slice(&buffer[..count])
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            _ => return Err(AuthorityDenied),
        }
        if eof && let Some(status) = child.0.try_wait().map_err(|_| AuthorityDenied)? {
            return if status.success() {
                Ok(output)
            } else {
                Err(AuthorityDenied)
            };
        }
        thread::sleep(Duration::from_millis(2));
    }
    Err(AuthorityDenied)
}

struct Check(Child);

impl Drop for Check {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            if let Ok(pid) = i32::try_from(self.0.id()) {
                // The child started in its own group and has not been reaped.
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
            }
            let _ = self.0.wait();
        }
    }
}
