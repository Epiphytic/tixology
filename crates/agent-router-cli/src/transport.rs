use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const PAGE_BYTES: usize = 512 * 1024;
const ERROR_BYTES: usize = 16 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    Unauthorized,
    InvalidPage,
    Scope,
    Conflict,
    RateLimited,
    Unavailable,
}

pub(crate) struct Tix<'a> {
    pub(crate) executable: &'a Path,
    pub(crate) directory: &'a Path,
    pub(crate) origin: &'a str,
    pub(crate) project: &'a str,
    pub(crate) profile: &'a str,
    pub(crate) reader: &'a str,
    pub(crate) timeout: Duration,
}

impl Tix<'_> {
    pub(crate) fn check_reader(&self) -> Result<(), Failure> {
        let output = self.run(&["pubkey"], 256)?;
        if !output.status.success()
            || str::from_utf8(&output.stdout).map(str::trim) != Ok(self.reader)
        {
            return Err(Failure::Unauthorized);
        }
        Ok(())
    }

    pub(crate) fn get(&self, route: &str) -> Result<Vec<u8>, Failure> {
        let output = self.run(&["request", "GET", route], PAGE_BYTES)?;
        if output.status.success() {
            Ok(output.stdout)
        } else {
            Err(classify_error(&output.stderr))
        }
    }

    fn run(&self, args: &[&str], output_limit: usize) -> Result<Output, Failure> {
        let mut command = Command::new(self.executable);
        command
            .args([
                "--origin",
                self.origin,
                "--project",
                self.project,
                "--profile",
                self.profile,
                "--identity-file",
                "-",
            ])
            .args(args)
            .current_dir(self.directory)
            .env_remove("TIXOLOGY_SITE")
            .env_remove("TIXOLOGY_SECRET_KEY")
            .env_remove("TIXOLOGY_ACCESS_TOKEN")
            .env_remove("TIXOLOGY_DPOP_SECRET_KEY")
            .env_remove("TIXOLOGY_TURN_BINDING")
            .env_remove("TIXOLOGY_HOOK_ACTIVATION")
            .env_remove("TIXOLOGY_AUTHORIZED_ATTEMPT")
            .env("TIXOLOGY_RECOVERY_BUDGET_MS", "0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .process_group(0);
        let deadline = Instant::now() + self.timeout;
        let mut child = command.spawn().map_err(|_| Failure::Unavailable)?;
        let pointer = serde_json::json!({"profile": self.profile, "public_key": self.reader});
        let result = collect(
            &mut child,
            pointer.to_string().as_bytes(),
            output_limit,
            deadline,
        );
        if result.is_err() {
            stop(&mut child);
        }
        result
    }
}

fn classify_error(stderr: &[u8]) -> Failure {
    let stderr = String::from_utf8_lossy(stderr);
    for line in stderr.lines() {
        let Some(diagnostic) = line
            .strip_prefix("tix: ")
            .or_else(|| line.strip_prefix("tixology: "))
        else {
            continue;
        };
        let diagnostic = diagnostic
            .strip_prefix("request outcome unknown: ")
            .unwrap_or(diagnostic);
        if diagnostic == "selected identity does not match the pinned public key" {
            return Failure::Unauthorized;
        }
        return match diagnostic
            .strip_prefix("HTTP ")
            .and_then(|http| http.split_whitespace().next())
        {
            Some("400") => Failure::InvalidPage,
            Some("401" | "403") => Failure::Unauthorized,
            Some("404") => Failure::Scope,
            Some("409") => Failure::Conflict,
            Some("429") => Failure::RateLimited,
            _ => Failure::Unavailable,
        };
    }
    Failure::Unavailable
}

struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

struct Pipe<T> {
    stream: T,
    bytes: Vec<u8>,
    eof: bool,
    limit: usize,
}

impl<T: Read + AsRawFd> Pipe<T> {
    fn new(stream: T, limit: usize) -> io::Result<Self> {
        let fd = stream.as_raw_fd();
        // SAFETY: We own the live pipe FD and only change its status flags.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            stream,
            bytes: Vec::new(),
            eof: false,
            limit,
        })
    }

    fn read(&mut self) -> Result<bool, Failure> {
        if self.eof {
            return Ok(false);
        }
        let mut chunk = [0; 8192];
        match self.stream.read(&mut chunk) {
            Ok(0) => {
                self.eof = true;
                Ok(false)
            }
            Ok(count) if self.bytes.len() + count <= self.limit => {
                self.bytes.extend_from_slice(&chunk[..count]);
                Ok(true)
            }
            Ok(_) => Err(Failure::InvalidPage),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Ok(false)
            }
            Err(_) => Err(Failure::Unavailable),
        }
    }
}

fn collect(
    child: &mut Child,
    input: &[u8],
    output_limit: usize,
    deadline: Instant,
) -> Result<Output, Failure> {
    let mut stdout = Pipe::new(child.stdout.take().expect("piped stdout"), output_limit)
        .map_err(|_| Failure::Unavailable)?;
    let mut stderr = Pipe::new(child.stderr.take().expect("piped stderr"), ERROR_BYTES)
        .map_err(|_| Failure::Unavailable)?;
    // A bounded public identity pointer fits in one short stdin write.
    let written = child.stdin.take().expect("piped stdin").write_all(input);
    if let Err(error) = written
        && error.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(Failure::Unavailable);
    }
    while Instant::now() < deadline {
        let progress = stdout.read()? | stderr.read()?;
        if stdout.eof
            && stderr.eof
            && let Some(status) = child.try_wait().map_err(|_| Failure::Unavailable)?
        {
            return Ok(Output {
                status,
                stdout: stdout.bytes,
                stderr: stderr.bytes,
            });
        }
        if !progress {
            thread::sleep(Duration::from_millis(2));
        }
    }
    Err(Failure::Unavailable)
}

fn stop(child: &mut Child) {
    // SAFETY: The unreaped child owns the process group created by CommandExt.
    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
    let _ = child.wait();
}

#[cfg(test)]
mod tests;
