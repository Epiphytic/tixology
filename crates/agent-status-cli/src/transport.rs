use std::fmt;
use std::fs::Permissions;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::{Result, invalid, policy::Policy};

const REPLY_BYTES: usize = 3 * 1024 * 1024;
const ERROR_BYTES: usize = 16 * 1024;

#[derive(Debug)]
pub(crate) struct OutcomeUnknown(String);

impl fmt::Display for OutcomeUnknown {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "status write outcome unknown. {}", self.0)
    }
}

impl std::error::Error for OutcomeUnknown {}

pub(crate) struct Broker {
    pub(crate) policy: Policy,
    pub(crate) directory: PathBuf,
    pointer: tempfile::NamedTempFile,
    timeout: Duration,
}

impl Broker {
    pub(crate) fn new(policy: Policy, directory: PathBuf, timeout: Duration) -> Result<Self> {
        let mut pointer = tempfile::Builder::new()
            .prefix(".status-identity-")
            .permissions(Permissions::from_mode(0o600))
            .tempfile_in(&directory)?;
        serde_json::to_writer(
            pointer.as_file_mut(),
            &serde_json::json!({"profile": policy.profile, "public_key": policy.reader()}),
        )?;
        let broker = Self {
            policy,
            directory,
            pointer,
            timeout,
        };
        let key = broker.invoke(&["pubkey"], &[], 256, None)?;
        if str::from_utf8(&key).map(str::trim) != Ok(broker.policy.reader()) {
            return Err(invalid("Tix returned a different signing public key"));
        }
        Ok(broker)
    }

    pub(crate) fn get(&self, route: &str) -> Result<Vec<u8>> {
        self.invoke(&["request", "GET", route], &[], REPLY_BYTES, None)
    }

    pub(crate) fn post<T>(
        &self,
        route: &str,
        body: &impl serde::Serialize,
        recovery_hint: &str,
        confirm: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        let reply = self.invoke(
            &["request", "POST", route, "--json", "-"],
            &serde_json::to_vec(body)?,
            REPLY_BYTES,
            Some(recovery_hint),
        )?;
        confirm(&reply).map_err(|_| OutcomeUnknown(recovery_hint.to_owned()).into())
    }

    fn invoke(
        &self,
        args: &[&str],
        input: &[u8],
        limit: usize,
        recovery_hint: Option<&str>,
    ) -> Result<Vec<u8>> {
        let deadline = Instant::now() + self.timeout;
        let mut child = Command::new(&self.policy.tix)
            .args([
                "--origin",
                &self.policy.origin,
                "--project",
                &self.policy.project,
                "--profile",
                &self.policy.profile,
                "--identity-file",
            ])
            .arg(self.pointer.path())
            .args(args)
            .current_dir(&self.directory)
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
            .process_group(0)
            .spawn()?;
        let output = match collect(&mut child, input, limit, deadline) {
            Ok(output) => output,
            Err(error) => {
                stop(&mut child);
                if let Some(operation) = recovery_hint {
                    return Err(OutcomeUnknown(operation.to_owned()).into());
                }
                return Err(error);
            }
        };
        if !output.status.success() {
            // Tix exit 3 reports an unknown outcome. A signal can also
            // terminate the child after it has sent the write.
            if let Some(operation) = recovery_hint
                && output.status.code().is_none_or(|code| code == 3)
            {
                return Err(OutcomeUnknown(operation.to_owned()).into());
            }
            return Err(diagnostic(&output.stderr));
        }
        Ok(output.stdout)
    }
}

fn diagnostic(stderr: &[u8]) -> Box<dyn std::error::Error> {
    let stderr = String::from_utf8_lossy(stderr);
    if let Some(message) = stderr.lines().find_map(|line| {
        line.strip_prefix("tix: ")
            .or_else(|| line.strip_prefix("tixology: "))
    }) {
        if message == "selected identity does not match the pinned public key" {
            return invalid("Tix signing identity differs from the policy");
        }
        let message = message
            .strip_prefix("request outcome unknown: ")
            .unwrap_or(message);
        if let Some(code) = message
            .strip_prefix("HTTP ")
            .and_then(|status| status.split_whitespace().next())
            .and_then(|code| code.parse::<u16>().ok())
            .filter(|code| (300..=599).contains(code))
        {
            return io::Error::other(format!("Tix broker returned HTTP {code}")).into();
        }
    }
    invalid("Tix broker request failed")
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
        nonblocking(&stream)?;
        Ok(Self {
            stream,
            bytes: Vec::new(),
            eof: false,
            limit,
        })
    }

    fn read(&mut self) -> Result<bool> {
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
            Ok(_) => Err(invalid("Tix output exceeds its byte limit")),
            Err(error) if would_block(&error) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

fn nonblocking(stream: &impl AsRawFd) -> io::Result<()> {
    let fd = stream.as_raw_fd();
    // SAFETY: We hold a live pipe FD and set only its status flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn would_block(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn collect(child: &mut Child, mut input: &[u8], limit: usize, deadline: Instant) -> Result<Output> {
    let mut stdin = child.stdin.take();
    if let Some(pipe) = &stdin {
        nonblocking(pipe)?;
    }
    let mut stdout = Pipe::new(child.stdout.take().expect("piped stdout"), limit)?;
    let mut stderr = Pipe::new(child.stderr.take().expect("piped stderr"), ERROR_BYTES)?;
    while Instant::now() < deadline {
        if let Some(pipe) = &mut stdin {
            if input.is_empty() {
                stdin = None;
            } else {
                match pipe.write(input) {
                    Ok(count) => input = &input[count..],
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => stdin = None,
                    Err(error) if would_block(&error) => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        let progress = stdout.read()? | stderr.read()?;
        if stdout.eof
            && stderr.eof
            && let Some(status) = child.try_wait()?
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
    Err(invalid("Tix broker request timed out"))
}

fn stop(child: &mut Child) {
    // SAFETY: The unreaped child owns the process group set at launch.
    unsafe { libc::killpg(child.id() as libc::pid_t, libc::SIGKILL) };
    let _ = child.wait();
}

pub(crate) fn local_output(
    mut command: Command,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut child = command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|_| invalid("could not start daemon status probe"))?;
    match collect(&mut child, &[], limit, deadline) {
        Ok(output) if output.status.success() => Ok(output.stdout),
        Ok(_) => Err(invalid("daemon status probe failed")),
        Err(_) => {
            stop(&mut child);
            Err(invalid("daemon status probe did not complete"))
        }
    }
}
