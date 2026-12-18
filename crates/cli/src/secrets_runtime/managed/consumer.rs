use super::*;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::CommandExt,
        },
    },
    process::{Child, Command, Stdio},
    time::Instant,
};

const MAX_POLICY: usize = 64 * 1024;
const MAX_EXECUTABLE: u64 = 128 * 1024 * 1024;
const MAX_ARGS: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Consumer {
    argv: Vec<String>,
    sha256: String,
    timeout_seconds: u32,
    #[serde(default)]
    pub(super) prefetch: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    pub(super) version: u32,
    pub(super) consumers: BTreeMap<String, Consumer>,
}

impl Policy {
    pub(super) fn load(path: &Path) -> Output<(Self, String)> {
        let invalid = || input_error("invalid trusted secret consumer policy");
        let file = secure_artifact(path, false)?;
        let mut bytes = Vec::new();
        file.take(MAX_POLICY as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid())?;
        if bytes.len() > MAX_POLICY {
            return Err(invalid());
        }
        let policy: Self = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if policy.version != 1 || policy.consumers.len() > 64 {
            return Err(invalid());
        }
        Ok((policy, hex::encode(Sha256::digest(&bytes))))
    }
}

impl Consumer {
    pub(super) fn verify(&self) -> Output<()> {
        let invalid = || failure("unsupported scoped secret consumer");
        if !(1..=MAX_ARGS).contains(&self.argv.len())
            || !hex_digest(&self.sha256)
            || !(1..=30).contains(&self.timeout_seconds)
            || self
                .argv
                .iter()
                .any(|arg| arg.len() > 1024 || arg.as_bytes().contains(&0))
        {
            return Err(invalid());
        }
        let file = secure_artifact(Path::new(&self.argv[0]), true)?;
        let mut digest = Sha256::new();
        let copied =
            io::copy(&mut file.take(MAX_EXECUTABLE + 1), &mut digest).map_err(|_| invalid())?;
        if copied > MAX_EXECUTABLE || hex::encode(digest.finalize()) != self.sha256 {
            return Err(invalid());
        }
        Ok(())
    }

    pub(super) fn run(&self, value: &str, expires_at: i64, alive: impl Fn() -> bool) -> Output<()> {
        self.verify()?;
        let remaining = expires_at.saturating_sub(now()?);
        if remaining <= 0 || !alive() {
            return Err(failure("scoped secret authorization expired"));
        }
        let deadline = Instant::now()
            + Duration::from_secs(u64::from(self.timeout_seconds).min(remaining as u64));
        let failed = || failure("scoped secret consumer failed");
        let mut child = Command::new(&self.argv[0])
            .args(&self.argv[1..])
            .current_dir("/")
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .map_err(|_| failed())?;
        let result = (|| -> io::Result<()> {
            let mut input = child.stdin.take().expect("piped consumer input");
            let fd = input.as_raw_fd();
            // SAFETY: the pipe is owned here and fcntl changes only its I/O mode.
            if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut remaining = value.as_bytes();
            while !remaining.is_empty() {
                if !alive() || Instant::now() >= deadline {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                match input.write(remaining) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(written) => remaining = &remaining[written..],
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
            drop(input);
            while alive() && Instant::now() < deadline {
                if exited(child.id() as libc::pid_t)? {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(io::ErrorKind::TimedOut.into())
        })();
        // Kill descendants while the leader is still an owned unreaped child.
        terminate(&child);
        let status = child.wait().map_err(|_| failed())?;
        if result.is_ok() && status.success() && alive() {
            Ok(())
        } else {
            Err(failed())
        }
    }
}

fn exited(pid: libc::pid_t) -> io::Result<bool> {
    loop {
        // SAFETY: WNOWAIT leaves the owned child unreaped and fills this live output.
        let mut status: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let result = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut status,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if result == 0 {
            // SAFETY: waitid supplies si_pid when a child exited.
            return Ok(unsafe { status.si_pid() } != 0);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn terminate(child: &Child) {
    let pid = child.id() as libc::pid_t;
    if exited(pid).is_ok() {
        // SAFETY: The pinned, still waitable original child owns the group it created.
        unsafe { libc::killpg(pid, libc::SIGKILL) };
    }
}

fn secure_artifact(path: &Path, executable: bool) -> Output<File> {
    let invalid = || failure("secret consumer policy or executable has an unsafe path");
    if !path.is_absolute() || path.canonicalize().map_err(|_| invalid())? != path {
        return Err(invalid());
    }
    let cwd = env::current_dir().map_err(|_| invalid())?;
    if path.starts_with(&cwd) {
        return Err(invalid());
    }
    // SAFETY: geteuid has no preconditions or side effects.
    let uid = unsafe { libc::geteuid() };
    for ancestor in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(ancestor).map_err(|_| invalid())?;
        let sticky_system_dir = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
        if !metadata.is_dir()
            || ![uid, 0].contains(&metadata.uid())
            || executable && metadata.uid() != 0
            || metadata.mode() & 0o022 != 0 && (executable || !sticky_system_dir)
        {
            return Err(invalid());
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| invalid())?;
    let metadata = file.metadata().map_err(|_| invalid())?;
    let mode = metadata.mode();
    if !metadata.is_file()
        || ![uid, 0].contains(&metadata.uid())
        || metadata.nlink() != 1
        || if executable {
            uid == 0 || metadata.uid() != 0 || mode & 0o111 == 0 || mode & 0o6022 != 0
        } else {
            mode & 0o077 != 0
        }
    {
        return Err(invalid());
    }
    Ok(file)
}
