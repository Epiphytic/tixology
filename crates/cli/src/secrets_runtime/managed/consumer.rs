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
pub(in crate::secrets_runtime) struct Consumer {
    pub(in crate::secrets_runtime) argv: Vec<String>,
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
    pub(in crate::secrets_runtime) fn verify(&self) -> Output<()> {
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

pub(in crate::secrets_runtime) fn exited(pid: libc::pid_t) -> io::Result<bool> {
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

pub(in crate::secrets_runtime) fn terminate(child: &Child) {
    let pid = child.id() as libc::pid_t;
    if exited(pid).is_ok() {
        // SAFETY: The pinned, still waitable original child owns the group it created.
        unsafe { libc::killpg(pid, libc::SIGKILL) };
    }
}

pub(in crate::secrets_runtime) fn secure_artifact(path: &Path, executable: bool) -> Output<File> {
    let invalid = || failure("secret consumer policy or executable has an unsafe path");
    if !path.is_absolute() || path.canonicalize().map_err(|_| invalid())? != path {
        return Err(invalid());
    }
    let cwd = env::current_dir().map_err(|_| invalid())?;
    if cwd != Path::new("/") && path.starts_with(&cwd) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secrets_runtime::manager::rerun_as_unprivileged;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn consumer(executable: &Path, args: &[&str]) -> Consumer {
        Consumer {
            argv: std::iter::once(executable.to_str().unwrap().to_owned())
                .chain(args.iter().map(|arg| (*arg).to_owned()))
                .collect(),
            sha256: hex::encode(Sha256::digest(fs::read(executable).unwrap())),
            timeout_seconds: 1,
            prefetch: false,
        }
    }

    #[test]
    fn manager_can_pin_an_executable_from_filesystem_root() {
        // SAFETY: geteuid has no preconditions.
        if unsafe { libc::geteuid() } == 0 {
            assert!(consumer(Path::new("/usr/bin/true"), &[]).verify().is_err());
        }
        if rerun_as_unprivileged() {
            return;
        }
        if env::var_os("TIX_TEST_CONSUMER_ROOT_CHILD").is_some() {
            assert_eq!(env::current_dir().unwrap(), Path::new("/"));
            consumer(Path::new("/usr/bin/true"), &[]).verify().unwrap();
            return;
        }
        let status = Command::new(env::current_exe().unwrap())
            .args(["--exact", "secrets_runtime::managed::consumer::tests::manager_can_pin_an_executable_from_filesystem_root"])
            .env("TIX_TEST_CONSUMER_ROOT_CHILD", "1")
            .current_dir("/")
            .status().unwrap();
        assert!(status.success());
    }

    #[test]
    fn policy_and_executable_never_follow_a_link_or_trust_user_writable_code() {
        let private = tempfile::tempdir_in("/tmp").unwrap();
        fs::set_permissions(private.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let policy = private.path().canonicalize().unwrap().join("policy.json");
        fs::write(&policy, r#"{"version":1,"consumers":{}}"#).unwrap();
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Policy::load(&policy).is_ok());
        let link = policy.with_extension("link");
        symlink(&policy, &link).unwrap();
        assert!(Policy::load(&link).is_err());
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(Policy::load(&policy).is_err());

        let program = policy.with_extension("program");
        fs::copy("/usr/bin/tee", &program).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o555)).unwrap();
        assert!(consumer(&program, &[]).verify().is_err());
    }

    #[test]
    fn a_verified_consumer_gets_input_and_a_hung_consumer_is_reaped() {
        if rerun_as_unprivileged() {
            return;
        }
        let expiry = now().unwrap() + 30;
        let tee = consumer(Path::new("/usr/bin/tee"), &[]);
        tee.run("synthetic-stdin-value", expiry, || true).unwrap();
        let mut wrong = consumer(Path::new("/usr/bin/tee"), &[]);
        wrong.sha256 = "0".repeat(64);
        assert!(wrong.run("unavailable", expiry, || true).is_err());
        assert!(tee.run("unavailable", expiry, || false).is_err());
        let sleeper = ["/bin/sleep", "/usr/bin/sleep"]
            .into_iter()
            .find(|path| Path::new(path).is_file())
            .unwrap();
        let sleeper = Path::new(sleeper).canonicalize().unwrap();
        let started = Instant::now();
        assert!(
            consumer(&sleeper, &["10"])
                .run("fixture", expiry, || true)
                .is_err()
        );
        assert!(started.elapsed() < Duration::from_secs(4));
    }
}
