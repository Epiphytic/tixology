use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{Read, Seek, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tixology_agent_supervisor::{Broker, BrokerError, CommandState, Dispatch, Receipt};

const MAX_POLICY: u64 = 8192;
const MAX_REPLY: u64 = 32 * 1024;
const REQUEST_TIMEOUT: &str = "3000";
const CHILD_TIMEOUT: Duration = Duration::from_secs(12);
type Result<T> = std::result::Result<T, BrokerError>;

/// Trusted installation context. The command client owns signing-session
/// validation and the policy's origin and profile interpretation.
pub struct CommandBroker {
    executable: PathBuf,
    directory: PathBuf,
    policy: tempfile::NamedTempFile,
    scope: Scope,
}

#[derive(Deserialize)]
struct Scope {
    project: String,
    task: String,
    actor: String,
    grant: String,
    issuer: String,
    target: String,
    audience: String,
    command: String,
    generation: String,
}

impl Scope {
    fn matches(&self, command: &Dispatch) -> bool {
        self.actor == "issuer"
            && self.project == command.project
            && self.task == command.task
            && self.grant == command.grant
            && self.issuer == command.issuer
            && self.target == command.target
            && self.audience == command.audience
            && self.command == command.command
            && self.generation == command.generation
    }
}

fn trusted_path(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.canonicalize().ok().as_deref() != Some(path) {
        return Err(BrokerError::Rejected);
    }
    let uid = unsafe { libc::geteuid() };
    for parent in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent).map_err(|_| BrokerError::Rejected)?;
        if !metadata.is_dir() || ![uid, 0].contains(&metadata.uid()) || metadata.mode() & 0o022 != 0
        {
            return Err(BrokerError::Rejected);
        }
    }
    Ok(())
}

fn temporary(directory: &Path) -> Result<tempfile::NamedTempFile> {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(directory)
        .map_err(|_| BrokerError::Unavailable)
}

impl CommandBroker {
    pub fn open(executable: &Path, policy: &Path) -> Result<Self> {
        trusted_path(executable)?;
        trusted_path(policy)?;
        let uid = unsafe { libc::geteuid() };
        let bin = fs::symlink_metadata(executable).map_err(|_| BrokerError::Rejected)?;
        if !bin.is_file()
            || ![uid, 0].contains(&bin.uid())
            || bin.mode() & 0o7022 != 0
            || bin.mode() & 0o111 == 0
        {
            return Err(BrokerError::Rejected);
        }
        let policy_fd = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(policy)
            .map_err(|_| BrokerError::Rejected)?;
        let metadata = policy_fd.metadata().map_err(|_| BrokerError::Rejected)?;
        if !metadata.is_file()
            || metadata.uid() != uid
            || metadata.nlink() != 1
            || metadata.mode() & 0o7777 != 0o600
        {
            return Err(BrokerError::Rejected);
        }
        let mut bytes = Vec::new();
        policy_fd
            .take(MAX_POLICY + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| BrokerError::Rejected)?;
        if bytes.len() as u64 > MAX_POLICY {
            return Err(BrokerError::Rejected);
        }
        let scope: Scope = serde_json::from_slice(&bytes).map_err(|_| BrokerError::Rejected)?;
        if scope.actor != "issuer" {
            return Err(BrokerError::Rejected);
        }
        let directory = policy.parent().ok_or(BrokerError::Rejected)?.to_owned();
        let mut snapshot = temporary(&directory)?;
        snapshot
            .write_all(&bytes)
            .map_err(|_| BrokerError::Unavailable)?;
        Ok(Self {
            executable: executable.to_owned(),
            directory,
            scope,
            policy: snapshot,
        })
    }

    fn invoke(&self, dispatch: &Dispatch, submit: bool) -> Result<Receipt> {
        if !self.scope.matches(dispatch)
            || dispatch.payload.len() > 2048
            || dispatch.digest != format!("{:x}", Sha256::digest(dispatch.payload.as_bytes()))
            || dispatch.expires_at == 0
            || dispatch.expires_at > i64::MAX as u64
            || dispatch.operation.is_empty()
            || dispatch.operation.len() > 64
            || !dispatch
                .operation
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        {
            return Err(BrokerError::Rejected);
        }
        let mut command = Command::new(&self.executable);
        command
            .arg("--policy")
            .arg(self.policy.path())
            .args(["--timeout-ms", REQUEST_TIMEOUT])
            .arg(if submit { "send" } else { "result" })
            .arg(&dispatch.operation)
            .current_dir(&self.directory)
            .env_clear();
        for name in [
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "XDG_RUNTIME_DIR",
            "TIXOLOGY_SESSION_SOCKET",
            "TIXOLOGY_SESSION_CAPABILITY",
            "TIXOLOGY_SESSION_INVENTORY",
        ] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command.env("PATH", "/usr/bin:/bin");
        let mut payload = None;
        if submit {
            let mut file = temporary(&self.directory)?;
            file.write_all(dispatch.payload.as_bytes())
                .map_err(|_| BrokerError::Unavailable)?;
            command
                .arg("--payload-file")
                .arg(file.path())
                .arg("--expires-at")
                .arg(dispatch.expires_at.to_string());
            payload = Some(file);
        }
        let receipt = run(&mut command, CHILD_TIMEOUT)?;
        drop(payload);
        verify(dispatch, &receipt)?;
        if submit && (receipt.version != 1 || receipt.state != CommandState::Submitted) {
            return Err(BrokerError::Unavailable);
        }
        Ok(receipt)
    }
}

impl Broker for CommandBroker {
    fn submit(&mut self, dispatch: &Dispatch) -> Result<Receipt> {
        self.invoke(dispatch, true)
    }

    fn result(&mut self, dispatch: &Dispatch) -> Result<Receipt> {
        self.invoke(dispatch, false)
    }
}

fn verify(dispatch: &Dispatch, receipt: &Receipt) -> Result<()> {
    if receipt.grant != dispatch.grant
        || receipt.issuer != dispatch.issuer
        || receipt.target != dispatch.target
        || receipt.audience != dispatch.audience
        || receipt.command != dispatch.command
        || receipt.generation != dispatch.generation
        || receipt.operation != dispatch.operation
        || receipt.expires_at != dispatch.expires_at
        || receipt.payload != dispatch.payload
        || receipt.digest != dispatch.digest
        || !(1..=i64::MAX as u64).contains(&receipt.version)
        || !(1..=i64::MAX as u64).contains(&receipt.updated_at)
        || receipt
            .result
            .as_ref()
            .is_some_and(|result| result.len() > 2048)
    {
        return Err(BrokerError::Unavailable);
    }
    Ok(())
}

fn run(command: &mut Command, timeout: Duration) -> Result<Receipt> {
    let mut stdout = tempfile::tempfile().map_err(|_| BrokerError::Unavailable)?;
    command
        .stdin(Stdio::null())
        .stdout(stdout.try_clone().map_err(|_| BrokerError::Unavailable)?)
        .stderr(Stdio::null())
        .process_group(0);
    // Bound file-backed output, including writes from uncooperative fixtures.
    unsafe {
        command.pre_exec(|| {
            let limit = libc::rlimit {
                rlim_cur: MAX_REPLY,
                rlim_max: MAX_REPLY,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|_| BrokerError::Unavailable)?;
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return decode(&mut stdout),
            Ok(Some(_)) => return Err(BrokerError::Unavailable),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => {
                unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
                let _ = child.wait();
                return Err(BrokerError::Unavailable);
            }
        }
    }
}

fn decode(file: &mut File) -> Result<Receipt> {
    file.rewind().map_err(|_| BrokerError::Unavailable)?;
    let mut bytes = Vec::new();
    file.take(MAX_REPLY + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| BrokerError::Unavailable)?;
    if bytes.len() as u64 >= MAX_REPLY {
        return Err(BrokerError::Unavailable);
    }
    serde_json::from_slice(&bytes).map_err(|_| BrokerError::Unavailable)
}

#[cfg(test)]
mod tests;
