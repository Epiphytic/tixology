use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Error, Result,
    policy::{Request, hex_id},
};

const MAX_RECORD: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Succeeded,
    Failed,
    Unknown,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Detail {
    Completed,
    CommandFailed,
    Interrupted,
    Deadline,
    OutputLimit,
    RuntimeUncertain,
    CleanupUncertain,
    RecoveredWithoutResult,
}

impl Detail {
    pub(crate) fn text(self) -> &'static str {
        match self {
            Self::Completed => "command completed",
            Self::CommandFailed => "command exited unsuccessfully",
            Self::Interrupted => "command was cancelled; effects are uncertain",
            Self::Deadline => "command deadline reached; effects are uncertain",
            Self::OutputLimit => "command output limit reached; effects are uncertain",
            Self::RuntimeUncertain => "container execution outcome is uncertain",
            Self::CleanupUncertain => "container cleanup could not be verified",
            Self::RecoveredWithoutResult => "no durable result existed before recovery",
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Completed {
    pub outcome: Outcome,
    pub detail: Detail,
    #[serde(default, skip_serializing)]
    pub capture: Option<CaptureSummary>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CaptureSummary {
    pub stdout_bytes: usize,
    pub stderr_bytes: usize,
    pub stdout_sha256: [u8; 32],
    pub stderr_sha256: [u8; 32],
    #[serde(default)]
    pub stdout_truncated: bool,
    #[serde(default)]
    pub stderr_truncated: bool,
}

impl Completed {
    pub(crate) fn unknown(detail: Detail) -> Self {
        Self {
            outcome: Outcome::Unknown,
            detail,
            capture: None,
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    command: String,
    digest: String,
    pub name: String,
    pub nonce: String,
    pub cid: Option<String>,
    pub completed: Option<Completed>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureSummary>,
}

pub(crate) struct Ledger {
    dir: PathBuf,
    _lock: StateLock,
}

struct StateLock(File);

impl Drop for StateLock {
    fn drop(&mut self) {
        // flock belongs to the open file description. During fork/exec a
        // child can briefly retain a descriptor even with close-on-exec set.
        // Release ownership here instead of waiting for its final close.
        // SAFETY: the File owns a valid descriptor for this call.
        while unsafe { libc::flock(self.0.as_raw_fd(), libc::LOCK_UN) } != 0
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {}
    }
}

impl Ledger {
    pub(crate) fn open(path: &Path, uid: u32) -> Result<Self> {
        if !path.is_absolute()
            || fs::canonicalize(path)?.as_os_str() != path.as_os_str()
            || !private_directory(path, uid)?
        {
            return Err(Error(
                "state must be an absolute private user-owned directory",
            ));
        }
        for ancestor in path.ancestors().skip(1) {
            let metadata = fs::symlink_metadata(ancestor)?;
            if !metadata.is_dir()
                || (metadata.uid() != uid && metadata.uid() != 0)
                || (metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0)
            {
                return Err(Error("unsafe state directory ancestry"));
            }
        }

        let lock = open_private(&path.join("executor.lock"), uid, true, false)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error("executor state is already in use"));
        }
        let lock = StateLock(lock);
        if !private_directory(path, uid)? {
            return Err(Error("executor state directory changed"));
        }
        Ok(Self {
            dir: path.to_owned(),
            _lock: lock,
        })
    }

    pub(crate) fn hooks(&self, uid: u32) -> Result<PathBuf> {
        let path = self.dir.join("empty-hooks");
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => self.sync()?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        if !private_directory(&path, uid)? || fs::read_dir(&path)?.next().is_some() {
            return Err(Error("executor hook directory is unsafe or nonempty"));
        }
        Ok(path)
    }

    pub(crate) fn reserve(&self, request: &Request, uid: u32) -> Result<Record> {
        let name = container_name(request);
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| Error("cannot create executor ownership token"))?;
        let record = Record {
            command: request.command.clone(),
            digest: request.digest.clone(),
            name,
            nonce: nonce.iter().map(|byte| format!("{byte:02x}")).collect(),
            cid: None,
            completed: None,
            capture: None,
        };
        let mut file = open_private(&self.record_path(&record.name), uid, true, true)?;
        write_record(&mut file, &record)?;
        self.sync()?;
        Ok(record)
    }

    pub(crate) fn recover(&self, request: &Request, uid: u32) -> Result<Record> {
        let name = container_name(request);
        let file = open_private(&self.record_path(&name), uid, false, false)?;
        let mut bytes = Vec::new();
        file.take(MAX_RECORD + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_RECORD {
            return Err(Error("invalid durable executor record"));
        }
        let record: Record =
            serde_json::from_slice(&bytes).map_err(|_| Error("invalid durable executor record"))?;
        if record.name != name
            || record.command != request.command
            || record.digest != request.digest
            || !hex_id(&record.nonce)
            || record.cid.as_ref().is_some_and(|id| !hex_id(id))
        {
            return Err(Error(
                "executor recovery request does not match the journal",
            ));
        }
        Ok(record)
    }

    pub(crate) fn persist(&self, record: &Record) -> Result<()> {
        let mut pending = tempfile::NamedTempFile::new_in(&self.dir)?;
        write_record(pending.as_file_mut(), record)?;
        pending
            .persist(self.record_path(&record.name))
            .map_err(|_| Error("could not replace executor journal record"))?;
        self.sync()
    }

    fn record_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.json"))
    }

    fn sync(&self) -> Result<()> {
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
}

fn write_record(file: &mut File, record: &Record) -> Result<()> {
    let bytes =
        serde_json::to_vec(record).map_err(|_| Error("could not encode executor record"))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}

fn open_private(path: &Path, uid: u32, create: bool, exclusive: bool) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .create_new(exclusive)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => Error("operation already consumed"),
            _ => Error("cannot open executor journal file"),
        })?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err(Error("unsafe executor journal file"));
    }
    Ok(file)
}

fn private_directory(path: &Path, uid: u32) -> Result<bool> {
    let metadata = fs::symlink_metadata(path)?;
    Ok(metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o7777 == 0o700)
}

fn container_name(request: &Request) -> String {
    format!(
        "tix-exec-{:x}",
        Sha256::digest(request.operation.as_bytes())
    )
}

#[cfg(test)]
mod lock_tests {
    use super::*;

    #[test]
    fn live_owner_excludes_reopen_and_drop_unlocks_inherited_description() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = directory.path().canonicalize().unwrap();
        let uid = unsafe { libc::geteuid() };
        let owner = Ledger::open(&path, uid).unwrap();
        // A forked child can retain a duplicate of this open file description
        // until exec closes it. Keep the duplicate alive deterministically.
        let inherited = owner._lock.0.try_clone().unwrap();
        assert!(Ledger::open(&path, uid).is_err());
        drop(owner);
        let successor = Ledger::open(&path, uid).unwrap();
        drop(inherited);
        assert!(Ledger::open(&path, uid).is_err());
        drop(successor);
        assert!(Ledger::open(&path, uid).is_ok());
    }
}
