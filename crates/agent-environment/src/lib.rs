use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Error, ErrorKind},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
};
pub use tixology::execution_capabilities::environment::Isolation;
mod reservation;
pub use reservation::{
    ReservedAssignment, WarmCompletion, WarmHandoff, WarmPickup, WarmPlacement, WarmStartup,
    WarmTurn, pickup_warm,
};

#[derive(Clone, Copy, Debug)]
pub enum LocalWorkspace {
    Process,
    Worktree,
}

pub struct WorkspacePool {
    root: PathBuf,
    source: PathBuf,
}

pub struct AssignmentWorkspace {
    path: PathBuf,
    revision: String,
    metadata: [u8; 32],
    local: LocalWorkspace,
    _lock: Option<File>,
    custody: Option<PathBuf>,
}

fn invalid() -> Error {
    ErrorKind::InvalidData.into()
}

impl WorkspacePool {
    /// Both directory trees and their ancestors belong to the trusted supervisor.
    pub fn open(root: &Path, source: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(root)?;
        if !root.is_absolute()
            || !source.is_absolute()
            || !metadata.is_dir()
            || metadata.mode() & 0o077 != 0
        {
            return Err(ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            root: root.canonicalize()?,
            source: source.canonicalize()?,
        })
    }

    pub fn acquire_resolved(
        &self,
        isolation: Isolation,
        revision: &str,
    ) -> io::Result<AssignmentWorkspace> {
        match isolation {
            Isolation::Process => self.acquire(LocalWorkspace::Process, revision),
            Isolation::Worktree => self.acquire(LocalWorkspace::Worktree, revision),
            Isolation::Container | Isolation::Vm => Err(ErrorKind::Unsupported.into()),
        }
    }

    pub fn acquire(
        &self,
        local: LocalWorkspace,
        revision: &str,
    ) -> io::Result<AssignmentWorkspace> {
        if !matches!(revision.len(), 40 | 64) || !revision.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let revision = revision.to_ascii_lowercase();
        let mut temporary = None;
        let (path, lock) = match local {
            LocalWorkspace::Process => {
                let lock = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .mode(0o600)
                    .open(self.root.join("process.lock"))?;
                lock.try_lock().map_err(|_| ErrorKind::WouldBlock)?;
                (self.root.join("process"), Some(lock))
            }
            LocalWorkspace::Worktree => {
                let directory = tempfile::Builder::new()
                    .prefix("assignment-")
                    .tempdir_in(&self.root)?;
                let path = directory.path().to_owned();
                temporary = Some(directory);
                (path, None)
            }
        };
        let custody = lock.as_ref().map(|_| self.root.join("process-active"));
        if let Some(marker) = &custody
            && marker.symlink_metadata().is_ok()
        {
            return Err(Error::new(
                ErrorKind::WouldBlock,
                format!(
                    "process checkout needs custody review at {}",
                    path.display()
                ),
            ));
        }
        let metadata = if lock.is_none() || path.symlink_metadata().is_err() {
            let staging = lock
                .as_ref()
                .map(|_| tempfile::tempdir_in(&self.root))
                .transpose()?;
            let checkout = staging
                .as_ref()
                .map_or(path.as_path(), tempfile::TempDir::path);
            let dir = utf8(checkout)?;
            git(
                &self.root,
                &[
                    "clone",
                    "--no-local",
                    "--no-checkout",
                    "--no-tags",
                    "--template=",
                    "--",
                    utf8(&self.source)?,
                    dir,
                ],
            )?;
            git(checkout, &["remote", "remove", "origin"])?;
            git(checkout, &["checkout", "--detach", &revision, "--"])?;
            let metadata = git_metadata(checkout)?;
            if staging.is_some() {
                let staged = tempfile::NamedTempFile::new_in(&self.root)?;
                fs::write(staged.path(), metadata)?;
                staged.as_file().sync_all()?;
                staged.persist(self.root.join("process-metadata"))?;
                File::open(&self.root)?.sync_all()?;
                fs::rename(checkout, &path)?;
                File::open(&self.root)?.sync_all()?;
            }
            metadata
        } else {
            let stored = fs::read(self.root.join("process-metadata")).map_err(|error| {
                Error::new(
                    error.kind(),
                    format!("preserved process checkout at {}", path.display()),
                )
            })?;
            stored.try_into().map_err(|_| invalid())?
        };
        let workspace = AssignmentWorkspace {
            path,
            revision,
            metadata,
            local,
            _lock: lock,
            custody,
        };
        workspace.verify().map_err(|error| {
            if workspace._lock.is_some() {
                Error::new(
                    error.kind(),
                    format!("preserved process checkout at {}", workspace.path.display()),
                )
            } else {
                error
            }
        })?;
        if let Some(marker) = &workspace.custody {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(marker)?
                .sync_all()?;
            File::open(&self.root)?.sync_all()?;
        }
        if let Some(directory) = temporary {
            let _ = directory.keep();
        }
        Ok(workspace)
    }
}

impl AssignmentWorkspace {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Call after every assignment process has exited. Preserve changed checkouts.
    pub fn finish(self) -> io::Result<()> {
        self.verify().map_err(|error| {
            Error::new(
                error.kind(),
                format!("preserved checkout at {}", self.path.display()),
            )
        })?;
        if let Some(marker) = &self.custody {
            fs::remove_file(marker)?;
            File::open(marker.parent().ok_or_else(invalid)?)?.sync_all()?;
        }
        if matches!(self.local, LocalWorkspace::Worktree) {
            fs::remove_dir_all(self.path)?;
        }
        Ok(())
    }

    fn verify(&self) -> io::Result<()> {
        if !self.path.symlink_metadata()?.is_dir()
            || has_empty_directory(&self.path, true)?
            || git_metadata(&self.path)? != self.metadata
            || git(&self.path, &["ls-files", "-v", "-z"])?
                .split(|b| *b == 0)
                .any(|entry| !entry.is_empty() && !entry.starts_with(b"H "))
            || git(&self.path, &["ls-files", "--stage", "-z"])?
                .split(|b| *b == 0)
                .any(|entry| entry.starts_with(b"160000 "))
            || git(&self.path, &["rev-parse", "HEAD"])? != format!("{}\n", self.revision).as_bytes()
            || !git(
                &self.path,
                &[
                    "status",
                    "--porcelain=v1",
                    "--untracked-files=all",
                    "--ignored",
                    "--ignore-submodules=none",
                ],
            )?
            .is_empty()
        {
            return Err(invalid());
        }
        Ok(())
    }
}

fn has_empty_directory(path: &Path, root: bool) -> io::Result<bool> {
    let mut empty = true;
    for child in fs::read_dir(path)? {
        let child = child?;
        empty = false;
        if !(root && child.file_name() == ".git")
            && child.file_type()?.is_dir()
            && has_empty_directory(&child.path(), false)?
        {
            return Ok(true);
        }
    }
    Ok(empty && !root)
}

fn git_metadata(path: &Path) -> io::Result<[u8; 32]> {
    let directory = path.join(".git");
    if !fs::symlink_metadata(&directory)?.is_dir() {
        return Err(invalid());
    }
    let config = directory.join("config");
    if !fs::symlink_metadata(&config)?.is_file() {
        return Err(invalid());
    }
    for name in [
        "commondir",
        "config.worktree",
        "objects/info/alternates",
        "info/attributes",
        "info/sparse-checkout",
        "refs/replace",
        "info/grafts",
    ] {
        if fs::symlink_metadata(directory.join(name)).is_ok() {
            return Err(invalid());
        }
    }
    let hooks = directory.join("hooks");
    match hooks.symlink_metadata() {
        Ok(metadata) if metadata.is_dir() && fs::read_dir(hooks)?.next().is_none() => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => return Err(invalid()),
    }
    let mut digest = Sha256::new();
    hash_metadata_tree(&directory, &mut digest)?;
    Ok(digest.finalize().into())
}

fn hash_metadata_tree(directory: &Path, digest: &mut Sha256) -> io::Result<()> {
    let mut entries = fs::read_dir(directory)?.collect::<io::Result<Vec<_>>>()?;
    entries.sort_unstable_by_key(|entry| entry.file_name());
    digest.update(entries.len().to_le_bytes());
    for entry in entries {
        let name = entry.file_name();
        let name = name.as_encoded_bytes();
        digest.update(name.len().to_le_bytes());
        digest.update(name);
        let metadata = entry.path().symlink_metadata()?;
        digest.update(metadata.mode().to_le_bytes());
        if metadata.is_dir() {
            hash_metadata_tree(&entry.path(), digest)?;
        } else if metadata.is_file() && metadata.nlink() == 1 {
            let mut file_hash = Sha256::new();
            io::copy(&mut File::open(entry.path())?, &mut file_hash)?;
            digest.update(file_hash.finalize());
        } else {
            return Err(invalid());
        }
    }
    Ok(())
}

fn utf8(path: &Path) -> io::Result<&str> {
    path.to_str().ok_or_else(invalid)
}

fn git(path: &Path, args: &[&str]) -> io::Result<Vec<u8>> {
    let output = Command::new("/usr/bin/git")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .current_dir(path)
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "submodule.recurse=false",
            "-c",
            "protocol.file.allow=always",
            "-c",
            "protocol.ext.allow=never",
        ])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(invalid());
    }
    Ok(output.stdout)
}
