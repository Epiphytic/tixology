use std::{
    fs::{self, File, OpenOptions},
    io::{self, Error, ErrorKind},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
};
pub use tixology::execution_capabilities::environment::Isolation;
mod reservation;
pub use reservation::ReservedAssignment;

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
    config: Vec<u8>,
    local: LocalWorkspace,
    _lock: Option<File>,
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
            LocalWorkspace::Worktree => (
                tempfile::Builder::new()
                    .prefix("assignment-")
                    .tempdir_in(&self.root)?
                    .keep(),
                None,
            ),
        };
        let config = if !path.join(".git").exists() {
            let dir = utf8(&path)?;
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
            git(&path, &["remote", "remove", "origin"])?;
            git(&path, &["checkout", "--detach", revision, "--"])?;
            let config = read_config(&path)?;
            if lock.is_some() {
                fs::write(self.root.join("process-config"), &config)?;
            }
            config
        } else {
            fs::read(self.root.join("process-config"))?
        };
        let workspace = AssignmentWorkspace {
            path,
            revision: revision.into(),
            config,
            local,
            _lock: lock,
        };
        workspace.verify()?;
        Ok(workspace)
    }
}

impl AssignmentWorkspace {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Call after every assignment process has exited. Preserve changed checkouts.
    pub fn finish(self) -> io::Result<()> {
        self.verify()?;
        if matches!(self.local, LocalWorkspace::Worktree) {
            fs::remove_dir_all(self.path)?;
        }
        Ok(())
    }

    fn verify(&self) -> io::Result<()> {
        if read_config(&self.path)? != self.config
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

fn read_config(path: &Path) -> io::Result<Vec<u8>> {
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
    fs::read(config)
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
