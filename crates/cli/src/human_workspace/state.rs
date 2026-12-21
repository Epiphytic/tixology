use std::{
    fs::{File, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Binding, Branch, Error, Workspace};

const LIMIT: u64 = 512 * 1024;

#[derive(Clone)]
pub(super) struct Snapshot {
    path: PathBuf,
    digest: [u8; 32],
}

#[derive(Serialize)]
struct Saved<'a> {
    branch: Branch,
    alias: &'a str,
    binding: &'a Binding,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMount {
    branch: Branch,
    alias: String,
    binding: RawBinding,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBinding {
    origin: String,
    project: String,
    subtree: String,
    principal: String,
    grant: String,
}

fn private_parent(path: &Path) -> Result<&Path, Error> {
    let parent = path.parent().ok_or(Error::Storage)?;
    let metadata = parent.metadata().map_err(|_| Error::Storage)?;
    if !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
        || parent.canonicalize().map_err(|_| Error::Storage)? != parent
    {
        return Err(Error::Storage);
    }
    let uid = unsafe { libc::geteuid() };
    for ancestor in parent.ancestors().skip(1) {
        let metadata = ancestor.metadata().map_err(|_| Error::Storage)?;
        if (metadata.uid() != 0 && metadata.uid() != uid)
            || (metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0)
        {
            return Err(Error::Storage);
        }
    }
    Ok(parent)
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => Error::NotFound,
            _ => Error::Storage,
        })?;
    let metadata = file.metadata().map_err(|_| Error::Storage)?;
    if !metadata.is_file()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
    {
        return Err(Error::Storage);
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    if bytes.len() as u64 > LIMIT {
        return Err(Error::Storage);
    }
    Ok(bytes)
}

impl Workspace {
    /// Open a manifest in a canonical, owner-controlled private directory.
    pub fn reopen(path: &Path) -> Result<Self, Error> {
        private_parent(path)?;
        let bytes = read(path)?;
        let mounts: Vec<RawMount> = serde_json::from_slice(&bytes).map_err(|_| Error::Storage)?;
        let mut workspace = Self::default();
        for mount in mounts {
            let b = mount.binding;
            workspace.attach(
                mount.branch,
                &mount.alias,
                Binding::new(&b.origin, &b.project, &b.subtree, &b.principal, &b.grant)?,
            )?;
        }
        workspace.snapshot.replace(Some(Snapshot {
            path: path.into(),
            digest: Sha256::digest(&bytes).into(),
        }));
        Ok(workspace)
    }

    /// Write a complete manifest atomically. The trusted controller serializes writers.
    pub fn checkpoint(&self, path: &Path) -> Result<(), Error> {
        let parent = private_parent(path)?;
        let lock = File::open(parent).map_err(|_| Error::Storage)?;
        lock.try_lock().map_err(|_| Error::Conflict)?;
        let current = read(path);
        let snapshot = self.snapshot.borrow();
        let creating = match (snapshot.as_ref(), current) {
            (None, Err(Error::NotFound)) => true,
            (Some(expected), Ok(bytes))
                if expected.path == path
                    && expected.digest == <[u8; 32]>::from(Sha256::digest(&bytes)) =>
            {
                false
            }
            (_, Err(Error::Storage)) => return Err(Error::Storage),
            _ => return Err(Error::Conflict),
        };
        drop(snapshot);
        let mounts: Vec<_> = self
            .mounts
            .iter()
            .map(|((_, branch, alias), binding)| Saved {
                branch: *branch,
                alias,
                binding,
            })
            .collect();
        let bytes = serde_json::to_vec(&mounts).map_err(|_| Error::Storage)?;
        if bytes.len() as u64 > LIMIT {
            return Err(Error::Storage);
        }
        let mut staging = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o600))
            .tempfile_in(parent)
            .map_err(|_| Error::Storage)?;
        staging.write_all(&bytes).map_err(|_| Error::Storage)?;
        staging.as_file().sync_all().map_err(|_| Error::Storage)?;
        if creating {
            staging
                .persist_noclobber(path)
                .map_err(|_| Error::Storage)?;
        } else {
            staging.persist(path).map_err(|_| Error::Storage)?;
        }
        self.snapshot.replace(Some(Snapshot {
            path: path.into(),
            digest: Sha256::digest(&bytes).into(),
        }));
        File::open(parent)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| Error::Storage)
    }
}
