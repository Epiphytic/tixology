use std::{
    fs::{self, OpenOptions},
    io::Read,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
};

use serde::Deserialize;

use crate::{Error, Result};

const POLICY_BYTES: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ClientPolicy {
    pub(crate) socket: PathBuf,
    pub(crate) assignment: u64,
}

pub(crate) fn load(path: &Path) -> Result<ClientPolicy> {
    directory(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Invalid)?;
    let info = file.metadata().map_err(|_| Error::Invalid)?;
    if !info.is_file() || info.uid() != uid() || info.nlink() != 1 || info.mode() & 0o7777 != 0o600
    {
        return Err(Error::Invalid);
    }
    let mut bytes = Vec::new();
    file.take(POLICY_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Invalid)?;
    if bytes.len() > POLICY_BYTES {
        return Err(Error::Invalid);
    }
    let policy: ClientPolicy = serde_json::from_slice(&bytes).map_err(|_| Error::Invalid)?;
    if policy.assignment == 0 {
        return Err(Error::Invalid);
    }
    Ok(policy)
}

pub(crate) fn bind(path: &Path) -> Result<UnixListener> {
    directory(path)?;
    let listener = UnixListener::bind(path).map_err(|_| Error::Unavailable)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| Error::Unavailable)?;
    socket_identity(path)?;
    Ok(listener)
}

pub(crate) fn socket_identity(path: &Path) -> Result<(u64, u64)> {
    directory(path)?;
    let info = fs::symlink_metadata(path).map_err(|_| Error::Unavailable)?;
    if !info.file_type().is_socket() || info.uid() != uid() || info.mode() & 0o7777 != 0o600 {
        return Err(Error::Invalid);
    }
    Ok((info.dev(), info.ino()))
}

fn directory(path: &Path) -> Result<()> {
    let directory = path
        .parent()
        .filter(|_| path.is_absolute())
        .ok_or(Error::Invalid)?;
    if directory
        .canonicalize()
        .map_err(|_| Error::Invalid)?
        .as_os_str()
        != directory.as_os_str()
    {
        return Err(Error::Invalid);
    }
    let info = fs::symlink_metadata(directory).map_err(|_| Error::Invalid)?;
    if !info.is_dir() || info.uid() != uid() || info.mode() & 0o7777 != 0o700 {
        return Err(Error::Invalid);
    }
    for ancestor in directory.ancestors().skip(1) {
        let info = fs::symlink_metadata(ancestor).map_err(|_| Error::Invalid)?;
        if !info.is_dir()
            || (info.uid() != uid() && info.uid() != 0)
            || (info.mode() & 0o022 != 0 && (info.uid() != 0 || info.mode() & 0o1000 == 0))
        {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
}
