use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

use serde::{Serialize, de::DeserializeOwned};

use crate::{Error, Result};

const LIMIT: u64 = 8 * 1024 * 1024;

pub(super) struct Store {
    directory: PathBuf,
    _lock: File,
}

impl Store {
    pub(super) fn lock(path: &Path) -> Result<Self> {
        let uid = unsafe { libc::geteuid() };
        let metadata = fs::symlink_metadata(path)?;
        if !path.is_absolute()
            || fs::canonicalize(path)?.as_os_str() != path.as_os_str()
            || !metadata.is_dir()
            || metadata.uid() != uid
            || metadata.mode() & 0o7777 != 0o700
        {
            return Err(Error::Recovery);
        }
        for ancestor in path.ancestors().skip(1) {
            let info = fs::symlink_metadata(ancestor)?;
            if !info.is_dir()
                || (info.uid() != 0 && info.uid() != uid)
                || (info.mode() & 0o022 != 0 && (info.uid() != 0 || info.mode() & 0o1000 == 0))
            {
                return Err(Error::Recovery);
            }
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path.join("recovery.lock"))?;
        private(&lock)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(Error::Recovery);
        }
        Ok(Self {
            directory: path.into(),
            _lock: lock,
        })
    }

    pub(super) fn load<T: DeserializeOwned>(&self) -> Result<T> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.directory.join("handoff.json"))?;
        private(&file)?;
        let mut bytes = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > LIMIT {
            return Err(Error::Recovery);
        }
        serde_json::from_slice(&bytes).map_err(|_| Error::Recovery)
    }

    pub(super) fn save(&self, value: &impl Serialize, create: bool) -> Result<()> {
        let bytes = serde_json::to_vec(value).map_err(|_| Error::Recovery)?;
        if bytes.len() as u64 > LIMIT {
            return Err(Error::Recovery);
        }
        let mut file = tempfile::NamedTempFile::new_in(&self.directory)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        let path = self.directory.join("handoff.json");
        let result = if create {
            file.persist_noclobber(path)
        } else {
            file.persist(path)
        };
        result.map_err(|_| Error::Recovery)?;
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
}

fn private(file: &File) -> Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7777 != 0o600
        || meta.nlink() != 1
    {
        return Err(Error::Recovery);
    }
    Ok(())
}
