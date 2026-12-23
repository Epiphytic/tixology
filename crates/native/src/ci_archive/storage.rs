use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use tixology_ticket_archive::{ArchiveError, ci_log::LogStore};

const KEY_FILE: &str = "keys-v1";
const PREFIX: &str = "ci-log-";

pub(super) struct Directory {
    path: PathBuf,
    identity: (u64, u64),
    uid: u32,
}

impl Directory {
    pub(super) fn open(path: &Path, database: &Path) -> io::Result<Self> {
        let path = path.canonicalize()?;
        let database = database.canonicalize()?;
        if path.starts_with(&database) || database.starts_with(&path) {
            return Err(io::Error::other(
                "CI archive directory must be separate from project databases",
            ));
        }
        let uid = unsafe { libc::geteuid() };
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o7777 != 0o700 {
            return Err(io::Error::other(
                "CI archive directory must be owned and mode 0700",
            ));
        }
        for directory in path.ancestors().skip(1) {
            let metadata = fs::metadata(directory)?;
            if (metadata.uid() != uid && metadata.uid() != 0)
                || (metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0)
            {
                return Err(io::Error::other("unsafe CI archive directory ancestry"));
            }
        }
        Ok(Self {
            path,
            identity: (metadata.dev(), metadata.ino()),
            uid,
        })
    }

    fn directory(&self) -> io::Result<File> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&self.path)?;
        let metadata = directory.metadata()?;
        if (metadata.dev(), metadata.ino()) != self.identity
            || metadata.uid() != self.uid
            || metadata.mode() & 0o7777 != 0o700
        {
            return Err(io::Error::other("CI archive directory changed"));
        }
        Ok(directory)
    }

    fn read(&self, name: &str, limit: usize) -> io::Result<Vec<u8>> {
        self.directory()?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.path.join(name))?;
        let metadata = file.metadata()?;
        self.verify_file(&metadata)?;
        if metadata.len() > limit as u64 {
            return Err(io::Error::other("CI archive object exceeds its size limit"));
        }
        let mut bytes = Vec::new();
        file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(io::Error::other("CI archive object exceeds its size limit"));
        }
        Ok(bytes)
    }

    fn verify_file(&self, metadata: &Metadata) -> io::Result<()> {
        if !metadata.is_file()
            || metadata.uid() != self.uid
            || metadata.nlink() != 1
            || metadata.mode() & 0o7777 != 0o600
        {
            return Err(io::Error::other("invalid private CI archive file"));
        }
        Ok(())
    }

    fn insert(&self, name: &str, data: &[u8]) -> io::Result<()> {
        let dir = self.directory()?;
        let mut temp = tempfile::NamedTempFile::new_in(&self.path)?;
        temp.write_all(data)?;
        temp.as_file().sync_all()?;
        match temp.persist_noclobber(self.path.join(name)) {
            Ok(_) => {}
            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.error),
        }
        dir.sync_all()
    }

    fn fence(&self, name: &str) -> io::Result<()> {
        let dir = self.directory()?;
        let marker = tempfile::NamedTempFile::new_in(&self.path)?;
        marker.as_file().sync_all()?;
        // Replace the encrypted object atomically. Conditional writes cannot
        // recreate it, including writes that had already started.
        marker.persist(self.path.join(name))?;
        dir.sync_all()?;
        self.read(name, 0).map(|_| ())
    }

    pub(super) fn keys(&self) -> io::Result<Vec<u8>> {
        match self.read(KEY_FILE, 64) {
            Ok(bytes) => Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                for entry in self.path.read_dir()? {
                    if entry?.file_name().to_string_lossy().starts_with(PREFIX) {
                        return Err(io::Error::other("CI archive key is missing"));
                    }
                }
                let mut key = [0u8; 64];
                getrandom::fill(&mut key)
                    .map_err(|_| io::Error::other("CI archive entropy unavailable"))?;
                self.insert(KEY_FILE, &key)?;
                self.read(KEY_FILE, 64)
            }
            Err(error) => Err(error),
        }
    }

    pub(super) fn uploads(&self) -> LocalLog<'_> {
        LocalLog {
            directory: self,
            partition: "workspace-uploads".into(),
        }
    }

    pub(super) fn artifacts(&self) -> LocalLog<'_> {
        LocalLog {
            directory: self,
            partition: "workspace-artifacts".into(),
        }
    }

    pub(super) fn log(
        &self,
        scope: &tixology_ticket_archive::ci_log::RunScope,
    ) -> Result<LocalLog<'_>, ArchiveError> {
        Ok(LocalLog {
            directory: self,
            partition: scope.storage_partition()?,
        })
    }
}

pub(super) struct LocalLog<'a> {
    directory: &'a Directory,
    partition: String,
}

impl LocalLog<'_> {
    pub(super) fn fence(&self, key: &str) -> Result<(), ArchiveError> {
        self.directory
            .fence(&self.name(key)?)
            .map_err(|_| ArchiveError::Storage)
    }

    fn name(&self, key: &str) -> Result<String, ArchiveError> {
        let digest = key
            .strip_prefix("v1/")
            .filter(|value| {
                value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            })
            .ok_or(ArchiveError::Invalid)?;
        Ok(format!("{PREFIX}{}-{digest}", self.partition))
    }
}

impl LogStore for LocalLog<'_> {
    async fn put_if_absent(&self, key: &str, envelope: Vec<u8>) -> Result<(), ArchiveError> {
        self.directory
            .insert(&self.name(key)?, &envelope)
            .map_err(|_| ArchiveError::Storage)
    }

    async fn get(&self, key: &str, limit: usize) -> Result<Vec<u8>, ArchiveError> {
        self.directory
            .read(&self.name(key)?, limit)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::NotFound {
                    ArchiveError::Missing
                } else {
                    ArchiveError::Storage
                }
            })
    }

    async fn delete(&self, key: &str) -> Result<(), ArchiveError> {
        let dir = self
            .directory
            .directory()
            .map_err(|_| ArchiveError::Storage)?;
        match fs::remove_file(self.directory.path.join(self.name(key)?)) {
            Ok(()) => dir.sync_all().map_err(|_| ArchiveError::Storage),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(ArchiveError::Storage),
        }
    }
}
