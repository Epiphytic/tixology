use std::{
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

use crate::{Anchor, Error, Result, hex_id, store::snapshot_digest};

const MAX_SNAPSHOT: usize = 3 * 1024 * 1024;
const MAX_CANDIDATES: usize = 16;
const MAX_MUTATION_CANDIDATES: usize = MAX_CANDIDATES - 1;

type FileId = (u64, u64);

pub(crate) struct Store {
    root: PathBuf,
    directory: File,
    _lock: File,
    snapshot_id: Option<FileId>,
}

impl Store {
    pub(crate) fn lock(root: &Path) -> Result<Self> {
        if !root.is_absolute()
            || root.canonicalize().map_err(|_| Error::Invalid)?.as_os_str() != root.as_os_str()
        {
            return Err(Error::Invalid);
        }
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(root)
            .map_err(|_| Error::Storage)?;
        let info = directory.metadata().map_err(|_| Error::Storage)?;
        if info.uid() != uid() || info.mode() & 0o7777 != 0o700 {
            return Err(Error::Invalid);
        }
        for ancestor in root.ancestors().skip(1) {
            let info = fs::symlink_metadata(ancestor).map_err(|_| Error::Invalid)?;
            if !info.is_dir()
                || (info.uid() != uid() && info.uid() != 0)
                || (info.mode() & 0o022 != 0 && (info.uid() != 0 || info.mode() & 0o1000 == 0))
            {
                return Err(Error::Invalid);
            }
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(root.join("lock"))
            .map_err(|_| Error::Storage)?;
        if !private(&lock.metadata().map_err(|_| Error::Storage)?) {
            return Err(Error::Invalid);
        }
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(Error::Busy),
            Err(std::fs::TryLockError::Error(_)) => return Err(Error::Storage),
        }
        Ok(Self {
            root: root.to_owned(),
            directory,
            _lock: lock,
            snapshot_id: None,
        })
    }

    pub(crate) fn read(&mut self) -> Result<Option<Vec<u8>>> {
        let active = self.root.join("state.json");
        let found = read_snapshot(&active)?;
        self.snapshot_id = found.as_ref().map(|(_, identity)| *identity);
        Ok(found.map(|(bytes, _)| bytes))
    }

    pub(crate) fn read_candidate(&self, anchor: &Anchor) -> Result<Option<(Vec<u8>, FileId)>> {
        read_snapshot(&self.candidate(anchor))
    }

    pub(crate) fn has_candidate(&self) -> Result<bool> {
        Ok(!self.candidates()?.is_empty())
    }

    pub(crate) fn at_candidate_pressure(&self) -> Result<bool> {
        Ok(self.candidates()?.len() >= MAX_MUTATION_CANDIDATES)
    }

    /// Persist the next bytes without replacing the current active snapshot.
    pub(crate) fn stage(&self, bytes: &[u8], next: &Anchor) -> Result<FileId> {
        self.stage_at_limit(bytes, next, MAX_MUTATION_CANDIDATES)
    }

    /// The final slot is reserved for the deterministic recovery successor.
    pub(crate) fn stage_recovery(&self, bytes: &[u8], next: &Anchor) -> Result<FileId> {
        self.stage_at_limit(bytes, next, MAX_CANDIDATES)
    }

    fn stage_at_limit(&self, bytes: &[u8], next: &Anchor, limit: usize) -> Result<FileId> {
        self.check_active()?;
        if bytes.len() > MAX_SNAPSHOT {
            return Err(Error::Capacity);
        }
        let candidate = self.candidate(next);
        if let Some((existing, identity)) = read_snapshot(&candidate)? {
            if existing != bytes {
                return Err(Error::Integrity);
            }
            // A prior write of these exact bytes may have failed before its
            // directory sync. Reestablish durability before requesting CAS.
            let file = open_snapshot(&candidate)?.ok_or(Error::Integrity)?;
            let info = file.metadata().map_err(|_| Error::Storage)?;
            if !private(&info) || file_id(&info) != identity {
                return Err(Error::Integrity);
            }
            file.sync_all().map_err(|_| Error::Storage)?;
            self.sync()?;
            return Ok(identity);
        }
        if self.candidates()?.len() >= limit {
            return Err(Error::Storage);
        }
        let mut file = tempfile::Builder::new()
            .prefix(".pool-")
            .permissions(Permissions::from_mode(0o600))
            .tempfile_in(&self.root)
            .map_err(|_| Error::Storage)?;
        file.write_all(bytes).map_err(|_| Error::Storage)?;
        file.as_file().sync_all().map_err(|_| Error::Storage)?;
        let identity = file_id(&file.as_file().metadata().map_err(|_| Error::Storage)?);
        file.persist_noclobber(candidate)
            .map_err(|_| Error::Storage)?;
        self.sync()?;
        Ok(identity)
    }

    /// Promote a candidate only once the external anchor confirms it.
    pub(crate) fn promote(&mut self, anchor: &Anchor, identity: FileId) -> Result<()> {
        self.check_active()?;
        let candidate = self.candidate(anchor);
        let (bytes, found) = read_snapshot(&candidate)?.ok_or(Error::Integrity)?;
        if found != identity || snapshot_digest(&bytes) != anchor.snapshot_digest {
            return Err(Error::Integrity);
        }
        fs::rename(candidate, self.root.join("state.json")).map_err(|_| Error::Storage)?;
        self.sync()?;
        self.snapshot_id = Some(identity);
        Ok(())
    }

    /// Candidates for a sequence already settled by the external CAS
    /// cannot win a later CAS, even if their original RPC is delayed.
    pub(crate) fn prune(&self, sequence: u64) -> Result<()> {
        self.check_active()?;
        let mut changed = false;
        for (candidate_seq, path) in self.candidates()? {
            if candidate_seq <= sequence && path_identity(&path)?.is_some() {
                fs::remove_file(path).map_err(|_| Error::Storage)?;
                changed = true;
            }
        }
        if changed {
            self.sync()?;
        }
        Ok(())
    }

    fn candidate(&self, anchor: &Anchor) -> PathBuf {
        self.root.join(format!(
            "pending-{}-{}.json",
            anchor.sequence,
            hex::encode(anchor.snapshot_digest)
        ))
    }

    fn candidates(&self) -> Result<Vec<(u64, PathBuf)>> {
        let mut candidates = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|_| Error::Storage)? {
            let entry = entry.map_err(|_| Error::Storage)?;
            if let Some(sequence) = candidate_sequence(&entry.file_name()) {
                candidates.push((sequence, entry.path()));
                if candidates.len() > MAX_CANDIDATES {
                    return Err(Error::Integrity);
                }
            }
        }
        Ok(candidates)
    }

    fn sync(&self) -> Result<()> {
        self.directory.sync_all().map_err(|_| Error::Storage)
    }

    fn check_active(&self) -> Result<()> {
        let directory = self.directory.metadata().map_err(|_| Error::Storage)?;
        let named = fs::symlink_metadata(&self.root).map_err(|_| Error::Storage)?;
        if !named.is_dir()
            || file_id(&directory) != file_id(&named)
            || path_identity(&self.root.join("state.json"))? != self.snapshot_id
        {
            return Err(Error::Integrity);
        }
        Ok(())
    }
}

fn candidate_sequence(name: &std::ffi::OsStr) -> Option<u64> {
    let name = name
        .to_str()?
        .strip_prefix("pending-")?
        .strip_suffix(".json")?;
    let (sequence, digest) = name.split_once('-')?;
    let parsed: u64 = sequence.parse().ok()?;
    (parsed != 0 && parsed.to_string() == sequence && hex_id(digest, 64)).then_some(parsed)
}

fn open_snapshot(path: &Path) -> Result<Option<File>> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Error::Storage),
    }
}

fn read_snapshot(path: &Path) -> Result<Option<(Vec<u8>, FileId)>> {
    let Some(file) = open_snapshot(path)? else {
        return Ok(None);
    };
    let info = file.metadata().map_err(|_| Error::Storage)?;
    if !private(&info) || info.len() > MAX_SNAPSHOT as u64 {
        return Err(Error::Integrity);
    }
    let mut bytes = Vec::new();
    file.take(MAX_SNAPSHOT as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    if bytes.len() > MAX_SNAPSHOT {
        return Err(Error::Integrity);
    }
    Ok(Some((bytes, file_id(&info))))
}

fn path_identity(path: &Path) -> Result<Option<FileId>> {
    match fs::symlink_metadata(path) {
        Ok(info) if private(&info) => Ok(Some(file_id(&info))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        _ => Err(Error::Integrity),
    }
}

fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
}

fn private(info: &Metadata) -> bool {
    info.is_file() && info.uid() == uid() && info.mode() & 0o7777 == 0o600 && info.nlink() == 1
}

fn file_id(info: &Metadata) -> FileId {
    (info.dev(), info.ino())
}
