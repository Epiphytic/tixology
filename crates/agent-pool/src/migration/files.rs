use std::{
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::{Error, Result};

use super::{Owner, OwnershipAnchor, State};

const MAX_RECORD: u64 = 32 * 1024;
const BARRIER: &str = "managed-owner.json";
const STATE: &str = "scheduler-owner.json";
const GUARDIAN: &str = "guardian-owner.json";

#[derive(Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Barrier {
    version: u8,
}

pub(super) struct Files {
    root: PathBuf,
    slot: PathBuf,
    root_id: (u64, u64),
    slot_id: (u64, u64),
}

impl Files {
    pub(super) fn open(root: &Path, number: u16) -> Result<Self> {
        let slot = root.join(format!("slot-{number}"));
        if !root.is_absolute()
            || root.canonicalize().map_err(|_| Error::Invalid)?.as_os_str() != root.as_os_str()
        {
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
        Ok(Self {
            root: root.to_owned(),
            root_id: directory_id(root)?,
            slot_id: directory_id(&slot)?,
            slot,
        })
    }

    pub(super) fn transition_locks(&self) -> Result<(File, File)> {
        let guardian = lock(&self.root.join("guardian.lock"))?;
        let launch = self.launch_lock()?;
        Ok((guardian, launch))
    }

    pub(super) fn launch_lock(&self) -> Result<File> {
        let launch = lock(&self.slot.join("launch.lock"))?;
        if self.root_id != directory_id(&self.root)? || self.slot_id != directory_id(&self.slot)? {
            return Err(Error::Integrity);
        }
        Ok(launch)
    }

    pub(super) fn state(&self) -> Result<State> {
        let state = read::<State>(&self.slot.join(STATE))?;
        if state.as_ref().is_some_and(State::empty) {
            return Err(Error::Integrity);
        }
        Ok(state.unwrap_or_default())
    }

    pub(super) fn write_state(&self, state: &State) -> Result<()> {
        publish(&self.slot.join(STATE), state)
    }

    pub(super) fn barrier(&self) -> Result<bool> {
        match read::<Barrier>(&self.slot.join(BARRIER))? {
            None => Ok(false),
            Some(Barrier { version: 1 }) => Ok(true),
            _ => Err(Error::Integrity),
        }
    }

    pub(super) fn block_guardian(&self) -> Result<()> {
        if !self.barrier()? {
            publish(&self.slot.join(BARRIER), &Barrier { version: 1 })?;
        }
        Ok(())
    }

    pub(super) fn guardian_projection(&self) -> Result<Option<OwnershipAnchor>> {
        let proof = read::<OwnershipAnchor>(&self.slot.join(GUARDIAN))?;
        if proof.as_ref().is_some_and(|anchor| {
            !anchor.valid() || anchor.owner != Owner::Guardian || anchor.epoch == 0
        }) {
            return Err(Error::Integrity);
        }
        Ok(proof)
    }

    pub(super) fn hand_back(&self, anchor: &OwnershipAnchor) -> Result<()> {
        if !self.barrier()? {
            return Err(Error::Integrity);
        }
        match self.guardian_projection()? {
            Some(existing) if &existing == anchor => {}
            Some(existing) if existing.epoch >= anchor.epoch => return Err(Error::Integrity),
            _ => publish(&self.slot.join(GUARDIAN), anchor)?,
        }
        fs::remove_file(self.slot.join(BARRIER)).map_err(|_| Error::Storage)?;
        sync(&self.slot)
    }
}

fn directory_id(path: &Path) -> Result<(u64, u64)> {
    let info = fs::symlink_metadata(path).map_err(|_| Error::Invalid)?;
    if !info.is_dir() || info.uid() != uid() || info.mode() & 0o022 != 0 {
        return Err(Error::Invalid);
    }
    Ok((info.dev(), info.ino()))
}

fn lock(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Invalid)?;
    let info = file.metadata().map_err(|_| Error::Storage)?;
    if !owned_file(&info) || info.mode() & 0o022 != 0 {
        return Err(Error::Invalid);
    }
    // SAFETY: The file owns a valid descriptor. Its drop releases the flock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return if std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
            Err(Error::Busy)
        } else {
            Err(Error::Storage)
        };
    }
    let named = fs::symlink_metadata(path).map_err(|_| Error::Integrity)?;
    if !owned_file(&named) || (named.dev(), named.ino()) != (info.dev(), info.ino()) {
        return Err(Error::Integrity);
    }
    Ok(file)
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Integrity),
    };
    let info = file.metadata().map_err(|_| Error::Storage)?;
    if !owned_file(&info) || info.mode() & 0o7777 != 0o600 || info.len() > MAX_RECORD {
        return Err(Error::Integrity);
    }
    let mut bytes = Vec::new();
    file.take(MAX_RECORD + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    if bytes.len() as u64 > MAX_RECORD {
        return Err(Error::Integrity);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| Error::Integrity)
}

fn publish(path: &Path, value: &impl Serialize) -> Result<()> {
    let dir = path.parent().ok_or(Error::Invalid)?;
    let bytes = serde_json::to_vec(value).map_err(|_| Error::Storage)?;
    if bytes.len() as u64 > MAX_RECORD {
        return Err(Error::Capacity);
    }
    let mut file = tempfile::Builder::new()
        .prefix(".scheduler-")
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(dir)
        .map_err(|_| Error::Storage)?;
    file.write_all(&bytes).map_err(|_| Error::Storage)?;
    file.as_file().sync_all().map_err(|_| Error::Storage)?;
    file.persist(path).map_err(|_| Error::Storage)?;
    sync(dir)
}

fn sync(dir: &Path) -> Result<()> {
    File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|_| Error::Storage)
}

fn owned_file(info: &Metadata) -> bool {
    info.is_file() && info.uid() == uid() && info.nlink() == 1
}

fn uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no memory preconditions.
    unsafe { libc::geteuid() }
}
