use std::{
    fs::{self, File, OpenOptions},
    io,
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
};

use crate::{
    Result,
    files::{Root, existing, private_file},
};

const PAUSE: &str = "recovery.paused";
const RECOVERY_LOCK: &str = "recovery.lock";

fn lock(path: &Path, mode: libc::c_int, create: bool) -> Result<Option<File>> {
    let file = match OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if !create && error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    private_file(&file.metadata()?)?;
    // flock is nonblocking. The returned descriptor owns the lock.
    if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(Some(file))
}

pub fn exclusive(root: &Root) -> Result<File> {
    lock(&root.path().join(RECOVERY_LOCK), libc::LOCK_EX, true)?
        .ok_or_else(|| "cannot acquire recovery lock".into())
}

pub fn inspect_lock(root: &Root) -> Result<Option<File>> {
    lock(&root.path().join(RECOVERY_LOCK), libc::LOCK_SH, false)
}

pub fn daemon_held(root: &Root) -> Result<bool> {
    match lock(&root.path().join("daemon.lock"), libc::LOCK_EX, false) {
        Ok(_) => Ok(false),
        Err(error)
            if error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == io::ErrorKind::WouldBlock) =>
        {
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

pub fn paused(root: &Root) -> Result<bool> {
    if let Some(metadata) = existing(&root.path().join(PAUSE))? {
        private_file(&metadata)?;
        if metadata.len() != 0 {
            return Err("invalid recovery pause marker".into());
        }
        return Ok(true);
    }
    Ok(false)
}

pub fn require_pause(root: &Root) -> Result<()> {
    if !paused(root)? {
        return Err("pause the daemon before this recovery operation".into());
    }
    Ok(())
}

pub fn write_gate(root: &Root) -> Result<File> {
    let guard = lock(&root.path().join(RECOVERY_LOCK), libc::LOCK_SH, true)?
        .ok_or("cannot acquire recovery lock")?;
    if paused(root)? {
        return Err("daemon is paused for recovery".into());
    }
    Ok(guard)
}

/// Caller holds the exclusive recovery lock.
pub fn set_paused(root: &Root, enable: bool) -> Result<()> {
    let path = root.path().join(PAUSE);
    match (enable, paused(root)?) {
        (true, false) => {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?
                .sync_all()?;
        }
        (false, true) => fs::remove_file(path)?,
        _ => return Ok(()),
    }
    File::open(root.path())?.sync_all()?;
    Ok(())
}
