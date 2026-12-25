//! Private, owner-verified, symlink-safe filesystem helpers and advisory locks.

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::Path,
    thread,
    time::{Duration, Instant},
};

use serde_json::Value;
use tempfile::NamedTempFile;
use tixology_turn_policy::parse_unique_json;

use crate::{RuntimeResult, TurnRuntimeError};

pub fn current_uid() -> u32 {
    unsafe { libc::geteuid() }
}

pub fn ensure_private_dir(path: &Path) -> RuntimeResult<()> {
    if !path.is_absolute() {
        return Err(TurnRuntimeError::new(
            "non_absolute_path",
            "private directory path must be absolute",
        ));
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() {
        return Err(TurnRuntimeError::new(
            "not_private_dir",
            "path is not a directory",
        ));
    }
    if meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(TurnRuntimeError::new(
            "insecure_dir",
            "receipt directory is not private",
        ));
    }
    Ok(())
}

pub fn open_private_read(path: &Path, limit: usize) -> RuntimeResult<Vec<u8>> {
    if !path.is_absolute() {
        return Err(TurnRuntimeError::new(
            "non_absolute_path",
            "receipt path is not absolute",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| TurnRuntimeError::new("invalid_path", "path has no parent"))?;
    ensure_private_dir(parent)?;

    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(TurnRuntimeError::new(
            "insecure_file",
            "receipt file is not private",
        ));
    }
    let mut buf = Vec::new();
    let mut limited = (&mut file).take((limit + 1) as u64);
    limited.read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(TurnRuntimeError::new(
            "file_too_large",
            "receipt exceeds its size limit",
        ));
    }
    Ok(buf)
}

pub fn open_private_rw(path: &Path) -> RuntimeResult<File> {
    if !path.is_absolute() {
        return Err(TurnRuntimeError::new(
            "non_absolute_path",
            "private file path must be absolute",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| TurnRuntimeError::new("invalid_path", "path has no parent"))?;
    ensure_private_dir(parent)?;

    let mut opts = OpenOptions::new();
    opts.read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != current_uid() || meta.mode() & 0o077 != 0 {
        return Err(TurnRuntimeError::new(
            "insecure_file",
            "private file is not user-owned with 0600 permissions",
        ));
    }
    Ok(file)
}

pub fn read_private_json(path: &Path, limit: usize) -> RuntimeResult<Value> {
    let raw = open_private_read(path, limit)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| TurnRuntimeError::new("invalid_utf8", "receipt is not valid UTF-8"))?;
    parse_unique_json(text).map_err(Into::into)
}

pub fn read_private_json_object(path: &Path, limit: usize) -> RuntimeResult<Value> {
    let value = read_private_json(path, limit)?;
    if !value.is_object() {
        return Err(TurnRuntimeError::new(
            "invalid_receipt",
            "invalid assignment receipt",
        ));
    }
    Ok(value)
}

pub fn sync_directory(dir: &Path) -> RuntimeResult<()> {
    let mut opts = OpenOptions::new();
    opts.read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC);
    if let Ok(fd) = opts.open(dir) {
        let _ = fd.sync_all();
    }
    Ok(())
}

pub fn write_private_atomic(path: &Path, bytes: &[u8]) -> RuntimeResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| TurnRuntimeError::new("invalid_path", "path has no parent"))?;
    ensure_private_dir(parent)?;
    let mut draft = NamedTempFile::new_in(parent)?;
    {
        use std::os::unix::fs::PermissionsExt;
        draft
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    draft.write_all(bytes)?;
    draft.flush()?;
    draft.as_file().sync_all()?;
    draft.persist(path).map_err(|err| err.error)?;
    sync_directory(parent)?;
    Ok(())
}

pub fn write_private_exclusive(path: &Path, bytes: &[u8]) -> RuntimeResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| TurnRuntimeError::new("invalid_path", "path has no parent"))?;
    ensure_private_dir(parent)?;
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let mut file = opts.open(path)?;
    file.write_all(bytes)?;
    file.flush()?;
    file.sync_all()?;
    sync_directory(parent)?;
    Ok(())
}

pub fn touch_private(path: &Path) -> RuntimeResult<()> {
    let parent = path
        .parent()
        .ok_or_else(|| TurnRuntimeError::new("invalid_path", "path has no parent"))?;
    ensure_private_dir(parent)?;
    let mut opts = OpenOptions::new();
    opts.write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let _file = opts.open(path)?;
    Ok(())
}

/// Acquire an exclusive non-blocking `flock` with polling up to `timeout`.
pub fn flock_exclusive_timeout(file: &File, timeout: Duration) -> RuntimeResult<()> {
    let fd = file.as_raw_fd();
    let deadline = Instant::now() + timeout;
    loop {
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EWOULDBLOCK) && err.raw_os_error() != Some(libc::EAGAIN)
        {
            return Err(err.into());
        }
        if Instant::now() >= deadline {
            return Err(TurnRuntimeError::new(
                "lock_timeout",
                "lock contention timed out",
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

pub fn hardlink_no_replace(path: &Path, bytes: &[u8]) -> RuntimeResult<bool> {
    let parent = path
        .parent()
        .ok_or_else(|| TurnRuntimeError::new("invalid_path", "path has no parent"))?;
    ensure_private_dir(parent)?;
    let mut draft = NamedTempFile::new_in(parent)?;
    {
        use std::os::unix::fs::PermissionsExt;
        draft
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    draft.write_all(bytes)?;
    draft.flush()?;
    draft.as_file().sync_all()?;
    match fs::hard_link(draft.path(), path) {
        Ok(()) => {
            sync_directory(parent)?;
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(err) => Err(err.into()),
    }
}
