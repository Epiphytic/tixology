//! An enrollment generation for Git administrative directories without birth time.
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::Path,
};

use crate::failure;

use super::Result;

pub(super) const MARKER: &str = "tixology-worktree-enrollment";
const PREFIX: &[u8] = b"v1:";
const MAX_BYTES: u64 = 68;

pub(super) fn read(dir: &Path) -> Result<Option<[u8; 32]>> {
    let invalid = || crate::input_error("invalid Git worktree enrollment marker");
    let path = dir.join(MARKER);
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(not(unix))]
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => {}
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        _ => return Err(invalid()),
    }
    let marker = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(invalid()),
    };
    let metadata = marker.metadata().map_err(|_| invalid())?;
    if !metadata.is_file() {
        return Err(invalid());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid only queries the current process.
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o7777 != 0o600 {
            return Err(invalid());
        }
    }
    let mut bytes = Vec::new();
    marker
        .take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    let encoded = bytes
        .strip_prefix(PREFIX)
        .and_then(|value| value.strip_suffix(b"\n"))
        .filter(|value| {
            value.len() == 64
                && value
                    .iter()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        })
        .ok_or_else(invalid)?;
    let mut generation = [0; 32];
    hex::decode_to_slice(encoded, &mut generation).map_err(|_| invalid())?;
    Ok(Some(generation))
}

pub(super) fn ensure(dir: &Path) -> Result<()> {
    if read(dir)?.is_none() {
        let mut generation = [0; 32];
        getrandom::fill(&mut generation)
            .map_err(|_| failure("could not generate Git worktree enrollment marker"))?;
        let mut staged = tempfile::Builder::new()
            .prefix(".tixology-worktree-enrollment-")
            .tempfile_in(dir)
            .map_err(failure)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            staged
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(failure)?;
        }
        writeln!(staged, "v1:{}", hex::encode(generation)).map_err(failure)?;
        staged.as_file().sync_all().map_err(failure)?;
        match fs::hard_link(staged.path(), dir.join(MARKER)) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(failure(error)),
        }
    }

    // A concurrent enrollment may observe the link before its creator synced
    // the directory. Every caller persists the winning marker before proceeding.
    File::open(dir)
        .and_then(|directory| directory.sync_all())
        .map_err(failure)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_enrollers_reuse_the_winning_marker() {
        let directory = tempfile::tempdir().unwrap();
        let gate = std::sync::Barrier::new(8);
        let generations = std::thread::scope(|thread| {
            let readers: Vec<_> = (0..8)
                .map(|_| {
                    thread.spawn(|| {
                        gate.wait();
                        ensure(directory.path()).unwrap();
                        read(directory.path()).unwrap().unwrap()
                    })
                })
                .collect();
            readers
                .into_iter()
                .map(|reader| reader.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert!(
            generations
                .iter()
                .all(|generation| generation == &generations[0])
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
        ensure(directory.path()).unwrap();
        assert_eq!(read(directory.path()).unwrap(), Some(generations[0]));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_a_link_or_nonprivate_or_invalid_marker() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(MARKER);
        let target = directory.path().join("other");
        fs::write(&target, format!("v1:{}\n", "a".repeat(64))).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&target, &path).unwrap();
        assert!(read(directory.path()).is_err());
        assert!(ensure(directory.path()).is_err());
        assert!(path.is_symlink());
        fs::remove_file(&path).unwrap();
        fs::rename(&target, &path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read(directory.path()).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, format!("v1:{}\n", "A".repeat(64))).unwrap();
        assert!(read(directory.path()).is_err());
        fs::write(&path, vec![b'a'; 500]).unwrap();
        assert!(read(directory.path()).is_err());
    }
}
