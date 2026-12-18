use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

use nix::unistd::{Uid, User};
use rustix::fs::{Mode, OFlags, open, openat};
use sha2::{Digest, Sha256};

use crate::{Definition, Error, Result, model::identifier};

const IMAGE_LIMIT: u64 = 16 * 1024 * 1024 * 1024;
const MOUNT_LIMIT: u64 = 16 * 1024 * 1024;

pub(crate) struct Materials {
    pub image: File,
    pub mounts: Vec<File>,
}

impl Materials {
    pub fn prepare(definition: &Definition) -> Result<Self> {
        let parent = definition.image.parent().ok_or(Error::Material)?;
        let name = definition.image.file_name().ok_or(Error::Material)?;
        if parent.join(name).as_os_str() != definition.image.as_os_str() {
            return Err(Error::Material);
        }
        let directory = directory(parent)?;
        let source = regular(&directory, name, false)?;
        let image = snapshot(source, definition.image_sha256, IMAGE_LIMIT)?;
        let mut mounts = Vec::new();
        if let Some(path) = &definition.export_root {
            let export = export_directory(path)?;
            for mount in &definition.mounts {
                if !identifier(&mount.source) {
                    return Err(Error::Material);
                }
                let source = regular(&export, std::ffi::OsStr::new(&mount.source), true)?;
                mounts.push(snapshot(source, mount.sha256, MOUNT_LIMIT)?);
            }
        }
        Ok(Self { image, mounts })
    }
}

fn directory(path: &Path) -> Result<File> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut fd = open("/", flags, Mode::empty()).map_err(|_| Error::Material)?;
    let mut normalized = PathBuf::from("/");
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(Error::Material);
    }
    for component in components {
        let Component::Normal(part) = component else {
            return Err(Error::Material);
        };
        normalized.push(part);
        fd = openat(&fd, part, flags, Mode::empty()).map_err(|_| Error::Material)?;
        let stat = rustix::fs::fstat(&fd).map_err(|_| Error::Material)?;
        let owner = stat.st_uid;
        let mode = stat.st_mode;
        let uid = rustix::process::geteuid().as_raw();
        if ![0, uid].contains(&owner) || (mode & 0o022 != 0 && !(owner == 0 && mode & 0o1000 != 0))
        {
            return Err(Error::Material);
        }
    }
    if normalized.as_os_str() != path.as_os_str() {
        return Err(Error::Material);
    }
    Ok(File::from(fd))
}

fn export_directory(path: &Path) -> Result<File> {
    let account_home = User::from_uid(Uid::effective())
        .map_err(|_| Error::Material)?
        .ok_or(Error::Material)?
        .dir;
    reject_home_overlap(path, &account_home)?;
    if let Some(home) = std::env::var_os("HOME") {
        reject_home_overlap(path, Path::new(&home))?;
    }
    let directory = directory(path)?;
    let metadata = directory.metadata().map_err(|_| Error::Material)?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o7777 != 0o700 {
        return Err(Error::Material);
    }
    Ok(directory)
}

fn reject_home_overlap(export: &Path, home: &Path) -> Result<()> {
    if !home.is_absolute() {
        return Err(Error::Material);
    }
    let home = home.canonicalize().map_err(|_| Error::Material)?;
    if home.starts_with(export) || export.starts_with(&home) {
        return Err(Error::Material);
    }
    Ok(())
}

fn regular(directory: &File, name: &std::ffi::OsStr, export: bool) -> Result<File> {
    let fd = openat(
        directory,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| Error::Material)?;
    let file = File::from(fd);
    let info = file.metadata().map_err(|_| Error::Material)?;
    let uid = rustix::process::geteuid().as_raw();
    if !info.is_file()
        || info.nlink() != 1
        || info.mode() & 0o7022 != 0
        || ![0, uid].contains(&info.uid())
        || (export && (info.uid() != uid || info.mode() & 0o077 != 0))
    {
        return Err(Error::Material);
    }
    Ok(file)
}

fn snapshot(source: File, expected: [u8; 32], limit: u64) -> Result<File> {
    let mut source = source.take(limit + 1);
    let mut tmp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o600))
        .tempfile()
        .map_err(|_| Error::Material)?;
    let mut hasher = Sha256::new();
    let mut chunk = [0; 64 * 1024];
    let mut count = 0;
    loop {
        let read = source.read(&mut chunk).map_err(|_| Error::Material)?;
        if read == 0 {
            break;
        }
        count += read as u64;
        if count > limit {
            return Err(Error::Material);
        }
        hasher.update(&chunk[..read]);
        tmp.write_all(&chunk[..read]).map_err(|_| Error::Material)?;
    }
    if count == 0 || <[u8; 32]>::from(hasher.finalize()) != expected {
        return Err(Error::Material);
    }
    let snapshot = File::from(
        open(
            tmp.path(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Error::Material)?,
    );
    let expected = tmp.as_file().metadata().map_err(|_| Error::Material)?;
    let actual = snapshot.metadata().map_err(|_| Error::Material)?;
    if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
        return Err(Error::Material);
    }
    tmp.close().map_err(|_| Error::Material)?;
    Ok(snapshot)
}
