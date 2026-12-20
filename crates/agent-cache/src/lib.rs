use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};

pub enum Kind {
    Dependencies,
    Compiler,
    GitObjects,
    BuildArtifact,
}
pub struct Key<'a> {
    pub project: &'a str,
    pub trust_domain: &'a str,
    pub architecture: &'a str,
    pub toolchain: [u8; 32],
    pub lockfile: [u8; 32],
    pub kind: Kind,
}
pub struct Material {
    pub size: u64,
    pub sha256: [u8; 32],
}
pub struct Prepared {
    pub file: File,
    pub hit: bool,
}
use rustix::fs::{FlockOperation, Mode, OFlags, flock, open};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Seek},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::PathBuf,
    time::{Duration, Instant},
};

pub struct Cache {
    root: PathBuf,
}

const MAX_SIZE: u64 = 16 * 1024 * 1024 * 1024;

impl Cache {
    /// The parent path must be controlled by the trusted supervisor.
    pub fn open(root: &Path) -> io::Result<Self> {
        let root = root.to_owned();
        if !root.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let cache = Self { root };
        cache.directory()?;
        Ok(cache)
    }

    fn directory(&self) -> io::Result<File> {
        let directory = File::from(open(
            &self.root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        check_owner(&directory)?;
        Ok(directory)
    }

    /// Publish one reviewed byte stream. The trusted fill must use an approved
    /// source and a deadline. It runs under the corresponding cache key lock.
    pub fn prepare(
        &self,
        key: &Key,
        material: &Material,
        fill: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<Prepared> {
        self.prepare_until(
            key,
            material,
            Instant::now() + Duration::from_secs(30),
            fill,
        )
    }

    /// Prepare material with an explicit lock acquisition deadline.
    pub fn prepare_until(
        &self,
        key: &Key,
        material: &Material,
        deadline: Instant,
        fill: impl FnOnce(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<Prepared> {
        let directory = self.directory()?;
        let name = key.name(material)?;
        let lock = File::from(open(
            self.root.join(format!("{name}.lock")),
            OFlags::RDWR | OFlags::CREATE | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        check_file(&lock)?;
        acquire_lock(&lock, deadline)?;
        let target = self.root.join(format!("{name}.cache"));
        match read_verified(&target, material) {
            Ok(file) => return Ok(Prepared { file, hit: true }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let mut staging = tempfile::Builder::new()
            .prefix(".tix-cache-staging-")
            .tempfile_in(&self.root)
            .map_err(without_detail)?;
        let mut writer = BoundedWriter {
            file: staging.as_file_mut(),
            remaining: material.size,
            overflow: false,
        };
        fill(&mut writer).map_err(without_detail)?;
        if writer.remaining != 0 || writer.overflow {
            return Err(io::ErrorKind::InvalidData.into());
        }
        verify(staging.as_file_mut(), material)?;
        staging
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o400))?;
        staging.as_file().sync_all()?;
        staging
            .persist_noclobber(&target)
            .map_err(|error| without_detail(error.error))?;
        directory.sync_all()?;
        Ok(Prepared {
            file: read_verified(&target, material)?,
            hit: false,
        })
    }
}

fn without_detail(error: io::Error) -> io::Error {
    io::Error::from(error.kind())
}

fn acquire_lock(lock: &File, deadline: Instant) -> io::Result<()> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        match flock(lock, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(()),
            Err(rustix::io::Errno::WOULDBLOCK) => {
                std::thread::sleep(remaining.min(Duration::from_millis(10)));
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(error) => return Err(error.into()),
        }
    }
}

fn check_owner(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

fn check_file(file: &File) -> io::Result<()> {
    check_owner(file)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn verify(file: &mut File, material: &Material) -> io::Result<()> {
    if file.metadata()?.len() != material.size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    file.rewind()?;
    let mut hash = Sha256::new();
    let count = io::copy(&mut file.take(material.size + 1), &mut hash)?;
    if count != material.size || <[u8; 32]>::from(hash.finalize()) != material.sha256 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    file.rewind()
}

fn read_verified(path: &Path, material: &Material) -> io::Result<File> {
    let mut file = File::from(open(
        path,
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    check_file(&file)?;
    verify(&mut file, material)?;
    Ok(file)
}

struct BoundedWriter<'a> {
    file: &'a mut File,
    remaining: u64,
    overflow: bool,
}

impl Write for BoundedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.remaining {
            self.overflow = true;
            return Err(io::ErrorKind::InvalidData.into());
        }
        let written = self.file.write(bytes)?;
        self.remaining -= written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Key<'_> {
    fn name(&self, material: &Material) -> io::Result<String> {
        let mut hash = Sha256::new();
        hash.update(b"tixology/prepared-material/v1\0");
        for label in [self.project, self.trust_domain, self.architecture] {
            if label.is_empty()
                || label.len() > 128
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            hash.update([label.len() as u8]);
            hash.update(label);
        }
        if self.toolchain == [0; 32]
            || self.lockfile == [0; 32]
            || material.sha256 == [0; 32]
            || material.size > MAX_SIZE
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        hash.update([match self.kind {
            Kind::Dependencies => 0,
            Kind::Compiler => 1,
            Kind::GitObjects => 2,
            Kind::BuildArtifact => 3,
        }]);
        hash.update(self.toolchain);
        hash.update(self.lockfile);
        hash.update(material.sha256);
        hash.update(material.size.to_be_bytes());
        Ok(format!("{:x}", hash.finalize()))
    }
}
