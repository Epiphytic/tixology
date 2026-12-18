use std::{
    collections::BTreeSet,
    fs::{self, File, Metadata, OpenOptions, Permissions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::Result;

const MAX_FILE_BYTES: usize = 65_536;
pub const MAX_AGENTS: usize = 500;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub id: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub agents: Vec<AgentConfig>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Desired {
    pub revision: u64,
    pub config: Config,
}

impl Config {
    fn validate(&self) -> Result<()> {
        if self.agents.len() > MAX_AGENTS {
            return Err("too many listener tasks".into());
        }
        let mut ids = BTreeSet::new();
        for agent in &self.agents {
            if !valid_id(&agent.id) || !ids.insert(&agent.id) {
                return Err("invalid or duplicate agent ID".into());
            }
        }
        Ok(())
    }
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

pub fn uid() -> u32 {
    // geteuid takes no pointers or arguments.
    unsafe { libc::geteuid() }
}

pub struct Root(PathBuf);

impl Root {
    pub fn open(path: &Path) -> Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || metadata.uid() != uid() || metadata.mode() & 0o7777 != 0o700 {
            return Err("state root must be an owned directory with mode 0700".into());
        }
        Ok(Self(path.canonicalize()?))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn config(&self) -> Result<Config> {
        let config: Config = serde_json::from_slice(&read_private(&self.0.join("config.json"))?)?;
        config.validate()?;
        Ok(config)
    }

    pub fn desired(&self) -> Result<Desired> {
        let path = self.0.join("desired.json");
        match existing(&path)? {
            Some(_) => {
                let desired: Desired = serde_json::from_slice(&read_private(&path)?)?;
                if desired.revision == 0 {
                    return Err("invalid accepted configuration revision".into());
                }
                desired.config.validate()?;
                Ok(desired)
            }
            None => {
                let desired = Desired {
                    revision: 1,
                    config: self.config()?,
                };
                self.persist(&desired)?;
                Ok(desired)
            }
        }
    }

    pub fn persist(&self, desired: &Desired) -> Result<()> {
        let path = self.0.join("desired.json");
        if let Some(metadata) = existing(&path)? {
            private_file(&metadata)?;
        }
        let bytes = serde_json::to_vec(desired)?;
        if bytes.len() > MAX_FILE_BYTES {
            return Err("accepted configuration exceeds its size limit".into());
        }
        let mut file = tempfile::NamedTempFile::new_in(&self.0)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        file.persist(path)?;
        File::open(&self.0)?.sync_all()?;
        Ok(())
    }

    pub fn lock(&self) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.0.join("daemon.lock"))?;
        private_file(&file.metadata()?)?;
        // The open file owns the lock until its descriptor is closed.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(format!(
                "could not acquire daemon lock: {}",
                io::Error::last_os_error()
            )
            .into());
        }
        Ok(file)
    }

    pub fn socket(&self) -> PathBuf {
        self.0.join("control.sock")
    }
}

pub fn existing(path: &Path) -> Result<Option<Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub fn private_file(metadata: &Metadata) -> Result<()> {
    if !metadata.is_file()
        || metadata.uid() != uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err("state file must be an owned regular file with mode 0600".into());
    }
    Ok(())
}

pub fn read_private(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    private_file(&file.metadata()?)?;
    let mut data = Vec::new();
    file.take((MAX_FILE_BYTES + 1) as u64)
        .read_to_end(&mut data)?;
    if data.len() > MAX_FILE_BYTES {
        return Err("state file exceeds its size limit".into());
    }
    Ok(data)
}

pub fn verify_socket(metadata: &Metadata) -> Result<()> {
    if !metadata.file_type().is_socket()
        || metadata.uid() != uid()
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err("control path must be an owned socket with mode 0600".into());
    }
    Ok(())
}

pub struct SocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl SocketPath {
    pub async fn remove_stale(path: &Path) -> Result<()> {
        if let Some(metadata) = existing(path)? {
            verify_socket(&metadata)?;
            match tokio::time::timeout(
                crate::protocol::CONTROL_TIMEOUT,
                tokio::net::UnixStream::connect(path),
            )
            .await?
            {
                Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path)?
                }
                Err(error) => return Err(error.into()),
                Ok(_) => return Err("control socket already has a listener".into()),
            }
        }
        Ok(())
    }

    pub fn secure(path: PathBuf) -> Result<Self> {
        let metadata = fs::symlink_metadata(&path)?;
        let owned = Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        fs::set_permissions(&owned.path, Permissions::from_mode(0o600))?;
        verify_socket(&fs::symlink_metadata(&owned.path)?)?;
        Ok(owned)
    }
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}
