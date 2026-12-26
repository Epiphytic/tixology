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
use tixology_agent_host::MAX_LEDGER_BYTES;

use crate::Result;

const MAX_FILE_BYTES: usize = 65_536;
const CI_LEDGER: &str = "ci-listeners.json";
const PENDING_CI: &str = ".ci-listeners.json.pending";
const MAX_CI_LEDGER: usize = 2 * 1024 * 1024;
const PENDING_DESIRED: &str = ".desired.json.pending";
const LIFECYCLE_POLICY: &str = "lifecycle-policy.json";
const LIFECYCLE_LEDGER: &str = "lifecycle-ledger.json";
const PENDING_LIFECYCLE: &str = ".lifecycle-ledger.json.pending";

/// Invalid on-disk startup input requires operator correction before restart.
#[derive(Debug)]
pub struct InvalidConfiguration(crate::Error);

impl std::fmt::Display for InvalidConfiguration {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "invalid startup configuration: {}", self.0)
    }
}

impl std::error::Error for InvalidConfiguration {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

pub(crate) fn classify_config_error(error: crate::Error) -> crate::Error {
    if error.downcast_ref::<io::Error>().is_some_and(|error| {
        !matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied | io::ErrorKind::InvalidData
        ) && error.raw_os_error() != Some(libc::ELOOP)
    }) {
        return error;
    }
    InvalidConfiguration(error).into()
}
pub const MAX_AGENTS: usize = 500;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci: Option<crate::ci_listener::Listener>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub agents: Vec<AgentConfig>,
    /// V2-8: Pinned BIP-340 signer (64-hex or `npub1...`) authorized for IPC `FleetReconcile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_trusted_signer: Option<String>,
    /// V2-8: Maximum snapshot age (seconds, capped at `300`) for IPC `FleetReconcile`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_snapshot_max_age_secs: Option<u64>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Desired {
    pub revision: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ci_generation: u64,
    pub config: Config,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

impl Config {
    fn validate(&self) -> Result<()> {
        if self.agents.len() > MAX_AGENTS {
            return Err("too many listener tasks".into());
        }
        let mut ids = BTreeSet::new();
        let mut ci_keys = BTreeSet::new();
        for agent in &self.agents {
            if !valid_id(&agent.id) || !ids.insert(&agent.id) {
                return Err("invalid or duplicate agent ID".into());
            }
            if let Some(ci) = &agent.ci {
                ci.validate()?;
                if !ci_keys.insert(&ci.npub) || ci_keys.len() > crate::ci_listener::MAX_LISTENERS {
                    return Err("duplicate or excess CI listener enrollment".into());
                }
            }
        }
        if let Some(ref signer) = self.fleet_trusted_signer {
            let valid_hex = signer.len() == 64
                && signer
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
            let valid_npub = signer.starts_with("npub1")
                && bech32::primitives::decode::CheckedHrpstring::new::<bech32::Bech32>(signer)
                    .is_ok_and(|c| c.byte_iter().count() == 32);
            if !valid_hex && !valid_npub {
                return Err("invalid fleet_trusted_signer public key".into());
            }
        }
        if let Some(max_age) = self.fleet_snapshot_max_age_secs
            && (max_age == 0 || max_age > crate::fleet_orchestrator::DEFAULT_SNAPSHOT_MAX_AGE_SECS)
        {
            return Err("fleet_snapshot_max_age_secs must be within 1..=300".into());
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

    pub fn accepted_desired(&self) -> Result<Option<Desired>> {
        let path = self.0.join("desired.json");
        existing(&path)?.map(|_| read_desired(&path)).transpose()
    }

    pub fn persist(&self, desired: &Desired) -> Result<()> {
        let bytes = serde_json::to_vec(desired)?;
        self.write_snapshot(
            "desired.json",
            PENDING_DESIRED,
            &bytes,
            MAX_FILE_BYTES,
            false,
        )
    }

    pub fn advance_ci_generation(&self, generation: u64) -> Result<()> {
        let mut desired = self
            .accepted_desired()?
            .ok_or("accepted configuration is missing")?;
        if generation <= desired.ci_generation {
            return Err("CI listener generation did not advance".into());
        }
        desired.ci_generation = generation;
        self.persist(&desired)
    }

    pub fn lifecycle_policy(&self) -> Result<Option<Vec<u8>>> {
        self.optional_private_file(LIFECYCLE_POLICY, MAX_FILE_BYTES)
    }

    pub fn lifecycle_checkpoint(&self) -> Result<Option<Vec<u8>>> {
        self.optional_private_file(LIFECYCLE_LEDGER, MAX_LEDGER_BYTES)
    }

    pub fn persist_lifecycle(&self, bytes: &[u8], initial: bool) -> Result<()> {
        let exists = existing(&self.0.join(LIFECYCLE_LEDGER))?.is_some();
        if initial == exists {
            return Err(if initial {
                "lifecycle ledger already exists"
            } else {
                "lifecycle ledger is missing"
            }
            .into());
        }
        self.write_snapshot(
            LIFECYCLE_LEDGER,
            PENDING_LIFECYCLE,
            bytes,
            MAX_LEDGER_BYTES,
            initial,
        )
    }

    pub fn ci_checkpoint(&self) -> Result<Option<Vec<u8>>> {
        self.optional_private_file(CI_LEDGER, MAX_CI_LEDGER)
    }

    pub fn persist_ci(&self, bytes: &[u8]) -> Result<()> {
        self.write_snapshot(CI_LEDGER, PENDING_CI, bytes, MAX_CI_LEDGER, false)
    }

    fn optional_private_file(&self, name: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        let path = self.0.join(name);
        existing(&path)?
            .map(|_| read_bounded_private(&path, limit))
            .transpose()
    }

    fn write_snapshot(
        &self,
        name: &str,
        pending: &str,
        bytes: &[u8],
        limit: usize,
        exclusive: bool,
    ) -> Result<()> {
        let path = self.0.join(name);
        if let Some(metadata) = existing(&path)? {
            private_file(&metadata)?;
        }
        if bytes.len() > limit {
            return Err("accepted state exceeds its size limit".into());
        }
        let mut file = tempfile::Builder::new()
            .prefix(pending)
            .rand_bytes(0)
            .tempfile_in(&self.0)?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        if exclusive {
            file.persist_noclobber(path)?;
        } else {
            file.persist(path)?;
        }
        File::open(&self.0)?.sync_all()?;
        Ok(())
    }

    /// Call after taking the singleton lock. Only reclaim reserved pending
    /// paths with private ownership and permissions.
    pub fn remove_abandoned_snapshot(&self) -> Result<()> {
        for pending in [PENDING_DESIRED, PENDING_LIFECYCLE, PENDING_CI] {
            let path = self.0.join(pending);
            if let Some(metadata) = existing(&path)? {
                private_file(&metadata).map_err(classify_config_error)?;
                fs::remove_file(path)?;
                File::open(&self.0)?.sync_all()?;
            }
        }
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

fn read_desired(path: &Path) -> Result<Desired> {
    let desired: Desired = serde_json::from_slice(&read_private(path)?)?;
    if desired.revision == 0 {
        return Err("invalid accepted configuration revision".into());
    }
    desired.config.validate()?;
    Ok(desired)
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
    read_bounded_private(path, MAX_FILE_BYTES)
}

fn read_bounded_private(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    private_file(&file.metadata()?)?;
    let mut data = Vec::new();
    file.take((limit + 1) as u64).read_to_end(&mut data)?;
    if data.len() > limit {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bad_startup_input_is_permanent() {
        let missing = io::Error::from(io::ErrorKind::NotFound).into();
        assert!(classify_config_error(missing).is::<InvalidConfiguration>());
        let malformed = serde_json::from_slice::<Desired>(b"{")
            .err()
            .unwrap()
            .into();
        assert!(classify_config_error(malformed).is::<InvalidConfiguration>());
        let invalid: crate::Error = "invalid accepted configuration revision".into();
        assert!(classify_config_error(invalid).is::<InvalidConfiguration>());
        let exhausted = io::Error::from_raw_os_error(libc::EMFILE).into();
        assert!(classify_config_error(exhausted).is::<io::Error>());
    }
}
