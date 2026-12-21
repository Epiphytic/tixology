use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use url::{Host, Url};

use crate::{Result, invalid};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Actor {
    Reporter,
    Reader,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub(crate) origin: String,
    pub(crate) profile: String,
    pub(crate) tix: PathBuf,
    pub(crate) project: String,
    pub(crate) task: String,
    pub(crate) actor: Actor,
    pub(crate) host: String,
    pub(crate) reporter: String,
    pub(crate) reader: String,
    pub(crate) daemon: Option<PathBuf>,
    pub(crate) root: Option<PathBuf>,
}

impl Policy {
    pub(crate) fn load(path: &Path) -> Result<(Self, PathBuf)> {
        let (mut policy, directory): (Self, _) = load_private(path, 8192)?;
        policy.validate()?;
        policy.origin = policy.origin.trim_end_matches('/').to_owned();
        policy.tix = policy.tix.canonicalize()?;
        let metadata = fs::symlink_metadata(&policy.tix)?;
        if !metadata.is_file()
            || !trusted_owner(metadata.uid())
            || metadata.mode() & 0o7022 != 0
            || metadata.mode() & 0o111 == 0
        {
            return Err(invalid("unsafe Tix CLI executable"));
        }
        Ok((policy, directory))
    }

    fn validate(&self) -> Result<()> {
        let origin = Url::parse(&self.origin).map_err(|_| invalid("invalid policy origin"))?;
        let loopback = match origin.host() {
            Some(Host::Domain("localhost")) => true,
            Some(Host::Ipv4(ip)) => ip.is_loopback(),
            Some(Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        };
        if origin.host().is_none()
            || !(origin.scheme() == "https" || (origin.scheme() == "http" && loopback))
            || origin.path() != "/"
            || self.origin.trim_end_matches('/') != origin.origin().ascii_serialization()
        {
            return Err(invalid("policy origin must be HTTPS or loopback HTTP"));
        }
        if self.profile.len() > 32
            || !self
                .profile
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            || !self.profile.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(&byte)
            })
            || !self.tix.is_absolute()
            || !identifier(&self.project, 128)
            || !identifier(&self.task, 128)
            || !identifier(&self.host, 64)
            || !hex_key(&self.reporter)
            || !hex_key(&self.reader)
            || self.reporter == self.reader
            || match self.actor {
                Actor::Reporter => {
                    !self.daemon.as_ref().is_some_and(|p| p.is_absolute())
                        || !self.root.as_ref().is_some_and(|p| p.is_absolute())
                }
                Actor::Reader => self.daemon.is_some() || self.root.is_some(),
            }
        {
            return Err(invalid("invalid status policy binding"));
        }
        Ok(())
    }

    pub(crate) fn reader(&self) -> &str {
        match self.actor {
            Actor::Reporter => &self.reporter,
            Actor::Reader => &self.reader,
        }
    }

    pub(crate) fn route(&self) -> String {
        format!("/tasks/{}/managed-status", self.task)
    }
    pub(crate) fn host_route(&self) -> String {
        format!("{}/{}", self.route(), self.host)
    }
}

pub(crate) fn identifier(value: &str, limit: usize) -> bool {
    !value.is_empty()
        && value.len() <= limit
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

pub(crate) fn hex_key(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn open_regular(path: &Path) -> Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(invalid("input must be a regular file"));
    }
    Ok(file)
}

pub(crate) fn trusted_owner(owner: u32) -> bool {
    owner == 0 || owner == uid()
}

pub(crate) fn uid() -> u32 {
    // SAFETY: geteuid has no arguments or memory preconditions.
    unsafe { libc::geteuid() }
}

pub(crate) fn load_private<T: serde::de::DeserializeOwned>(
    path: &Path,
    limit: u64,
) -> Result<(T, PathBuf)> {
    let directory = path
        .parent()
        .filter(|_| path.is_absolute())
        .ok_or_else(|| invalid("policy must use an absolute path"))?;
    if directory.canonicalize()?.as_os_str() != directory.as_os_str() {
        return Err(invalid("policy directory must use its exact path"));
    }
    for ancestor in directory.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)?;
        if !metadata.is_dir() || !trusted_owner(metadata.uid()) || metadata.mode() & 0o022 != 0 {
            return Err(invalid("unsafe policy directory ancestry"));
        }
    }
    let file = open_regular(path)?;
    let metadata = file.metadata()?;
    if metadata.uid() != uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() > limit
    {
        return Err(invalid(
            "policy must be a user-owned mode 0600 file within the size limit",
        ));
    }
    let policy = serde_json::from_reader(file.take(limit + 1))
        .map_err(|_| invalid("invalid policy JSON"))?;
    Ok((policy, directory.to_owned()))
}
