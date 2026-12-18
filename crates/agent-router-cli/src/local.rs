use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tixology_agent_router::{Pin, Router, RoutingContext};
use url::{Host, Url};

use crate::{Result, invalid};

const MAX_CONFIG: u64 = 16 * 1024;
const POLICY: &str = "policy.json";
const DB: &str = "inbox.sqlite";
const BACKOFF: &str = "backoff.json";

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub(crate) origin: String,
    pub(crate) profile: String,
    pub(crate) tix: PathBuf,
    pub(crate) pin: Pin,
}

impl Policy {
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
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.query().is_some()
            || origin.fragment().is_some()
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
            || !self
                .profile
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c))
            || self.pin.reader.len() != 64
            || !self
                .pin
                .reader
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            || !self.tix.is_absolute()
        {
            return Err(invalid("invalid reader profile, public key or CLI path"));
        }
        Ok(())
    }

    pub(crate) fn check_executable(&self) -> Result<()> {
        if self.tix.canonicalize()?.as_os_str() != self.tix.as_os_str() {
            return Err(invalid("pinned Tix CLI path has changed"));
        }
        let metadata = fs::metadata(&self.tix)?;
        if !metadata.is_file()
            || !trusted_owner(metadata.uid())
            || metadata.mode() & 0o7022 != 0
            || metadata.mode() & 0o111 == 0
        {
            return Err(invalid("unsafe Tix CLI executable"));
        }
        Ok(())
    }
}

pub(crate) struct State<'a> {
    pub(crate) directory: &'a Path,
}

impl<'a> State<'a> {
    pub(crate) fn open(directory: &'a Path, create: bool) -> Result<Self> {
        if !directory.is_absolute() {
            return Err(invalid("state directory must be an absolute path"));
        }
        if create {
            check_ancestry(
                directory
                    .parent()
                    .ok_or_else(|| invalid("missing state parent"))?,
            )?;
            match DirBuilder::new().mode(0o700).create(directory) {
                Ok(()) => File::open(directory.parent().expect("parent checked"))?.sync_all()?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
        }
        check_ancestry(directory)?;
        let metadata = fs::symlink_metadata(directory)?;
        if metadata.uid() != owner() || metadata.mode() & 0o7777 != 0o700 {
            return Err(invalid("state directory must be user-owned with mode 0700"));
        }
        Ok(Self { directory })
    }

    pub(crate) fn init(&self, source: &Path) -> Result<Router> {
        let mut policy: Policy = read_private(source)?;
        policy.validate()?;
        policy.origin = policy.origin.trim_end_matches('/').to_owned();
        policy.tix = policy.tix.canonicalize()?;
        policy.check_executable()?;
        let policy_path = self.directory.join(POLICY);
        match open_private(&policy_path) {
            Ok(file) => {
                let saved: Policy = parse_private(file)?;
                if policy != saved {
                    return Err(invalid(
                        "state directory is already pinned to another policy",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if self.directory.join(DB).symlink_metadata().is_ok() {
                    return Err(invalid("inbox exists without its pinned policy"));
                }
                self.save(POLICY, &policy, false)?;
            }
            Err(error) => return Err(error.into()),
        }
        let database = self.directory.join(DB);
        let router = match database.symlink_metadata() {
            Ok(_) => Router::open(&database, &policy.pin)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Router::create(&database, &policy.pin)?
            }
            Err(error) => return Err(error.into()),
        };
        File::open(self.directory)?.sync_all()?;
        Ok(router)
    }

    pub(crate) fn router(&self) -> Result<(Policy, Router)> {
        let policy: Policy = parse_private(open_private(&self.directory.join(POLICY))?)?;
        policy.validate()?;
        let router = Router::open(&self.directory.join(DB), &policy.pin)?;
        Ok((policy, router))
    }

    pub(crate) fn poll_lock(&self) -> Result<File> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.directory.join("poll.lock"))?;
        check_private(&file)?;
        // SAFETY: file owns the open FD for the returned lock's lifetime.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::WouldBlock {
                return Err(invalid("another router poll is active"));
            }
            return Err(error.into());
        }
        Ok(file)
    }

    pub(crate) fn backoff_until(&self) -> Result<u64> {
        match open_private(&self.directory.join(BACKOFF)) {
            Ok(file) => parse_private(file),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn backoff(&self, until: u64) -> Result<()> {
        self.save(BACKOFF, &until, true)
    }

    fn save(&self, name: &str, value: &impl Serialize, replace: bool) -> Result<()> {
        let destination = self.directory.join(name);
        let mut file = tempfile::Builder::new()
            .prefix(".router-")
            .tempfile_in(self.directory)?;
        serde_json::to_writer(file.as_file_mut(), value)?;
        file.as_file().sync_all()?;
        if replace {
            file.persist(destination)?;
        } else {
            file.persist_noclobber(destination)?;
        }
        File::open(self.directory)?.sync_all()?;
        Ok(())
    }
}

pub(crate) fn context(path: &Path) -> Result<RoutingContext> {
    read_private(path)
}

fn read_private<T: DeserializeOwned>(path: &Path) -> Result<T> {
    if !path.is_absolute() {
        return Err(invalid("settings file must be an absolute path"));
    }
    check_ancestry(
        path.parent()
            .ok_or_else(|| invalid("missing settings parent"))?,
    )?;
    parse_private(open_private(path)?)
}

fn parse_private<T: DeserializeOwned>(file: File) -> Result<T> {
    check_private(&file)?;
    if file.metadata()?.len() > MAX_CONFIG {
        return Err(invalid("settings file exceeds size limit"));
    }
    serde_json::from_reader(file.take(MAX_CONFIG + 1)).map_err(|_| invalid("invalid settings JSON"))
}

fn open_private(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn check_private(file: &File) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner()
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
    {
        return Err(invalid("router files must be user-owned with mode 0600"));
    }
    Ok(())
}

fn check_ancestry(directory: &Path) -> Result<()> {
    if directory.canonicalize()?.as_os_str() != directory.as_os_str() {
        return Err(invalid(
            "router directory must use an exact non-symlink path",
        ));
    }
    for path in directory.ancestors() {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_dir() || !trusted_owner(metadata.uid()) || metadata.mode() & 0o022 != 0 {
            return Err(invalid("unsafe router directory ancestry"));
        }
    }
    Ok(())
}

fn trusted_owner(uid: u32) -> bool {
    uid == 0 || uid == owner()
}

fn owner() -> u32 {
    // SAFETY: geteuid has no memory preconditions.
    unsafe { libc::geteuid() }
}
