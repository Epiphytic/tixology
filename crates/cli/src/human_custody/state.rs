use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use serde::{Deserialize, Serialize};

use super::{Backend, Custody, Error, Record, Scope};

const MAX_STATE: u64 = 512 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RawScope {
    person: String,
    daemon: String,
    instance: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    scope: RawScope,
    profile: String,
    public: String,
    removing: bool,
}

fn private_parent(path: &Path) -> Result<&Path, Error> {
    let parent = path.parent().ok_or(Error::Storage)?;
    let metadata = parent.metadata().map_err(|_| Error::Storage)?;
    if parent.canonicalize().map_err(|_| Error::Storage)? != parent
        || !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err(Error::Storage);
    }
    Ok(parent)
}

impl<B: Backend> Custody<B> {
    pub fn create_persistent(backend: B, path: &Path) -> Result<Self, Error> {
        private_parent(path)?;
        if !matches!(path.symlink_metadata(), Err(ref error) if error.kind() == std::io::ErrorKind::NotFound)
        {
            return Err(Error::Storage);
        }
        let mut custody = Self::new(backend);
        custody.state_path = Some(path.into());
        checkpoint(&custody.records, path, true)?;
        Ok(custody)
    }

    /// Recover metadata only. Human login and grant verification are required
    /// again, and no adapter handle from the old process can be restored.
    pub fn reopen(backend: B, path: &Path) -> Result<Self, Error> {
        private_parent(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| Error::Storage)?;
        let metadata = file.metadata().map_err(|_| Error::Storage)?;
        if !metadata.is_file()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.nlink() != 1
        {
            return Err(Error::Storage);
        }
        let mut body = Vec::new();
        file.take(MAX_STATE + 1)
            .read_to_end(&mut body)
            .map_err(|_| Error::Storage)?;
        if body.len() as u64 > MAX_STATE {
            return Err(Error::Storage);
        }
        let entries: Vec<Binding> = serde_json::from_slice(&body).map_err(|_| Error::Storage)?;
        let mut records = BTreeMap::new();
        for entry in entries {
            let scope = Scope::new(
                &entry.scope.person,
                &entry.scope.daemon,
                &entry.scope.instance,
            )?;
            if !super::hid_profile(&entry.profile)
                || !super::valid_public(&entry.public)
                || records
                    .values()
                    .any(|r: &Record| r.profile == entry.profile || r.public == entry.public)
                || records
                    .insert(
                        scope,
                        Record {
                            profile: entry.profile,
                            public: entry.public,
                            removing: entry.removing,
                            epoch: None,
                            projects: BTreeMap::new(),
                        },
                    )
                    .is_some()
            {
                return Err(Error::Storage);
            }
        }
        Ok(Self {
            backend,
            records,
            state_path: Some(path.into()),
        })
    }

    /// Persist public bindings atomically in the trusted controller's private
    /// directory. The controller must serialize writers and call this after
    /// enrollment, removal, rotation and any failed platform cleanup.
    pub fn checkpoint(&self, path: &Path) -> Result<(), Error> {
        checkpoint(&self.records, path, false)
    }
}
pub(super) fn checkpoint(
    records: &BTreeMap<Scope, Record>,
    path: &Path,
    create: bool,
) -> Result<(), Error> {
    let parent = private_parent(path)?;
    let entries: Vec<_> = records
        .iter()
        .map(|(scope, record)| Binding {
            scope: RawScope {
                person: scope.person.clone(),
                daemon: scope.daemon.clone(),
                instance: scope.instance.clone(),
            },
            profile: record.profile.clone(),
            public: record.public.clone(),
            removing: record.removing,
        })
        .collect();
    let body = serde_json::to_vec(&entries).map_err(|_| Error::Storage)?;
    if body.len() as u64 > MAX_STATE {
        return Err(Error::Storage);
    }
    let mut staging = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(parent)
        .map_err(|_| Error::Storage)?;
    staging.write_all(&body).map_err(|_| Error::Storage)?;
    staging.as_file().sync_all().map_err(|_| Error::Storage)?;
    if create {
        staging
            .persist_noclobber(path)
            .map_err(|_| Error::Storage)?;
    } else {
        staging.persist(path).map_err(|_| Error::Storage)?;
    }
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| Error::Storage)
}
