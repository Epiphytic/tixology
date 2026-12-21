use std::{
    fs::{File, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use super::{
    Binding, Cache, Data, Error, Feed, FetchError, Freshness, Position, STATE_LIMIT, TICKET_LIMIT,
    bounded_storage, fingerprint, row_bytes,
};

fn private_parent(path: &Path) -> Result<&Path, Error> {
    let parent = path.parent().ok_or(Error::Storage)?;
    let metadata = parent.metadata().map_err(|_| Error::Storage)?;
    if !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
        || parent.canonicalize().map_err(|_| Error::Storage)? != parent
    {
        return Err(Error::Storage);
    }
    Ok(parent)
}

impl Cache {
    /// Refresh one page and persist its transition before returning. A failed
    /// save never enables reads and must be resolved before continuing.
    pub fn refresh_checkpointed(
        &mut self,
        feed: &mut impl Feed,
        path: &Path,
    ) -> Result<Freshness, FetchError> {
        let result = self.refresh_page(feed);
        if let Err(error) = self.checkpoint(path) {
            self.disconnected();
            return Err(FetchError::Checkpoint(error));
        }
        result
    }

    /// The trusted controller must have exclusive write access to this private cache.
    pub fn checkpoint(&self, path: &Path) -> Result<(), Error> {
        let parent = private_parent(path)?;
        let bytes = serde_json::to_vec(&self.data).map_err(|_| Error::Storage)?;
        if bytes.len() as u64 > STATE_LIMIT {
            return Err(Error::Limit);
        }
        let mut stage = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o600))
            .tempfile_in(parent)
            .map_err(|_| Error::Storage)?;
        stage.write_all(&bytes).map_err(|_| Error::Storage)?;
        stage.as_file().sync_all().map_err(|_| Error::Storage)?;
        stage.persist(path).map_err(|_| Error::Storage)?;
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|_| Error::Storage)
    }

    pub fn reopen(binding: Binding, path: &Path) -> Result<Self, Error> {
        private_parent(path)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| Error::Storage)?;
        let metadata = file.metadata().map_err(|_| Error::Storage)?;
        if !metadata.is_file()
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(Error::Storage);
        }
        let mut bytes = Vec::new();
        file.take(STATE_LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Storage)?;
        if bytes.len() as u64 > STATE_LIMIT {
            return Err(Error::Limit);
        }
        let data: Data = serde_json::from_slice(&bytes).map_err(|_| Error::Storage)?;
        if data.pin != fingerprint(&binding) {
            return Err(Error::Scope);
        }
        if data.rows.len() > TICKET_LIMIT
            || matches!(data.position, Position::Snapshot { offset, .. } if offset != data.rows.len())
            || (data.position == Position::Empty && !data.rows.is_empty())
            || (data.revoked && data.position != Position::Empty)
            || matches!(data.position, Position::Changes { after, .. } if after > data.known_head)
        {
            return Err(Error::Invalid);
        }
        let freshness = if data.revoked {
            Freshness::Revoked
        } else {
            Freshness::Unknown
        };
        let mut cache = Self {
            binding,
            data,
            freshness,
            row_bytes: 0,
        };
        for (id, row) in &cache.data.rows {
            if id != &row.id {
                return Err(Error::Invalid);
            }
            cache.validate(row)?;
            cache.row_bytes += row_bytes(row)?;
        }
        bounded_storage(cache.row_bytes)?;
        Ok(cache)
    }
}
