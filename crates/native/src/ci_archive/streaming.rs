use rusqlite::Connection;
use std::path::Path;
use tixology_domain::{Request, workspace_uploads as uploads};

use super::{Archive, VERSION, ready};
use crate::store::{Store, StoreResult};

impl Archive {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn stream(
        &self,
        host: &Store,
        connection: &mut Connection,
        path: &Path,
        project: &str,
        origin: &str,
        mut request: Request,
        expiry: Option<i64>,
    ) -> StoreResult<uploads::Output> {
        macro_rules! require {
            ($result:expr) => {
                match $result {
                    Ok(result) => result,
                    Err(error) => return Ok(Err(error)),
                }
            };
        }
        let limits = require!(
            uploads::Limits::configured(|name| std::env::var(name).ok())
                .ok_or_else(uploads::unavailable)
        );
        // Own the routing inputs while request.now is refreshed for each phase.
        let method = request.method.clone();
        let target = request.route.clone();
        let route = require!(uploads::route(&method, &target).ok_or_else(uploads::unavailable));
        let write = !matches!(
            route,
            uploads::Route::Read(..) | uploads::Route::Quota | uploads::Route::Status(..)
        );
        let prepared =
            require!(
                host.ci_transaction(connection, path, project, write, |db, now| {
                    request.now = now / 1_000_000;
                    let context =
                        uploads::Context::new(db, &request, project, origin, now, expiry)?;
                    uploads::prepare(
                        &context,
                        &route,
                        limits,
                        || Ok(VERSION),
                        |session, chunk| {
                            self.keys
                                .reference(&chunk.record(session)?)
                                .map_err(|_| uploads::unavailable())
                        },
                    )
                })?
            );
        if let uploads::Prepared::Immediate(value) = prepared {
            return Ok(Ok(uploads::Output::Metadata(value)));
        }
        let store = self.directory.uploads();
        let archived = ready(uploads::archive(
            &store,
            &self.keys,
            prepared,
            &request.body,
        ))
        .and_then(|result| result);
        host.ci_transaction(connection, path, project, write, |db, now| {
            request.now = now / 1_000_000;
            let context = uploads::Context::new(db, &request, project, origin, now, expiry)?;
            context.authorize(&route)?;
            uploads::finish(&context, archived?)
        })
    }

    pub(crate) fn fence_upload(&self, key: &str) -> bool {
        self.directory.uploads().fence(key).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};
    use tixology_ticket_archive::{
        ArchiveError, ArchiveRecord,
        objects::{put_verified, read_object},
    };

    #[test]
    fn retired_marker_fences_late_put_and_is_not_an_empty_archive() {
        let root = tempfile::tempdir().unwrap();
        let database = root.path().join("database");
        let directory = root.path().join("archive");
        fs::create_dir(&database).unwrap();
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let archive = Archive::open(&directory, &database).unwrap();
        let store = archive.directory.uploads();
        let record = ArchiveRecord::new("fixture", "retired/empty", 1, b"").unwrap();
        let pointer = ready(put_verified(&store, &archive.keys, &record, b""))
            .unwrap()
            .unwrap();
        assert!(archive.fence_upload(&pointer.key));
        assert_eq!(
            ready(put_verified(&store, &archive.keys, &record, b"")).unwrap(),
            Err(ArchiveError::Integrity)
        );
        assert_eq!(
            ready(read_object(&store, &archive.keys, &record, &pointer, 0)).unwrap(),
            Err(ArchiveError::Integrity)
        );
    }
}
