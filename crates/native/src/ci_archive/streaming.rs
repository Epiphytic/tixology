use rusqlite::Connection;
use std::path::Path;
use tixology_domain::{Request, workspace_uploads as uploads};
use tixology_ticket_archive::{ArchiveError, objects::WorkspaceNamespace};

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

    /// Durably retire one already-authorized, exact archive pointer.
    pub(crate) fn fence_workspace(
        &self,
        namespace: WorkspaceNamespace,
        key: &str,
    ) -> Result<(), ArchiveError> {
        match namespace {
            WorkspaceNamespace::Artifact => self.directory.artifacts(),
            WorkspaceNamespace::Upload => self.directory.uploads(),
        }
        .fence(key)
    }

    /// Authenticate the queued pointer before fencing its namespace.
    pub(crate) fn fence_retirement_object(
        &self,
        pending: &tixology_domain::workspace_retirement::PendingObject,
    ) -> Result<(), tixology_domain::Failure> {
        let (namespace, key) = pending.verify(&self.keys)?;
        self.fence_workspace(namespace, key)
            .map_err(|_| uploads::unavailable())
    }

    pub(crate) fn fence_upload(&self, key: &str) -> bool {
        self.fence_workspace(WorkspaceNamespace::Upload, key)
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci_archive::private_test_tempdir;
    use std::{fs, os::unix::fs::PermissionsExt};
    use tixology_ticket_archive::{
        ArchiveError, ArchiveRecord,
        objects::{put_verified, read_object},
    };

    #[test]
    fn fencing_single_archive_preserves_same_key_in_upload_namespace() {
        let root = private_test_tempdir();
        let database = root.path().join("database");
        let directory = root.path().join("archive");
        fs::create_dir(&database).unwrap();
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let archive = Archive::open(&directory, &database).unwrap();
        let record = ArchiveRecord::new("fixture", "ordinary-object", 1, b"bytes").unwrap();
        let ordinary = archive.directory.artifacts();
        let uploads = archive.directory.uploads();
        let pointer = ready(put_verified(&ordinary, &archive.keys, &record, b"bytes"))
            .unwrap()
            .unwrap();
        ready(put_verified(&uploads, &archive.keys, &record, b"bytes"))
            .unwrap()
            .unwrap();
        archive
            .fence_workspace(WorkspaceNamespace::Artifact, &pointer.key)
            .unwrap();
        archive
            .fence_workspace(WorkspaceNamespace::Artifact, &pointer.key)
            .unwrap();
        assert_eq!(
            ready(read_object(&ordinary, &archive.keys, &record, &pointer, 5)).unwrap(),
            Err(ArchiveError::Integrity)
        );
        assert_eq!(
            ready(read_object(&uploads, &archive.keys, &record, &pointer, 5))
                .unwrap()
                .unwrap(),
            b"bytes"
        );
    }

    #[test]
    fn durable_fences_survive_reopen_and_racing_writes() {
        use std::{sync::Barrier, thread};
        let root = private_test_tempdir();
        let database = root.path().join("database");
        let directory = root.path().join("archive");
        fs::create_dir(&database).unwrap();
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let archive = Archive::open(&directory, &database).unwrap();
        for namespace in [WorkspaceNamespace::Artifact, WorkspaceNamespace::Upload] {
            let single = namespace == WorkspaceNamespace::Artifact;
            for index in 0..8 {
                let record =
                    ArchiveRecord::new("fixture", &format!("race/{index}"), 1, b"late bytes")
                        .unwrap();
                let pointer = archive.keys.reference(&record).unwrap();
                let barrier = Barrier::new(2);
                thread::scope(|thread| {
                    thread.spawn(|| {
                        let physical = if single {
                            archive.directory.artifacts()
                        } else {
                            archive.directory.uploads()
                        };
                        barrier.wait();
                        let _ = ready(put_verified(
                            &physical,
                            &archive.keys,
                            &record,
                            b"late bytes",
                        ));
                    });
                    barrier.wait();
                    archive.fence_workspace(namespace, &pointer.key).unwrap();
                });
                let reopened = Archive::open(&directory, &database).unwrap();
                let physical = if single {
                    reopened.directory.artifacts()
                } else {
                    reopened.directory.uploads()
                };
                assert_eq!(
                    ready(put_verified(
                        &physical,
                        &reopened.keys,
                        &record,
                        b"late bytes"
                    ))
                    .unwrap(),
                    Err(ArchiveError::Integrity)
                );
                assert_eq!(
                    ready(read_object(
                        &physical,
                        &reopened.keys,
                        &record,
                        &pointer,
                        10
                    ))
                    .unwrap(),
                    Err(ArchiveError::Integrity)
                );
            }
        }
        assert_eq!(
            archive.fence_workspace(WorkspaceNamespace::Artifact, "v1/../unknown"),
            Err(ArchiveError::Invalid)
        );
    }

    #[test]
    fn retired_marker_fences_late_put_and_is_not_an_empty_archive() {
        let root = private_test_tempdir();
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
