//! Local qualification backend. Metadata transactions bracket archive I/O.

mod storage;
mod streaming;

use std::{
    future::Future,
    io,
    path::Path,
    task::{Context, Poll, Waker},
};

use rusqlite::Connection;
use tixology_domain::{
    Failure, Reply, Request, ticket_ci_read as read, ticket_ci_receipt as receipt,
    ticket_ci_upload as upload, workspace_artifacts as artifacts,
};
use tixology_identity::CredentialMechanism;
use tixology_ticket_archive::{ArchiveKeyRing, ArchiveKeys, ci_log::verify_log};

use crate::store::{Store, StoreResult};

const VERSION: u32 = 1;

pub(crate) struct Archive {
    directory: storage::Directory,
    keys: ArchiveKeyRing,
}

impl Archive {
    pub(crate) fn open(path: &Path, database: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::other("CI archive directory must be absolute"));
        }
        let directory = storage::Directory::open(path, database)?;
        let bytes = directory.keys()?;
        let invalid = |_| io::Error::other("invalid CI archive key");
        if bytes.len() != 64 {
            return Err(io::Error::other("invalid CI archive key length"));
        }
        let keys =
            ArchiveKeys::from_readers(VERSION, &bytes[..32], &bytes[32..]).map_err(invalid)?;
        let keys = ArchiveKeyRing::new(Some(VERSION), [keys]).map_err(invalid)?;
        Ok(Self { directory, keys })
    }

    pub(crate) fn matches(request: &Request) -> bool {
        artifacts::archive_route(&request.method, &request.route)
            || receipt::is_log_route(&request.method, &request.route)
            || receipt::is_route(&request.method, &request.route)
            || read::is_route(&request.method, &request.route)
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn dispatch(
        &self,
        host: &Store,
        connection: &mut Connection,
        path: &Path,
        project: &str,
        mut request: Request,
        credential_expiry: Option<i64>,
        mechanism: CredentialMechanism,
        transport: Option<tixology_domain::SecretTransport<'_>>,
    ) -> StoreResult<Reply> {
        // Project and authority locks are acquired independently for each
        // phase. Never execute filesystem archive I/O inside the closure.
        macro_rules! phase {
            ($write:expr, |$db:ident, $now:ident| $body:expr) => {{
                host.ci_transaction(connection, path, project, $write, |$db, $now| {
                    request.now = $now / 1_000_000;
                    $body
                })?
            }};
        }
        macro_rules! require {
            ($result:expr) => {
                match $result {
                    Ok(result) => result,
                    Err(error) => return Ok(Err(error)),
                }
            };
        }
        if artifacts::archive_route(&request.method, &request.route) {
            let Some(tixology_domain::SecretTransport::Http { deployment }) = transport else {
                return Ok(Err(artifacts::unavailable()));
            };
            use tixology_ticket_archive::{
                MAX_PAYLOAD,
                objects::{put_verified, read_object},
            };

            let write = request.method == "PUT";
            let prepared = require!(phase!(write, |db, now| {
                artifacts::prepare(db, &request, project, deployment, now, credential_expiry)
            }));
            let store = self.directory.artifacts();
            return match prepared {
                artifacts::Prepared::Reply(reply) => Ok(Ok(reply)),
                artifacts::Prepared::Write(pending) => {
                    let record = require!(pending.record());
                    let reference = require!(
                        self.keys
                            .reference(&record)
                            .map_err(|_| artifacts::unavailable())
                    );
                    require!(phase!(true, |db, now| {
                        pending.reserve(db, &request, now, credential_expiry, &reference)
                    }));
                    let written = require!(
                        ready(put_verified(&store, &self.keys, &record, &pending.bytes))
                            .and_then(|result| result.map_err(|_| artifacts::unavailable()))
                    );
                    if written != reference {
                        return Ok(Err(artifacts::unavailable()));
                    }
                    Ok(phase!(true, |db, now| {
                        pending.commit(db, &request, now, credential_expiry, &reference)
                    }))
                }
                artifacts::Prepared::Read(pointer) => {
                    let record = require!(pointer.record());
                    let output = ready(read_object(
                        &store,
                        &self.keys,
                        &record,
                        &pointer.reference,
                        MAX_PAYLOAD,
                    ))
                    .and_then(|result| result.map_err(|_| artifacts::unavailable()));
                    require!(phase!(false, |db, now| {
                        match artifacts::prepare(
                            db,
                            &request,
                            project,
                            deployment,
                            now,
                            credential_expiry,
                        )? {
                            artifacts::Prepared::Read(fresh) if fresh == pointer => Ok(()),
                            _ => Err(artifacts::unavailable()),
                        }
                    }));
                    Ok(output.and_then(|bytes| pointer.reply(bytes)))
                }
            };
        }
        if receipt::is_log_route(&request.method, &request.route) {
            if mechanism != CredentialMechanism::Nostr {
                return Ok(Err(failure(403, "permission denied")));
            }
            let input = require!(upload::Input::parse(&request.body));
            let (run, generation) = input.binding();
            let run = run.to_owned();
            let ((scope, limit), pending) = require!(phase!(true, |db, now| {
                let scope = receipt::prepare_log_upload(
                    db,
                    &request,
                    project,
                    now,
                    credential_expiry,
                    &run,
                    generation,
                )?;
                let pending = upload::prepare(db, input, VERSION)?;
                Ok((scope, pending))
            }));
            let store = require!(self.directory.log(&scope).map_err(|_| read::unavailable()));
            let stored = require!(
                ready(upload::write(&store, &self.keys, &scope, limit, pending))
                    .and_then(|result| result)
            );
            let body = require!(phase!(true, |db, now| {
                let fresh = receipt::prepare_log_upload(
                    db,
                    &request,
                    project,
                    now,
                    credential_expiry,
                    &run,
                    generation,
                )?;
                if fresh != (scope, limit) {
                    return Err(failure(409, "CI log assignment changed"));
                }
                upload::commit(db, &run, stored)
            }));
            return Ok(Ok(Reply { status: 200, body }));
        }
        if receipt::is_route(&request.method, &request.route) {
            let pending = match require!(phase!(false, |db, now| {
                receipt::prepare(db, &request, project, now, credential_expiry)
            })) {
                receipt::Preparation::Replay(reply) => return Ok(Ok(reply)),
                receipt::Preparation::Read(pending) => pending,
            };
            let verified = if pending.manifest.object.key_version == VERSION {
                self.directory.log(&pending.scope).ok().and_then(|store| {
                    ready(verify_log(
                        &store,
                        &self.keys,
                        &pending.scope,
                        &pending.manifest,
                        crate::unix_seconds() as u64,
                        pending.summary_limit,
                        |_| true,
                    ))
                    .ok()?
                    .ok()
                })
            } else {
                None
            };
            return Ok(phase!(true, |db, now| {
                receipt::admit(
                    db,
                    &request,
                    project,
                    now,
                    credential_expiry,
                    verified.as_ref(),
                )
            }));
        }
        let page = require!(phase!(false, |db, now| {
            read::prepare(db, &request, project, now, credential_expiry)
        }));
        let output = self
            .directory
            .log(&page.scope)
            .map_err(|_| read::unavailable())
            .and_then(|store| {
                ready(read::read(
                    &store,
                    &self.keys,
                    &page,
                    crate::unix_seconds() as u64,
                ))
            })
            .and_then(|result| result);
        require!(phase!(false, |db, now| {
            let fresh = read::prepare(db, &request, project, now, credential_expiry)?;
            if fresh != page {
                return Err(read::unavailable());
            }
            Ok(())
        }));
        Ok(output.map(|body| Reply { status: 200, body }))
    }
}

// Local LogStore futures complete synchronously on the native host's blocking
// worker. An unexpected asynchronous backend fails closed.
fn ready<T>(future: impl Future<Output = T>) -> Result<T, Failure> {
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => Ok(value),
        Poll::Pending => Err(read::unavailable()),
    }
}

fn failure(status: u16, error: &'static str) -> Failure {
    Failure {
        status,
        body: serde_json::json!({"error":error}),
    }
}

#[cfg(test)]
pub(crate) fn private_test_tempdir() -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;

    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use serde_json::json;
    use tixology_ticket_archive::ci_log::{
        RunScope, Stream, finish_redacted, write_redacted_chunk,
    };

    use super::*;

    #[test]
    fn archived_chunks_survive_reopen_and_stay_scoped_and_encrypted() {
        let temp = private_test_tempdir();
        let project = temp.path().join("projects");
        let directory = temp.path().join("archive");
        fs::create_dir(&project).unwrap();
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let scope = RunScope {
            project: "example".into(),
            ticket: "ticket".into(),
            revision: 1,
            run_id: "run".into(),
            attempt: 1,
            policy: "fixture".into(),
            retain_until: 200,
        };
        let (manifest, summary) = {
            let archive = Archive::open(&directory, &project).unwrap();
            let store = archive.directory.log(&scope).unwrap();
            let first = ready(write_redacted_chunk(
                &store,
                &archive.keys,
                &scope,
                0,
                Stream::Stderr,
                b"error fixture\n",
            ))
            .unwrap()
            .unwrap();
            let retry = ready(write_redacted_chunk(
                &store,
                &archive.keys,
                &scope,
                0,
                Stream::Stderr,
                b"error fixture\n",
            ))
            .unwrap()
            .unwrap();
            assert_eq!(
                serde_json::to_value(&first).unwrap(),
                serde_json::to_value(retry).unwrap()
            );
            ready(finish_redacted(
                &store,
                &archive.keys,
                &scope,
                true,
                vec![first],
                10,
            ))
            .unwrap()
            .unwrap()
        };
        assert_eq!(summary.lines, ["error fixture"]);
        for entry in fs::read_dir(&directory).unwrap() {
            let file = entry.unwrap();
            assert_eq!(file.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            let bytes = fs::read(file.path()).unwrap();
            assert!(
                !bytes
                    .windows(b"error fixture".len())
                    .any(|window| window == b"error fixture")
            );
        }
        let reopened = Archive::open(&directory, &project).unwrap();
        let store = reopened.directory.log(&scope).unwrap();
        let page = read::LogPage {
            scope: scope.clone(),
            effective_deadline: scope.retain_until,
            manifest,
            offset: 0,
            limit: 4,
        };
        let response = ready(read::read(&store, &reopened.keys, &page, 100))
            .unwrap()
            .unwrap();
        assert_eq!(
            response,
            json!({
                "chunks":[{"position":0,"stream":"stderr","data":"ZXJyb3IgZml4dHVyZQo="}],
                "next_cursor":null,"complete":true
            })
        );
        assert_eq!(
            ready(read::read(&store, &reopened.keys, &page, 200))
                .unwrap()
                .unwrap_err()
                .status,
            503
        );
        let retained = read::LogPage {
            effective_deadline: 400,
            ..page.clone()
        };
        assert_eq!(
            ready(read::read(&store, &reopened.keys, &retained, 200))
                .unwrap()
                .unwrap(),
            response
        );
        let other = RunScope {
            project: "other".into(),
            ..scope
        };
        let other_store = reopened.directory.log(&other).unwrap();
        let wrong = read::LogPage {
            scope: other,
            ..page
        };
        assert_eq!(
            ready(read::read(&other_store, &reopened.keys, &wrong, 100))
                .unwrap()
                .unwrap_err()
                .status,
            503
        );

        fs::remove_file(directory.join("keys-v1")).unwrap();
        assert!(Archive::open(&directory, &project).is_err());
        assert!(!directory.join("keys-v1").exists());
    }
}
