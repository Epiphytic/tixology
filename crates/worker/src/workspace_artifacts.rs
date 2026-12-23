use futures_util::future::{Either, select};
use std::{future::Future, time::Duration};
use tixology_domain::{
    Failure, Reply,
    workspace_artifacts::{self as artifacts, Prepared},
};
use tixology_ticket_archive::{ArchiveError, r2::ArchiveBucket};
use worker::{Delay, Response, Result, SqlStorage, js_sys};

use crate::{
    AuthenticatedRequest, AuthoritySnapshot, Project, Sqlite, archive, error_response,
    failure_response,
};

async fn deadline<T>(
    operation: impl Future<Output = std::result::Result<T, ArchiveError>>,
) -> std::result::Result<T, Failure> {
    match select(
        std::pin::pin!(operation),
        Delay::from(Duration::from_secs(10)),
    )
    .await
    {
        Either::Left((Ok(value), _)) => Ok(value),
        _ => Err(artifacts::unavailable()),
    }
}

enum Archived {
    Write(artifacts::Write, tixology_ticket_archive::ObjectReference),
    Read(artifacts::Read, std::result::Result<Vec<u8>, Failure>),
}

async fn archive_io(
    project: &Project,
    prepared: Prepared,
    reservation: Option<&tixology_ticket_archive::ObjectReference>,
) -> std::result::Result<Archived, Failure> {
    match prepared {
        Prepared::Reply(_) => Err(artifacts::unavailable()),
        Prepared::Write(write) => {
            let version =
                archive::ci_upload_version(&project.env).ok_or_else(artifacts::unavailable)?;
            let (bucket, keys) = archive::ci_upload_storage(&project.env, version)
                .ok_or_else(artifacts::unavailable)?;
            let adapter = ArchiveBucket::with_key_ring(&bucket, &keys);
            let record = write.record()?;
            let expected = keys
                .reference(&record)
                .map_err(|_| artifacts::unavailable())?;
            if Some(&expected) != reservation {
                return Err(artifacts::unavailable());
            }
            let verified = deadline(adapter.put_verified(&record, &write.bytes)).await?;
            Ok(Archived::Write(*write, verified.reference().clone()))
        }
        Prepared::Read(pointer) => {
            let output = async {
                let (bucket, keys) =
                    archive::artifact_read_storage(&project.env, pointer.reference.key_version)
                        .ok_or_else(artifacts::unavailable)?;
                let adapter = ArchiveBucket::with_key_ring(&bucket, &keys);
                let record = pointer.record()?;
                deadline(adapter.read(&record, &pointer.reference)).await
            }
            .await;
            Ok(Archived::Read(pointer, output))
        }
    }
}

fn response(reply: std::result::Result<Reply, Failure>) -> Result<Response> {
    match reply {
        Ok(reply) => {
            let response = Response::from_json(&reply.body)?.with_status(reply.status);
            response
                .headers()
                .set("Cache-Control", "private, no-store")?;
            Ok(response)
        }
        Err(error) => failure_response(error),
    }
}

pub(super) async fn dispatch(
    project: &Project,
    input: &AuthenticatedRequest,
    sql: &SqlStorage,
    snapshot: &AuthoritySnapshot,
    events: Vec<tixology_domain::WatchEvent>,
    order: futures_util::lock::MutexGuard<'_, ()>,
) -> Result<Response> {
    let db = Sqlite(sql);
    let authorize = |snapshot: &AuthoritySnapshot| {
        let now = js_sys::Date::now() as i64 * 1000;
        snapshot.reconcile(&db, now / 1_000_000)?;
        artifacts::prepare(
            &db,
            &input.to_domain(now / 1_000_000),
            &input.project,
            &input.project_url,
            now,
            input.credential_expires_at,
        )
    };
    let prepared = authorize(snapshot);
    project.publish(&events).await;
    let pending = match prepared {
        Ok(Prepared::Reply(reply)) => return response(Ok(reply)),
        Ok(pending) => pending,
        Err(error) => return failure_response(error),
    };
    let reservation = if let Prepared::Write(write) = &pending {
        let prepared = (|| {
            let version =
                archive::ci_upload_version(&project.env).ok_or_else(artifacts::unavailable)?;
            let (_, keys) = archive::ci_upload_storage(&project.env, version)
                .ok_or_else(artifacts::unavailable)?;
            let reference = keys
                .reference(&write.record()?)
                .map_err(|_| artifacts::unavailable())?;
            let now = js_sys::Date::now() as i64 * 1000;
            write.reserve(
                &db,
                &input.to_domain(now / 1_000_000),
                now,
                input.credential_expires_at,
                &reference,
            )?;
            Ok(reference)
        })();
        match prepared {
            Ok(reference) => Some(reference),
            Err(error) => return failure_response(error),
        }
    } else {
        None
    };
    drop(order);
    let archived = match archive_io(project, pending, reservation.as_ref()).await {
        Ok(archived) => archived,
        Err(error) => return failure_response(error),
    };

    let _order = project.transaction_order.lock().await;
    let fresh = match project.current_deployment(sql, &input.project).await {
        Ok(snapshot) => snapshot,
        Err(error) => return error.response(),
    };
    let (fresh, events) = project.persist_authority(fresh).await?;
    if matches!(fresh, AuthoritySnapshot::Pending) {
        return error_response("deployment authority synchronization pending", 503);
    }

    let reply = match archived {
        Archived::Write(write, reference) => {
            let now = js_sys::Date::now() as i64 * 1000;
            fresh.reconcile(&db, now / 1_000_000).and_then(|()| {
                write.commit(
                    &db,
                    &input.to_domain(now / 1_000_000),
                    now,
                    input.credential_expires_at,
                    &reference,
                )
            })
        }
        Archived::Read(pointer, output) => match authorize(&fresh) {
            Ok(Prepared::Read(current)) if current == pointer => {
                output.and_then(|bytes| pointer.reply(bytes))
            }
            Ok(_) => Err(artifacts::unavailable()),
            Err(error) => Err(error),
        },
    };
    project.publish(&events).await;
    response(reply)
}
