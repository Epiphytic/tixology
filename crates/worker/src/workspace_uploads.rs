use futures_util::{
    StreamExt,
    future::{Either, select},
    stream,
};
use std::{future::Future, time::Duration};
use tixology_domain::workspace_uploads as uploads;
use tixology_ticket_archive::{
    ArchiveError,
    objects::{ObjectStore, WorkspaceNamespace},
    r2::{self, UploadBucket},
};
use worker::{Delay, Response, Result, SqlStorage, js_sys};

use crate::{
    AuthenticatedRequest, AuthoritySnapshot, Project, Sqlite, archive, database_error,
    error_response, failure_response, project_deadline, rearm, unix_seconds,
};

struct TimedUploadBucket<'a>(UploadBucket<'a>);

async fn storage_deadline<T>(
    operation: impl Future<Output = std::result::Result<T, ArchiveError>>,
) -> std::result::Result<T, ArchiveError> {
    match select(
        std::pin::pin!(operation),
        Delay::from(Duration::from_secs(10)),
    )
    .await
    {
        Either::Left((value, _)) => value,
        Either::Right(_) => Err(ArchiveError::Storage),
    }
}

impl ObjectStore for TimedUploadBucket<'_> {
    async fn put_if_absent(
        &self,
        key: &str,
        bytes: Vec<u8>,
    ) -> std::result::Result<(), ArchiveError> {
        storage_deadline(self.0.put_if_absent(key, bytes)).await
    }

    async fn get(&self, key: &str, limit: usize) -> std::result::Result<Vec<u8>, ArchiveError> {
        storage_deadline(self.0.get(key, limit)).await
    }

    async fn delete(&self, key: &str) -> std::result::Result<(), ArchiveError> {
        storage_deadline(self.0.delete(key)).await
    }
}

fn response(output: uploads::Output) -> Result<Response> {
    let mut response = match output {
        uploads::Output::Metadata(value) => Response::from_json(&value)?,
        uploads::Output::Bytes(bytes) => {
            let mut response = Response::from_bytes(bytes)?;
            response
                .headers_mut()
                .set("content-type", "application/octet-stream")?;
            response
                .headers_mut()
                .set("x-content-type-options", "nosniff")?;
            response
        }
    };
    response
        .headers_mut()
        .set("cache-control", "private, no-store")?;
    Ok(response)
}

pub(super) async fn dispatch(
    project: &Project,
    input: &AuthenticatedRequest,
    sql: &SqlStorage,
    snapshot: &AuthoritySnapshot,
    events: Vec<tixology_domain::WatchEvent>,
    order: futures_util::lock::MutexGuard<'_, ()>,
    route: uploads::Route<'_>,
) -> Result<Response> {
    let Some(limits) =
        uploads::Limits::configured(|name| project.env.var(name).ok().map(|v| v.to_string()))
    else {
        return failure_response(uploads::unavailable());
    };
    let db = Sqlite(sql);
    let preparation = (|| {
        let now = js_sys::Date::now() as i64 * 1000;
        snapshot.reconcile(&db, now / 1_000_000)?;
        let request = input.to_domain(now / 1_000_000);
        let context = uploads::Context::new(
            &db,
            &request,
            &input.project,
            &input.project_url,
            now,
            input.credential_expires_at,
        )?;
        uploads::prepare(
            &context,
            &route,
            limits,
            || {
                let version =
                    archive::ci_upload_version(&project.env).ok_or_else(uploads::unavailable)?;
                archive::artifact_upload_keys(&project.env, version)
                    .ok_or_else(uploads::unavailable)?;
                project
                    .env
                    .bucket(archive::BUCKET)
                    .map_err(|_| uploads::unavailable())?;
                Ok(version)
            },
            |session, chunk| {
                let keys = archive::artifact_upload_keys(&project.env, session.key_version)
                    .ok_or_else(uploads::unavailable)?;
                keys.reference(&chunk.record(session)?)
                    .map_err(|_| uploads::unavailable())
            },
        )
    })();
    project.publish(&events).await;
    let prepared = match preparation {
        Ok(prepared) => prepared,
        Err(error) => return failure_response(error),
    };
    if matches!(route, uploads::Route::Begin(..) | uploads::Route::Abort(..))
        && let Some(next) = project_deadline(&db, project.compaction_wake_floor())?
        && project
            .storage
            .get_alarm()
            .await?
            .is_none_or(|armed| armed > next * 1000)
    {
        rearm(
            &project.storage,
            Some(next),
            project.next_watch_deadline(),
            project.mirror_interval(),
        )
        .await?;
    }
    if let uploads::Prepared::Immediate(value) = prepared {
        return response(uploads::Output::Metadata(value));
    }
    drop(order);
    let session = prepared
        .session()
        .ok_or_else(|| database_error(uploads::unavailable()))?;
    let Some(keys) = archive::artifact_upload_keys(&project.env, session.key_version) else {
        return failure_response(uploads::unavailable());
    };
    let Ok(bucket) = project.env.bucket(archive::BUCKET) else {
        return failure_response(uploads::unavailable());
    };
    let adapter = TimedUploadBucket(UploadBucket(&bucket));
    let output = uploads::archive(&adapter, &keys, prepared, &input.body).await;
    let _order = project.transaction_order.lock().await;
    let fresh = match project.current_deployment(sql, &input.project).await {
        Ok(snapshot) => snapshot,
        Err(error) => return error.response(),
    };
    let (fresh, events) = project.persist_authority(fresh).await?;
    if matches!(fresh, AuthoritySnapshot::Pending) {
        return error_response("deployment authority synchronization pending", 503);
    }
    let result = (|| {
        let now = js_sys::Date::now() as i64 * 1000;
        fresh.reconcile(&db, now / 1_000_000)?;
        let request = input.to_domain(now / 1_000_000);
        let context = uploads::Context::new(
            &db,
            &request,
            &input.project,
            &input.project_url,
            now,
            input.credential_expires_at,
        )?;
        // Never expose a storage outcome to a caller whose permission ended.
        context.authorize(&route)?;
        uploads::finish(&context, output?)
    })();
    project.publish(&events).await;
    match result {
        Ok(output) => response(output),
        Err(error) => failure_response(error),
    }
}

/// Fence exact storage keys only after the domain has authorized retirement.
pub(super) async fn fence_workspace(
    bucket: &worker::Bucket,
    namespace: WorkspaceNamespace,
    key: &str,
) -> std::result::Result<(), ArchiveError> {
    storage_deadline(r2::fence_workspace(bucket, namespace, key)).await
}

/// Authenticate the queued pointer before fencing its namespace.
pub(super) async fn fence_retirement_object(
    project: &Project,
    pending: &tixology_domain::workspace_retirement::PendingObject,
) -> std::result::Result<(), tixology_domain::Failure> {
    let (bucket, keys) = archive::artifact_read_storage(&project.env, pending.key_version)
        .ok_or_else(uploads::unavailable)?;
    let (namespace, key) = pending.verify(&keys)?;
    fence_workspace(&bucket, namespace, key)
        .await
        .map_err(|_| uploads::unavailable())
}

pub(super) async fn collect_retirements(
    project: &Project,
    due: Vec<tixology_domain::workspace_retirement::PendingObject>,
) {
    use tixology_domain::workspace_retirement as retirement;

    let mut outcomes = stream::iter(due.into_iter().map(|object| async move {
        let fenced = fence_retirement_object(project, &object).await.is_ok();
        (object, fenced)
    }))
    .buffer_unordered(8);
    while let Some((object, fenced)) = outcomes.next().await {
        let _order = project.transaction_order.lock().await;
        let sql = project.storage.sql();
        let now = unix_seconds();
        let result = super::transaction_sync(&project.storage, || {
            let db = Sqlite(&sql);
            if fenced {
                retirement::acknowledge(&db, &object, now)
            } else {
                retirement::defer_object(&db, &object, now)
            }
            .map_err(super::database_error)
        });
        if result.is_err() {
            worker::console_error!("artifact retirement progress unavailable");
        }
    }
    let _order = project.transaction_order.lock().await;
    project.refresh_archive_alarm().await;
}

pub(super) async fn collect(project: &Project, due: Vec<(String, Vec<String>)>) {
    let bucket = project.env.bucket(archive::BUCKET).ok();
    for (generation, keys) in due {
        let expected = keys.len();
        let fenced = if let Some(bucket) = &bucket {
            stream::iter(keys.into_iter().map(|key| async move {
                fence_workspace(bucket, WorkspaceNamespace::Upload, &key)
                    .await
                    .ok()
                    .map(|()| key)
            }))
            .buffer_unordered(8)
            .filter_map(std::future::ready)
            .collect::<Vec<_>>()
            .await
        } else {
            Vec::new()
        };
        let _order = project.transaction_order.lock().await;
        let sql = project.storage.sql();
        if uploads::cleanup_checked(
            &Sqlite(&sql),
            &generation,
            unix_seconds(),
            &fenced,
            fenced.len() != expected,
        )
        .is_err()
        {
            worker::console_error!("artifact upload cleanup progress unavailable");
        }
    }
    let _order = project.transaction_order.lock().await;
    project.refresh_archive_alarm().await;
}

#[cfg(feature = "storage-probe")]
pub(super) async fn probe_marker(env: &worker::Env, project: &str) -> Result<Response> {
    use tixology_ticket_archive::{
        ArchiveRecord,
        objects::{put_verified, read_object},
    };
    let invalid = |_| worker::Error::RustError("artifact retirement fixture failed".into());
    let Some(keys) = archive::ci_upload_version(env)
        .and_then(|version| archive::artifact_upload_keys(env, version))
    else {
        return error_response("fixture archive unavailable", 503);
    };
    let bucket = env.bucket(archive::BUCKET)?;
    let store = UploadBucket(&bucket);
    let record = ArchiveRecord::new(project, "artifact-marker-fixture/namespace", 1, b"")
        .map_err(invalid)?;
    let race =
        ArchiveRecord::new(project, "artifact-marker-fixture/race", 1, b"").map_err(invalid)?;
    let ordinary = tixology_ticket_archive::r2::ArchiveBucket::with_key_ring(&bucket, &keys);
    let pointer = keys.reference(&record).map_err(invalid)?;
    let raw_key = WorkspaceNamespace::Artifact
        .bucket_key(&pointer.key)
        .map_err(invalid)?;
    let upload_key = WorkspaceNamespace::Upload
        .bucket_key(&pointer.key)
        .map_err(invalid)?;
    let race_pointer = keys.reference(&race).map_err(invalid)?;
    let race_key = WorkspaceNamespace::Artifact
        .bucket_key(&race_pointer.key)
        .map_err(invalid)?;
    if bucket
        .head(&raw_key)
        .await?
        .is_some_and(|object| object.size() == 0)
        && bucket
            .head(&upload_key)
            .await?
            .is_some_and(|object| object.size() == 0)
    {
        let late_raw = ordinary.put_verified(&record, b"").await;
        let late_upload = put_verified(&store, &keys, &record, b"").await;
        let race_persisted = bucket
            .head(&race_key)
            .await?
            .is_some_and(|object| object.size() == 0);
        let late_race = ordinary.put_verified(&race, b"").await;
        return Response::from_json(&serde_json::json!({
            "reopened_raw_denied": matches!(late_raw,Err(ArchiveError::Integrity)),
            "reopened_upload_denied": matches!(late_upload,Err(ArchiveError::Integrity)),
            "reopened_race_denied": race_persisted && matches!(late_race,Err(ArchiveError::Integrity)),
        }));
    }
    put_verified(&store, &keys, &record, b"")
        .await
        .map_err(invalid)?;
    ordinary.put_verified(&record, b"").await.map_err(invalid)?;
    fence_workspace(&bucket, WorkspaceNamespace::Upload, &pointer.key)
        .await
        .map_err(invalid)?;
    let late = put_verified(&store, &keys, &record, b"").await;
    let read = read_object(&store, &keys, &record, &pointer, 0).await;
    let single_before = ordinary.read(&record, &pointer).await.is_ok();
    fence_workspace(&bucket, WorkspaceNamespace::Artifact, &pointer.key)
        .await
        .map_err(invalid)?;
    fence_workspace(&bucket, WorkspaceNamespace::Artifact, &pointer.key)
        .await
        .map_err(invalid)?;
    if bucket.head(&race_key).await?.is_some() {
        return Err(invalid(ArchiveError::Integrity));
    }
    let (fenced, write) = futures_util::future::join(
        fence_workspace(&bucket, WorkspaceNamespace::Artifact, &race_pointer.key),
        ordinary.put_verified(&race, b""),
    )
    .await;
    fenced.map_err(invalid)?;
    if !matches!(write, Ok(_) | Err(ArchiveError::Integrity)) {
        return Err(invalid(ArchiveError::Storage));
    }
    let race_marker = bucket
        .head(&race_key)
        .await?
        .is_some_and(|object| object.size() == 0);
    let race_read = ordinary.read(&race, &race_pointer).await;
    let late_race = ordinary.put_verified(&race, b"").await;
    let late_single = ordinary.put_verified(&record, b"").await;
    let read_single = ordinary.read(&record, &pointer).await;
    Response::from_json(&serde_json::json!({
        "late_put_denied": matches!(late, Err(ArchiveError::Integrity)),
        "marker_denied": matches!(read, Err(ArchiveError::Integrity)),
        "single_untouched_by_upload_fence": single_before,
        "single_late_put_denied": matches!(late_single,Err(ArchiveError::Integrity)),
        "single_marker_denied": matches!(read_single,Err(ArchiveError::Integrity)),
        "fresh_race_denied": race_marker
            && matches!(race_read,Err(ArchiveError::Integrity))
            && matches!(late_race,Err(ArchiveError::Integrity)),
    }))
}
