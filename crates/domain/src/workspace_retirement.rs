//! Internal source-side retirement. Only an attested policy coordinator may
//! advance a provisional lock to irreversible retirement.
use ::serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Db, Failure, workspace_artifacts::id_valid};
use tixology_ticket_archive::{
    ArchiveKeyRing, ArchiveRecord, ObjectReference, objects::WorkspaceNamespace,
};

pub const SCHEMA_VERSION: u32 = 160;

const LOCK_SECONDS: i64 = 60;
const BATCH: i64 = 32;
const RETRY_SECONDS: i64 = 10;
const PROVISIONAL: &str = "artifact retirement in progress";

pub(super) fn is_provisional_lock(error: &Failure) -> bool {
    error.status == 409 && error.body["error"].as_str() == Some(PROVISIONAL)
}

fn query(db: &dyn Db, sql: &str, args: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, args).map_err(|_| Failure::internal())
}

fn stale() -> Failure {
    Failure::new(409, "artifact retirement lock changed")
}

pub fn guard(db: &dyn Db, artifact: &str, now: i64) -> Result<(), Failure> {
    if let Some(row) = query(
        db,
        "SELECT retired_at FROM workspace_retirement_members m
        JOIN workspace_retirements r USING(operation) WHERE m.artifact=?1
          AND (r.retired_at IS NOT NULL OR r.expires_at>?2)",
        &[json!(artifact), json!(now)],
    )?
    .pop()
    {
        return Err(if row["retired_at"].is_null() {
            Failure::new(409, PROVISIONAL)
        } else {
            crate::forest::not_found()
        });
    }
    Ok(())
}

pub fn begin(db: &dyn Db, root: &str, operation_id: &str, now: i64) -> Result<(), Failure> {
    if !id_valid(root) || !id_valid(operation_id) {
        return Err(Failure::bad_request(
            "invalid artifact retirement identifier",
        ));
    }
    query(
        db,
        "DELETE FROM workspace_retirements WHERE retired_at IS NULL AND expires_at<=?1",
        &[json!(now)],
    )?;
    let applied = query(
        db,
        "WITH RECURSIVE family(id) AS (
           SELECT ?2 UNION SELECT edge.id FROM workspace_retirement_derivatives edge
           JOIN family ON edge.source=family.id
         )
         INSERT INTO workspace_retirements(operation,root,expires_at)
         SELECT ?1,?2,?3
         WHERE EXISTS (SELECT 1 FROM workspace_artifacts WHERE id=?2
           UNION ALL SELECT 1 FROM workspace_uploads WHERE id=?2 AND state='published'
           UNION ALL SELECT 1 FROM workspace_artifact_write_reservations WHERE artifact=?2)
         AND NOT EXISTS (SELECT 1 FROM workspace_retirement_derivatives WHERE id=?2 AND source IS NOT NULL)
         AND NOT EXISTS (SELECT 1 FROM workspace_retirement_closed_leases WHERE operation=?1)
         AND NOT EXISTS (SELECT 1 FROM family JOIN workspace_retirement_members m ON m.artifact=family.id)
         ON CONFLICT DO NOTHING RETURNING operation",
        &[
            json!(operation_id),
            json!(root),
            json!(now.saturating_add(LOCK_SECONDS)),
        ],
    )?;
    if applied.is_empty()
        && query(
            db,
            "SELECT 1 FROM workspace_retirements
        WHERE operation=?1 AND root=?2 AND retired_at IS NULL AND expires_at>?3",
            &[json!(operation_id), json!(root), json!(now)],
        )?
        .is_empty()
    {
        return Err(stale());
    }
    Ok(())
}

pub fn cancel(db: &dyn Db, root: &str, operation_id: &str) -> Result<(), Failure> {
    query(
        db,
        "DELETE FROM workspace_retirements WHERE root=?1 AND operation=?2 AND retired_at IS NULL",
        &[json!(root), json!(operation_id)],
    )?;
    Ok(())
}

pub(super) struct WriteReservation<'a> {
    pub artifact: &'a str,
    pub source: Option<&'a str>,
    pub owner: &'a str,
    pub origin: &'a str,
    pub digest: &'a str,
    pub reference: &'a ObjectReference,
}

impl WriteReservation<'_> {
    fn args(&self) -> [Value; 7] {
        [
            json!(self.artifact),
            json!(self.source.unwrap_or_default()),
            json!(self.owner),
            json!(self.origin),
            json!(self.digest),
            json!(self.reference.key),
            json!(self.reference.key_version),
        ]
    }

    fn guard(&self, db: &dyn Db, now: i64) -> Result<(), Failure> {
        guard(db, self.artifact, now)?;
        if let Some(source) = self.source {
            guard(db, source, now)?;
        }
        if !query(
            db,
            "SELECT 1 FROM workspace_retirement_objects
             WHERE namespace='artifact' AND object_key=?1 LIMIT 1",
            &[json!(self.reference.key)],
        )?
        .is_empty()
        {
            return Err(crate::forest::not_found());
        }
        Ok(())
    }

    pub fn reserve(&self, db: &dyn Db, now: i64) -> Result<(), Failure> {
        self.guard(db, now)?;
        let mut args = self.args().to_vec();
        args.push(json!(now));
        query(
            db,
            "INSERT INTO workspace_artifact_write_reservations
             (artifact,source,owner,origin,digest,object_key,key_version,reserved_at)
             SELECT ?1,?2,?3,?4,?5,?6,?7,?8
             WHERE NOT EXISTS (SELECT 1 FROM workspace_uploads WHERE id=?1)
               AND NOT EXISTS (SELECT 1 FROM workspace_artifacts WHERE id=?1 AND NOT (
                 owner=?3 AND origin=?4 AND sha256 IS ?5 AND object_key IS ?6 AND key_version IS ?7))
             ON CONFLICT DO NOTHING",
            &args,
        )?;
        self.require(db, now)
    }

    pub fn require(&self, db: &dyn Db, now: i64) -> Result<(), Failure> {
        self.guard(db, now)?;
        if query(
            db,
            "SELECT 1 FROM workspace_artifact_write_reservations
             WHERE artifact=?1 AND source=?2 AND origin=?4
               AND digest=?5 AND object_key=?6 AND key_version=?7",
            &self.args(),
        )?
        .is_empty()
        {
            return Err(Failure::new(
                409,
                "artifact archive write reservation changed",
            ));
        }
        Ok(())
    }
}

pub fn retire(db: &dyn Db, root: &str, operation_id: &str, now: i64) -> Result<(), Failure> {
    let changed = query(db,"UPDATE workspace_retirements SET retired_at=?3
        WHERE root=?1 AND operation=?2 AND retired_at IS NULL AND expires_at>?3 RETURNING operation",
        &[json!(root),json!(operation_id),json!(now)])?;
    if changed.is_empty()
        && query(
            db,
            "SELECT 1 FROM workspace_retirements
        WHERE root=?1 AND operation=?2 AND retired_at IS NOT NULL",
            &[json!(root), json!(operation_id)],
        )?
        .is_empty()
    {
        return Err(stale());
    }
    complete(db, operation_id, now)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PendingObject {
    pub operation: String,
    namespace: String,
    object_key: String,
    origin: String,
    record_id: String,
    digest: String,
    pub key_version: u32,
}

impl PendingObject {
    pub fn verify(&self, keys: &ArchiveKeyRing) -> Result<(WorkspaceNamespace, &str), Failure> {
        let mut digest = [0; 32];
        hex::decode_to_slice(&self.digest, &mut digest).map_err(|_| Failure::internal())?;
        let record = ArchiveRecord::from_digest(&self.origin, &self.record_id, 1, digest)
            .map_err(|_| Failure::internal())?;
        let reference = ObjectReference {
            key: self.object_key.clone(),
            key_version: self.key_version,
        };
        keys.verify_reference(&record, &reference)
            .map_err(|_| Failure::internal())?;
        let namespace = match (self.namespace.as_str(), self.record_id.split('/').next()) {
            ("artifact", Some("workspace-artifact")) => WorkspaceNamespace::Artifact,
            ("upload", Some("workspace-upload")) => WorkspaceNamespace::Upload,
            _ => return Err(Failure::internal()),
        };
        Ok((namespace, &self.object_key))
    }
}

/// Recover committed retirement work, including operations with no unfenced
/// objects whose completion transaction was interrupted.
pub fn unfinished(db: &dyn Db, now: i64) -> Result<Vec<(String, String)>, Failure> {
    query(
        db,
        "SELECT root,operation FROM workspace_retirements
         WHERE retired_at IS NOT NULL AND completed_at IS NULL AND retry_at<=?1
         ORDER BY retry_at,retired_at,operation LIMIT ?2",
        &[json!(now), json!(BATCH)],
    )?
    .into_iter()
    .map(|row| {
        let field = |name| {
            row[name]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(Failure::internal)
        };
        Ok((field("root")?, field("operation")?))
    })
    .collect()
}

pub fn pending(db: &dyn Db, operation_id: &str, now: i64) -> Result<Vec<PendingObject>, Failure> {
    query(
        db,
        "SELECT operation,namespace,object_key,origin,record_id,digest,key_version
      FROM workspace_retirement_objects WHERE operation=?1 AND fenced_at IS NULL AND retry_at<=?2
      ORDER BY retry_at,namespace,object_key LIMIT ?3",
        &[json!(operation_id), json!(now), json!(BATCH)],
    )?
    .into_iter()
    .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
    .collect()
}

pub fn defer_operation(db: &dyn Db, operation_id: &str, now: i64) -> Result<(), Failure> {
    defer_operation_until(db, operation_id, now.saturating_add(RETRY_SECONDS))
}

fn defer_operation_until(db: &dyn Db, operation_id: &str, deadline: i64) -> Result<(), Failure> {
    query(
        db,
        "UPDATE workspace_retirements SET retry_at=max(retry_at,?2)
         WHERE operation=?1 AND retired_at IS NOT NULL AND completed_at IS NULL",
        &[json!(operation_id), json!(deadline)],
    )?;
    Ok(())
}

pub fn defer_object(db: &dyn Db, object: &PendingObject, now: i64) -> Result<(), Failure> {
    query(
        db,
        "UPDATE workspace_retirement_objects SET retry_at=max(retry_at,?4)
         WHERE operation=?1 AND namespace=?2 AND object_key=?3 AND fenced_at IS NULL",
        &[
            json!(object.operation),
            json!(object.namespace),
            json!(object.object_key),
            json!(now.saturating_add(RETRY_SECONDS)),
        ],
    )?;
    Ok(())
}

pub fn next_deadline(db: &dyn Db) -> Result<Option<i64>, Failure> {
    Ok(query(
        db,
        "SELECT min(retry_at) AS deadline FROM workspace_retirements
         WHERE retired_at IS NOT NULL AND completed_at IS NULL",
        &[],
    )?
    .first()
    .and_then(|row| row["deadline"].as_i64()))
}

/// Run under a write transaction before performing physical I/O.
pub fn claim(db: &dyn Db, now: i64) -> Result<Vec<PendingObject>, Failure> {
    const MAX_KEYS: usize = 8;
    let mut claimed = Vec::new();
    for (root, operation) in unfinished(db, now)? {
        retire(db, &root, &operation, now)?;
        let items = pending(db, &operation, now)?;
        if items.is_empty() {
            defer_operation(db, &operation, now)?;
            continue;
        }
        for item in items.into_iter().take(MAX_KEYS - claimed.len()) {
            defer_object(db, &item, now)?;
            claimed.push(item);
        }
        if claimed.len() == MAX_KEYS {
            // Yield the next batch to operations that still have an earlier due time.
            defer_operation_until(db, &operation, now.saturating_add(1))?;
            break;
        }
    }
    Ok(claimed)
}

pub fn acknowledge(db: &dyn Db, object: &PendingObject, now: i64) -> Result<(), Failure> {
    let acknowledged = query(
        db,
        "UPDATE workspace_retirement_objects SET fenced_at=coalesce(fenced_at,?8)
        WHERE operation=?1 AND namespace=?2 AND object_key=?3 AND origin=?4
          AND record_id=?5 AND digest=?6 AND key_version=?7 RETURNING operation",
        &[
            json!(object.operation),
            json!(object.namespace),
            json!(object.object_key),
            json!(object.origin),
            json!(object.record_id),
            json!(object.digest),
            json!(object.key_version),
            json!(now),
        ],
    )?;
    if acknowledged.is_empty() {
        return Err(stale());
    }
    complete(db, &object.operation, now)
}

fn complete(db: &dyn Db, operation_id: &str, now: i64) -> Result<(), Failure> {
    query(
        db,
        "UPDATE workspace_retirements SET completed_at=?2
       WHERE operation=?1 AND retired_at IS NOT NULL AND completed_at IS NULL AND NOT EXISTS (
         SELECT 1 FROM workspace_retirement_objects WHERE operation=?1 AND fenced_at IS NULL)",
        &[json!(operation_id), json!(now)],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Operation, Request, authority::rdf_validation_tests::Sqlite};

    fn fixture() -> Sqlite {
        let db = Sqlite(rusqlite::Connection::open_in_memory().unwrap());
        for sql in [
            include_str!("../../../migrations/0149_workspace_artifacts.sql"),
            include_str!("../../../migrations/0150_workspace_uploads.sql"),
            include_str!("../../../migrations/0152_workspace_media.sql"),
            include_str!("../../../migrations/0154_workspace_transcription.sql"),
            include_str!("../../../migrations/0160_workspace_retirement.sql"),
        ] {
            db.0.execute_batch(sql).unwrap();
        }
        db
    }

    #[test]
    fn provisional_and_retired_links_hide_metadata_without_releasing_bytes() {
        let db = fixture();
        let root = "a".repeat(32);
        let operation = "b".repeat(32);
        db.0.execute("INSERT INTO workspace_artifacts(id,owner,origin,created_at,provenance,url)
                     VALUES (?1,'owner','https://fixture.invalid',1,'fixture','https://example.invalid')",
                     [&root]).unwrap();
        let req = Request {
            method: "GET".into(),
            route: String::new(),
            body: Vec::new(),
            principal: "owner".into(),
            event_id: String::new(),
            valid_until: 100,
            now: 50,
            operator: "fixture".into(),
        };
        let op = Operation::new(&db, &req, "fixture", 0);
        begin(&db, &root, &operation, 40).unwrap();
        assert!(crate::workspace_artifacts::lookup(&op, &root).is_err());
        cancel(&db, &root, &operation).unwrap();
        assert!(
            crate::workspace_artifacts::lookup(&op, &root)
                .unwrap()
                .is_some()
        );
        assert!(begin(&db, &root, &operation, 40).is_err());
        let operation = "f".repeat(32);
        begin(&db, &root, &operation, 40).unwrap();
        retire(&db, &root, &operation, 50).unwrap();
        assert!(crate::workspace_artifacts::lookup(&op, &root).is_err());
        assert!(pending(&db, &operation, 100).unwrap().is_empty());
    }
    #[test]
    fn family_fences_reserved_derivatives_and_multipart_before_quota_release() {
        let db = fixture();
        let root = "a".repeat(32);
        let operation = "b".repeat(32);
        let derivative = "c".repeat(32);
        let generation = "d".repeat(32);
        let other = "e".repeat(32);
        let origin = "https://fixture.invalid";
        let digest = [7; 32];
        let digest_hex = hex::encode(digest);
        let key = || tixology_ticket_archive::ArchiveKeys::new(1, [1; 32], [2; 32]).unwrap();
        let keys = ArchiveKeyRing::new(Some(1), [key()]).unwrap();
        let record = ArchiveRecord::from_digest(
            origin,
            &format!("workspace-upload/{root}/{generation}/0"),
            1,
            digest,
        )
        .unwrap();
        let chunk = keys.reference(&record).unwrap();
        let record = ArchiveRecord::from_digest(
            origin,
            &format!("workspace-artifact/{derivative}"),
            1,
            digest,
        )
        .unwrap();
        let preview = keys.reference(&record).unwrap();
        let ring = ArchiveKeyRing::new(
            Some(2),
            [
                key(),
                tixology_ticket_archive::ArchiveKeys::new(2, [3; 32], [4; 32]).unwrap(),
            ],
        )
        .unwrap();
        db.0.execute(
            "INSERT INTO workspace_uploads(id,generation,owner,origin,created_at,expires_at,state,size,sha256,media_type,provenance,retention_policy,key_version)
             VALUES (?1,?2,'owner',?3,1,100,'published',123,?4,'text/plain','fixture','fixture',1)",
            rusqlite::params![root,generation,origin,digest_hex],
        ).unwrap();
        db.0.execute(
            "INSERT INTO workspace_upload_chunks(generation,position,size,sha256,object_key,stored)
             VALUES (?1,0,123,?2,?3,1)",
            rusqlite::params![generation, digest_hex, chunk.key],
        )
        .unwrap();
        let reservation = WriteReservation {
            artifact: &derivative,
            source: Some(&root),
            owner: "owner",
            origin,
            digest: &digest_hex,
            reference: &preview,
        };
        reservation.reserve(&db, 1).unwrap();
        assert_eq!(begin(&db, &derivative, &other, 1).unwrap_err().status, 409);
        begin(&db, &root, &operation, 2).unwrap();
        assert_eq!(begin(&db, &derivative, &other, 3).unwrap_err().status, 409);
        assert_eq!(guard(&db, &derivative, 3).unwrap_err().status, 409);
        assert!(
            WriteReservation {
                artifact: &other,
                ..reservation
            }
            .reserve(&db, 3)
            .is_err()
        );
        assert!(retire(&db, &root, &operation, 62).is_err());
        assert!(guard(&db, &derivative, 62).is_ok());
        assert!(begin(&db, &root, &operation, 63).is_err());
        let operation = "f".repeat(32);
        begin(&db, &root, &operation, 63).unwrap();
        retire(&db, &root, &operation, 64).unwrap();
        assert_eq!(
            unfinished(&db, 100).unwrap(),
            vec![(root.clone(), operation.clone())]
        );
        let pending = pending(&db, &operation, 100).unwrap();
        assert_eq!(pending.len(), 2);
        assert_eq!(
            pending[0].verify(&ring).unwrap(),
            (WorkspaceNamespace::Artifact, preview.key.as_str())
        );
        assert_eq!(
            pending[1].verify(&ring).unwrap(),
            (WorkspaceNamespace::Upload, chunk.key.as_str())
        );
        assert_eq!(pending[0].key_version, 1);
        defer_object(&db, &pending[0], 64).unwrap();
        assert_eq!(self::pending(&db, &operation, 73).unwrap().len(), 1);
        assert_eq!(self::pending(&db, &operation, 74).unwrap().len(), 2);
        defer_operation(&db, &operation, 64).unwrap();
        assert!(unfinished(&db, 73).unwrap().is_empty());
        assert_eq!(unfinished(&db, 74).unwrap().len(), 1);
        let mut tampered = pending[0].clone();
        tampered.namespace = "upload".into();
        assert!(tampered.verify(&ring).is_err());
        tampered.namespace = "artifact".into();
        tampered.record_id.push('x');
        assert!(tampered.verify(&ring).is_err());
        assert!(acknowledge(&db, &tampered, 65).is_err());
        acknowledge(&db, &pending[0], 65).unwrap();
        retire(&db, &root, &operation, 66).unwrap();
        let size = || {
            db.0.query_row(
                "SELECT size FROM workspace_uploads WHERE id=?1",
                [&root],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
        };
        assert_eq!(size(), 123);
        acknowledge(&db, &pending[1], 67).unwrap();
        acknowledge(&db, &pending[0], 68).unwrap();
        assert_eq!(size(), 0);
        assert!(unfinished(&db, 100).unwrap().is_empty());
        assert_eq!(guard(&db, &root, 1000).unwrap_err().status, 404);
        assert_eq!(guard(&db, &derivative, 1000).unwrap_err().status, 404);
    }
    #[test]
    fn stale_single_write_cannot_reserve_a_url_or_multipart_id() {
        let db = fixture();
        let url = "a".repeat(32);
        let upload = "b".repeat(32);
        db.0.execute(
            "INSERT INTO workspace_artifacts(id,owner,origin,created_at,provenance,url)
             VALUES (?1,'owner','https://fixture.invalid',1,'fixture','https://example.invalid')",
            [&url],
        )
        .unwrap();
        db.0.execute(
            "INSERT INTO workspace_uploads(id,generation,owner,origin,created_at,expires_at,state,size,sha256,media_type,provenance,retention_policy,key_version)
             VALUES (?1,'generation','owner','https://fixture.invalid',1,100,'active',123,'digest','text/plain','fixture','fixture',1)",
            [&upload],
        ).unwrap();
        for id in [&url, &upload] {
            let record = ArchiveRecord::from_digest(
                "https://fixture.invalid",
                &format!("workspace-artifact/{id}"),
                1,
                [7; 32],
            )
            .unwrap();
            let keys = tixology_ticket_archive::ArchiveKeys::new(1, [1; 32], [2; 32]).unwrap();
            let ring = ArchiveKeyRing::new(Some(1), [keys]).unwrap();
            let reference = ring.reference(&record).unwrap();
            let reservation = WriteReservation {
                artifact: id,
                source: None,
                owner: "owner",
                origin: "https://fixture.invalid",
                digest: &hex::encode([7; 32]),
                reference: &reference,
            };
            assert_eq!(reservation.reserve(&db, 2).unwrap_err().status, 409);
            assert_eq!(
                db.0.query_row(
                    "SELECT count(*) FROM workspace_artifact_write_reservations WHERE artifact=?1",
                    [id],
                    |row| row.get::<_, i64>(0)
                )
                .unwrap(),
                0
            );
        }
    }
    #[test]
    fn orphan_attempts_can_be_replaced_and_fenced_without_touching_a_later_link() {
        let db = fixture();
        let source = "a".repeat(32);
        let artifact = "c".repeat(32);
        let operation = "b".repeat(32);
        let origin = "https://fixture.invalid";
        db.0.execute(
            "INSERT INTO workspace_artifacts(id,owner,origin,created_at,provenance,url)
             VALUES (?1,'owner',?2,1,'fixture','https://example.invalid')",
            rusqlite::params![source, origin],
        )
        .unwrap();
        let old_key = || tixology_ticket_archive::ArchiveKeys::new(1, [1; 32], [2; 32]).unwrap();
        let new_key = || tixology_ticket_archive::ArchiveKeys::new(2, [3; 32], [4; 32]).unwrap();
        let ring = ArchiveKeyRing::new(Some(2), [old_key(), new_key()]).unwrap();
        for (index, bytes) in [b"failed".as_slice(), b"replacement".as_slice()]
            .into_iter()
            .enumerate()
        {
            let record =
                ArchiveRecord::new(origin, &format!("workspace-artifact/{artifact}"), 1, bytes)
                    .unwrap();
            let pointer = if index == 0 {
                ArchiveKeyRing::new(Some(1), [old_key()])
                    .unwrap()
                    .reference(&record)
                    .unwrap()
            } else {
                ring.reference(&record).unwrap()
            };
            let attempt = WriteReservation {
                artifact: &artifact,
                source: Some(&source),
                owner: if index == 0 { "owner" } else { "another" },
                origin,
                digest: &hex::encode(<sha2::Sha256 as sha2::Digest>::digest(bytes)),
                reference: &pointer,
            };
            attempt.reserve(&db, 1).unwrap();
        }
        db.0.execute(
            "INSERT INTO workspace_artifacts(id,owner,origin,created_at,provenance,url)
             VALUES (?1,'another',?2,1,'fixture','https://example.invalid/retained')",
            rusqlite::params![artifact, origin],
        )
        .unwrap();
        begin(&db, &source, &operation, 2).unwrap();
        retire(&db, &source, &operation, 3).unwrap();
        assert!(guard(&db, &artifact, 4).is_ok());
        let batch = pending(&db, &operation, 100).unwrap();
        assert_eq!(batch.len(), 2);
        for item in batch {
            assert_eq!(item.verify(&ring).unwrap().0, WorkspaceNamespace::Artifact);
            acknowledge(&db, &item, 4).unwrap();
        }
        assert_eq!(
            db.0.query_row(
                "SELECT count(*) FROM workspace_artifacts WHERE id=?1",
                [&artifact],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            1
        );
    }
    #[test]
    fn claims_bound_storage_work_and_recover_expired_attempts() {
        let db = fixture();
        let root = "a".repeat(32);
        let operation = "b".repeat(32);
        db.0.execute(
            "INSERT INTO workspace_retirements(operation,root,expires_at,retired_at)
             VALUES (?1,?2,1,2)",
            rusqlite::params![operation, root],
        )
        .unwrap();
        for index in 0..9 {
            db.0.execute(
                "INSERT INTO workspace_retirement_objects
                 (operation,namespace,object_key,origin,record_id,digest,key_version)
                 VALUES (?1,'artifact',?2,'fixture','record','digest',1)",
                rusqlite::params![operation, format!("key-{index}")],
            )
            .unwrap();
        }
        assert_eq!(claim(&db, 10).unwrap().len(), 8);
        assert!(claim(&db, 10).unwrap().is_empty());
        assert_eq!(next_deadline(&db).unwrap(), Some(11));
        assert_eq!(claim(&db, 11).unwrap().len(), 1);
        assert!(claim(&db, 11).unwrap().is_empty());
        assert_eq!(next_deadline(&db).unwrap(), Some(21));
        assert!(claim(&db, 20).unwrap().is_empty());
        assert_eq!(claim(&db, 21).unwrap().len(), 8);
    }
    #[test]
    fn saturated_failing_family_yields_to_other_operations() {
        let db = fixture();
        for (index, count) in [(1, 256), (2, 1)] {
            let operation = format!("{index:032x}");
            let root = format!("{:032x}", index + 2);
            db.0.execute(
                "INSERT INTO workspace_retirements(operation,root,expires_at,retired_at)
                 VALUES (?1,?2,1,2)",
                rusqlite::params![operation, root],
            )
            .unwrap();
            for key in 0..count {
                db.0.execute(
                    "INSERT INTO workspace_retirement_objects
                     (operation,namespace,object_key,origin,record_id,digest,key_version)
                     VALUES (?1,'artifact',?2,'fixture','record','digest',1)",
                    rusqlite::params![operation, format!("key-{key}")],
                )
                .unwrap();
            }
        }
        let healthy = format!("{:032x}", 2);
        for now in 10..3610 {
            // Every key in the larger family fails and retains its retry deadline.
            if claim(&db, now)
                .unwrap()
                .iter()
                .any(|object| object.operation == healthy)
            {
                assert_eq!(now, 11);
                return;
            }
        }
        panic!("healthy retirement starved behind failing keys");
    }
}
