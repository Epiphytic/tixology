use std::{collections::BTreeMap, os::unix::fs::PermissionsExt, sync::Arc};

use ring::digest;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::object_store::{Bucket, Keys, OVERHEAD, random};

#[path = "scheduler.rs"]
mod scheduler;

pub use scheduler::Policy;

pub const MAX_PAYLOAD: usize = 1024 * 1024;
const MAX_ROWS: usize = 4096;
pub const MIN_AGE_MS: u64 = 8 * 60 * 60 * 1000;
pub const ACCESS_WINDOW_MS: u64 = 60_000;
pub const NOW_MS: u64 = 2 * MIN_AGE_MS;
pub const APPROVAL_TTL_MS: u64 = 60_000;
const MANIFEST_LIMIT: usize = 4 * 1024 * 1024;

#[derive(Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    Changed,
    Integrity,
    Invalid,
    Storage,
}

impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Storage
    }
}

impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Role {
    Reader,
    OtherReader,
    Operator,
    Approver,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Kind {
    CompletedTicket,
    OldRevision,
    OpenTicket,
    CurrentRevision,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Header {
    pub kind: Kind,
    pub revision: u64,
    pub closed_at_ms: Option<u64>,
    pub receipt_valid_until_ms: Option<u64>,
    pub title: String,
    pub dependencies: Vec<String>,
    pub readers: Vec<String>,
    pub signed_evidence: String,
    pub pinned_references: Vec<String>,
    // None means eligibility could not be established.
    pub exclusions: Option<Exclusions>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub kind: Kind,
    pub revision: u64,
    pub title: String,
    pub dependencies: Vec<String>,
    pub signed_evidence: String,
    pub pinned_references: Vec<String>,
}

impl From<Header> for Summary {
    fn from(header: Header) -> Self {
        Self {
            kind: header.kind,
            revision: header.revision,
            title: header.title,
            dependencies: header.dependencies,
            signed_evidence: header.signed_evidence,
            pinned_references: header.pinned_references,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Exclusions {
    pub active_claim: bool,
    pub hold: bool,
    pub unresolved_review: bool,
    pub needed_for_replay: bool,
    pub pinned_payload: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Deserialize, Serialize)]
pub enum Reason {
    Unknown,
    ActiveClaim,
    Hold,
    UnresolvedReview,
    Replay,
    WithinGrace,
    PinnedPayload,
    OpenOrCurrent,
    AlreadyArchived,
}

impl Header {
    fn exclude(&self, now: u64, inactivity_ms: u64, access_until: Option<u64>) -> Option<Reason> {
        let Some(exclusions) = self.exclusions else {
            return Some(Reason::Unknown);
        };
        if exclusions.active_claim {
            Some(Reason::ActiveClaim)
        } else if exclusions.hold {
            Some(Reason::Hold)
        } else if exclusions.unresolved_review {
            Some(Reason::UnresolvedReview)
        } else if exclusions.needed_for_replay
            || self.receipt_valid_until_ms.is_some_and(|end| end > now)
        {
            Some(Reason::Replay)
        } else if exclusions.pinned_payload {
            Some(Reason::PinnedPayload)
        } else if matches!(self.kind, Kind::OpenTicket | Kind::CurrentRevision) {
            Some(Reason::OpenOrCurrent)
        } else {
            let Some(closed) = self
                .closed_at_ms
                .filter(|closed| *closed > 0 && *closed <= now)
            else {
                return Some(Reason::Unknown);
            };
            let Some(access) =
                access_until.filter(|access| *access <= now.saturating_add(ACCESS_WINDOW_MS))
            else {
                return Some(Reason::Unknown);
            };
            if now.saturating_sub(closed.max(access)) <= inactivity_ms {
                Some(Reason::WithinGrace)
            } else {
                None
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Tariff {
    pub put_micros_per_million: u64,
    pub get_micros_per_million: u64,
    pub storage_micros_per_gb_month: u64,
    pub hot_write_micros_per_million: u64,
}

#[derive(Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Estimate {
    pub puts: u64,
    pub verification_gets: u64,
    pub hot_updates: u64,
    pub encrypted_bytes: u64,
    pub hot_payload_bytes_removed: u64,
    pub restore_gets: u64,
    pub restore_hot_updates: u64,
    pub priced: bool,
    pub restore_operation_micros: u128,
    pub operations_micros: u128,
    pub monthly_storage_micros: u128,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Item {
    id: String,
    revision: u64,
    record_digest: [u8; 32],
    plaintext_digest: [u8; 32],
    object: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    fixture: [u8; 16],
    items: Vec<Item>,
    digest: [u8; 32],
    pub scanned: usize,
    pub exclusions: BTreeMap<Reason, usize>,
    pub estimate: Estimate,
}

impl Plan {
    pub fn id(&self) -> [u8; 32] {
        self.digest
    }
    pub fn eligible(&self) -> usize {
        self.items.len()
    }
    pub fn object(&self, record: &str) -> &str {
        &self
            .items
            .iter()
            .find(|item| item.id == record)
            .unwrap()
            .object
    }
}

pub struct Approval {
    nonce: [u8; 16],
    fixture: [u8; 16],
    digest: [u8; 32],
}

struct Stored {
    header: Header,
    body: Option<Vec<u8>>,
    object: Option<String>,
    object_digest: Option<[u8; 32]>,
    access_until: Option<u64>,
}

pub struct Fixture {
    pub bucket: Bucket,
    pub db: Connection,
    directory: Arc<tempfile::TempDir>,
    id: [u8; 16],
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 length")
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error::Invalid)
}

fn verify_role(actual: Role, expected: Role) -> Result<(), Error> {
    if actual != expected {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn record_digest(id: &str, header: &Header, plaintext: &[u8; 32]) -> Result<[u8; 32], Error> {
    Ok(sha(&encode(&(
        "r2-archive-fixture-v1",
        id,
        header,
        plaintext,
    ))?))
}

fn object_digest(id: &str, revision: u64, plaintext: &[u8; 32]) -> Result<[u8; 32], Error> {
    Ok(sha(&encode(&(
        "r2-archive-object-v1",
        id,
        revision,
        plaintext,
    ))?))
}

fn row(db: &Connection, id: &str) -> Result<Stored, Error> {
    let (header, body, object, object_digest, access_until) = db
        .query_row(
            "SELECT header, body, object, object_digest, access_until FROM items WHERE id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                ))
            },
        )
        .optional()?
        .ok_or(Error::Changed)?;
    let header = serde_json::from_slice(&header).map_err(|_| Error::Invalid)?;
    let object_digest = object_digest
        .map(|bytes| bytes.try_into().map_err(|_| Error::Integrity))
        .transpose()?;
    Ok(Stored {
        header,
        body,
        object,
        object_digest,
        access_until: access_until.and_then(|end| end.try_into().ok()),
    })
}

impl Fixture {
    pub fn new() -> Result<Self, Error> {
        Self::create(&Keys::fixture()?)
    }

    pub fn create(keys: &Keys) -> Result<Self, Error> {
        Self::create_with_bucket(keys, Bucket::new)
    }

    pub fn create_r2(keys: &Keys) -> Result<Self, Error> {
        Self::create_with_bucket(keys, Bucket::r2)
    }

    fn create_with_bucket(
        keys: &Keys,
        connect: fn(&std::path::Path, &Keys) -> Result<Bucket, Error>,
    ) -> Result<Self, Error> {
        let directory = Arc::new(
            tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()?,
        );
        let bucket = connect(&directory.path().join("bucket"), keys)?;
        let db = Connection::open(directory.path().join("hot.db"))?;
        db.execute_batch(
            "CREATE TABLE items(
            id TEXT PRIMARY KEY, header BLOB NOT NULL, body BLOB, object TEXT, object_digest BLOB,
            access_until INTEGER CHECK (access_until >= 0),
            CHECK ((body IS NULL) <> (object IS NULL)),
            CHECK ((object IS NULL) = (object_digest IS NULL)),
            CHECK (object_digest IS NULL OR length(object_digest) = 32)
        ) STRICT;
        CREATE TABLE metadata(id BLOB NOT NULL, clock INTEGER NOT NULL, approval_epoch INTEGER NOT NULL) STRICT;
        CREATE TABLE manifests(id BLOB PRIMARY KEY, body BLOB NOT NULL, tag BLOB NOT NULL) STRICT;
        CREATE TABLE approvals(nonce BLOB PRIMARY KEY, plan BLOB NOT NULL,
            expires INTEGER NOT NULL, epoch INTEGER NOT NULL, used INTEGER NOT NULL CHECK (used IN (0, 1))) STRICT;",
        )?;
        db.execute_batch(scheduler::SCHEMA)?;
        let id: [u8; 16] = random()?;
        db.execute(
            "INSERT INTO metadata VALUES (?1, ?2, 0)",
            params![id, NOW_MS as i64],
        )?;
        Ok(Self {
            directory,
            id,
            db,
            bucket,
        })
    }

    pub fn root(&self) -> Arc<tempfile::TempDir> {
        Arc::clone(&self.directory)
    }

    pub fn open(directory: Arc<tempfile::TempDir>, keys: &Keys) -> Result<Self, Error> {
        Self::open_with_bucket(directory, keys, Bucket::open)
    }

    pub fn open_r2(directory: Arc<tempfile::TempDir>, keys: &Keys) -> Result<Self, Error> {
        Self::open_with_bucket(directory, keys, Bucket::r2)
    }

    fn open_with_bucket(
        directory: Arc<tempfile::TempDir>,
        keys: &Keys,
        connect: fn(&std::path::Path, &Keys) -> Result<Bucket, Error>,
    ) -> Result<Self, Error> {
        let bucket = connect(&directory.path().join("bucket"), keys)?;
        let db = Connection::open_with_flags(
            directory.path().join("hot.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE,
        )?;
        let id = db.query_row("SELECT id FROM metadata", [], |row| row.get(0))?;
        Ok(Self {
            directory,
            id,
            db,
            bucket,
        })
    }

    fn now(db: &Connection) -> Result<u64, Error> {
        let now: i64 = db.query_row("SELECT clock FROM metadata", [], |row| row.get(0))?;
        now.try_into().map_err(|_| Error::Integrity)
    }

    pub fn advance_to(&self, now: u64) -> Result<(), Error> {
        let now = i64::try_from(now).map_err(|_| Error::Invalid)?;
        if self
            .db
            .execute("UPDATE metadata SET clock = ?1 WHERE clock <= ?1", [now])?
            != 1
        {
            return Err(Error::Changed);
        }
        Ok(())
    }

    pub fn reopen(&mut self) -> Result<(), Error> {
        self.db = Connection::open(self.directory.path().join("hot.db"))?;
        Ok(())
    }

    pub fn seed(&self, id: &str, header: &Header, body: &[u8]) -> Result<(), Error> {
        if id.is_empty() || id.len() > 128 || header.revision == 0 || body.len() > MAX_PAYLOAD {
            return Err(Error::Invalid);
        }
        let header = encode(header)?;
        if header.len() > 32 * 1024 {
            return Err(Error::Invalid);
        }
        self.db.execute(
            "INSERT INTO items VALUES (?1, ?2, ?3, NULL, NULL, 0)",
            params![id, header, body],
        )?;
        Ok(())
    }

    pub fn dry_run(&self, role: Role, tariff: Tariff) -> Result<Plan, Error> {
        verify_role(role, Role::Operator)?;
        let db = self.db.unchecked_transaction()?;
        let mut select = db.prepare("SELECT id FROM items ORDER BY id LIMIT ?1")?;
        let ids = select
            .query_map([MAX_ROWS as u32 + 1], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if ids.len() > MAX_ROWS {
            return Err(Error::Invalid);
        }
        self.plan_rows(&db, &ids, tariff, MIN_AGE_MS, false)
    }

    fn plan_rows(
        &self,
        db: &Connection,
        ids: &[String],
        tariff: Tariff,
        inactivity_ms: u64,
        completed_only: bool,
    ) -> Result<Plan, Error> {
        let now = Self::now(db)?;
        let mut items = Vec::new();
        let mut excluded = BTreeMap::new();
        let mut encrypted_bytes = 0;
        for id in ids {
            let stored = row(db, id)?;
            let reason = if completed_only && stored.header.kind != Kind::CompletedTicket {
                Some(Reason::OpenOrCurrent)
            } else {
                stored
                    .object
                    .as_ref()
                    .map(|_| Reason::AlreadyArchived)
                    .or_else(|| {
                        stored
                            .header
                            .exclude(now, inactivity_ms, stored.access_until)
                    })
            };
            if let Some(reason) = reason {
                *excluded.entry(reason).or_insert(0) += 1;
                continue;
            }
            let body = stored.body.ok_or(Error::Invalid)?;
            let plaintext_digest = sha(&body);
            let record_digest = record_digest(id, &stored.header, &plaintext_digest)?;
            encrypted_bytes += (body.len() + OVERHEAD) as u64;
            items.push(Item {
                id: id.clone(),
                revision: stored.header.revision,
                record_digest,
                plaintext_digest,
                object: self.bucket.key(&object_digest(
                    id,
                    stored.header.revision,
                    &plaintext_digest,
                )?),
            });
        }
        self.make_plan(items, ids.len(), excluded, encrypted_bytes, tariff)
    }

    fn make_plan(
        &self,
        items: Vec<Item>,
        scanned: usize,
        excluded: BTreeMap<Reason, usize>,
        encrypted_bytes: u64,
        tariff: Tariff,
    ) -> Result<Plan, Error> {
        let count = items.len() as u64;
        let estimate = Estimate {
            puts: count,
            verification_gets: 2 * count,
            hot_updates: count,
            encrypted_bytes,
            hot_payload_bytes_removed: encrypted_bytes - count * OVERHEAD as u64,
            restore_gets: count,
            restore_hot_updates: count,
            priced: tariff != Tariff::default(),
            restore_operation_micros: (u128::from(count)
                * (u128::from(tariff.get_micros_per_million)
                    + u128::from(tariff.hot_write_micros_per_million)))
            .div_ceil(1_000_000),
            operations_micros: (u128::from(count)
                * (u128::from(tariff.put_micros_per_million)
                    + 2 * u128::from(tariff.get_micros_per_million)
                    + u128::from(tariff.hot_write_micros_per_million)))
            .div_ceil(1_000_000),
            monthly_storage_micros: (u128::from(encrypted_bytes)
                * u128::from(tariff.storage_micros_per_gb_month))
            .div_ceil(1_000_000_000),
        };
        let digest = sha(&encode(&(self.id, &items, scanned, &excluded, &estimate))?);
        Ok(Plan {
            fixture: self.id,
            items,
            digest,
            scanned,
            exclusions: excluded,
            estimate,
        })
    }

    fn save_plan(&self, db: &Connection, plan: &Plan) -> Result<(), Error> {
        let manifest = encode(plan)?;
        let tag = self.bucket.seal_manifest(&manifest);
        db.execute(
            "INSERT OR IGNORE INTO manifests VALUES (?1, ?2, ?3)",
            params![plan.digest, manifest, tag.as_ref()],
        )?;
        self.load_plan_from(db, plan.digest)?;
        Ok(())
    }

    pub fn load_plan(&self, role: Role, id: [u8; 32]) -> Result<Plan, Error> {
        verify_role(role, Role::Operator)?;
        self.load_plan_from(&self.db, id)
    }

    fn load_plan_from(&self, db: &Connection, id: [u8; 32]) -> Result<Plan, Error> {
        let (manifest, tag): (Vec<u8>, Vec<u8>) = db
            .query_row(
                "SELECT body, tag FROM manifests WHERE id = ?1 AND length(body) <= ?2",
                params![id, MANIFEST_LIMIT as u32],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(Error::Changed)?;
        self.bucket.verify_manifest(&manifest, &tag)?;
        let plan: Plan = serde_json::from_slice(&manifest).map_err(|_| Error::Integrity)?;
        if plan.digest != id {
            return Err(Error::Integrity);
        }
        self.validate_plan(&plan)?;
        Ok(plan)
    }

    pub fn approve(&self, role: Role, plan: &Plan) -> Result<Approval, Error> {
        verify_role(role, Role::Approver)?;
        self.validate_plan(plan)?;
        self.save_plan(&self.db, plan)?;
        let nonce: [u8; 16] = random()?;
        let expires = Self::now(&self.db)?
            .checked_add(APPROVAL_TTL_MS)
            .ok_or(Error::Invalid)?;
        self.db.execute(
            "INSERT INTO approvals SELECT ?1, ?2, ?3, approval_epoch, 0 FROM metadata",
            params![
                nonce,
                plan.digest,
                i64::try_from(expires).map_err(|_| Error::Invalid)?
            ],
        )?;
        Ok(Approval {
            nonce,
            fixture: self.id,
            digest: plan.digest,
        })
    }

    fn validate_plan(&self, plan: &Plan) -> Result<(), Error> {
        if plan.fixture != self.id
            || sha(&encode(&(
                self.id,
                &plan.items,
                plan.scanned,
                &plan.exclusions,
                &plan.estimate,
            ))?) != plan.digest
        {
            return Err(Error::Changed);
        }
        Ok(())
    }

    fn validate_item(
        &self,
        db: &Connection,
        item: &Item,
        inactivity_ms: u64,
    ) -> Result<Stored, Error> {
        let current = row(db, &item.id)?;
        if current.header.revision != item.revision
            || current
                .header
                .exclude(Self::now(db)?, inactivity_ms, current.access_until)
                .is_some()
            || record_digest(&item.id, &current.header, &item.plaintext_digest)?
                != item.record_digest
            || self.bucket.key(&object_digest(
                &item.id,
                item.revision,
                &item.plaintext_digest,
            )?) != item.object
            || current
                .object
                .as_ref()
                .is_some_and(|object| object != &item.object)
            || current
                .object_digest
                .is_some_and(|digest| digest != item.plaintext_digest)
            || current
                .body
                .as_ref()
                .is_some_and(|body| sha(body) != item.plaintext_digest)
        {
            return Err(Error::Changed);
        }
        Ok(current)
    }

    pub fn stage(&self, role: Role, plan: &Plan, max_objects: usize) -> Result<usize, Error> {
        verify_role(role, Role::Operator)?;
        self.validate_plan(plan)?;
        self.save_plan(&self.db, plan)?;
        let mut staged = 0;
        for item in plan.items.iter().take(max_objects) {
            let current = self.validate_item(&self.db, item, MIN_AGE_MS)?;
            if let Some(body) = current.body {
                self.bucket.put_exact(&item.object, &body)?;
            } else {
                self.verify_cold(item)?;
            }
            staged += 1;
        }
        Ok(staged)
    }

    fn verify_cold(&self, item: &Item) -> Result<Vec<u8>, Error> {
        let body = self.bucket.read(&item.object)?;
        if sha(&body) != item.plaintext_digest {
            return Err(Error::Integrity);
        }
        Ok(body)
    }

    pub fn compact(
        &mut self,
        role: Role,
        plan: &Plan,
        approval: &Approval,
    ) -> Result<usize, Error> {
        verify_role(role, Role::Operator)?;
        self.validate_plan(plan)?;
        if approval.fixture != self.id || approval.digest != plan.digest {
            return Err(Error::Forbidden);
        }
        self.load_plan(role, plan.digest)?;
        let mut changed = 0;
        let db = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        let (expires, used): (i64, bool) = db
            .query_row(
                "SELECT expires, used FROM approvals WHERE nonce = ?1 AND plan = ?2 AND epoch = (SELECT approval_epoch FROM metadata)",
                params![approval.nonce, plan.digest],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?
            .ok_or(Error::Forbidden)?;
        if Self::now(&db)? >= u64::try_from(expires).map_err(|_| Error::Integrity)? {
            return Err(Error::Forbidden);
        }
        for item in &plan.items {
            let current = self.validate_item(&db, item, MIN_AGE_MS)?;
            self.verify_cold(item)?;
            if current.body.is_some() {
                if used {
                    return Err(Error::Forbidden);
                }
                Self::swap(&db, item)?;
                changed += 1;
            }
        }
        if !used {
            db.execute(
                "UPDATE approvals SET used = 1 WHERE nonce = ?1",
                [approval.nonce],
            )?;
        }
        db.commit()?;
        Ok(changed)
    }

    fn swap(db: &Connection, item: &Item) -> Result<(), Error> {
        let changed = db.execute(
            "UPDATE items SET body = NULL, object = ?2, object_digest = ?3 WHERE id = ?1 AND body IS NOT NULL",
            params![item.id, item.object, item.plaintext_digest],
        )?;
        if changed != 1 {
            return Err(Error::Changed);
        }
        Ok(())
    }

    fn readable_row(&self, db: &Connection, role: Role, id: &str) -> Result<Stored, Error> {
        let entry = row(db, id).map_err(|error| {
            if error == Error::Changed && role != Role::Operator {
                Error::Forbidden
            } else {
                error
            }
        })?;
        self.authorize_read(role, &entry.header)?;
        Ok(entry)
    }

    pub fn search_summaries(&self, role: Role, query: &str) -> Result<Vec<String>, Error> {
        if role == Role::Approver {
            return Err(Error::Forbidden);
        }
        let mut select = self
            .db
            .prepare("SELECT id, header FROM items ORDER BY id LIMIT ?1")?;
        let scoped = select.query_map([MAX_ROWS as u32 + 1], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
        })?;
        let mut matches = Vec::new();
        for (index, value) in scoped.enumerate() {
            if index == MAX_ROWS {
                return Err(Error::Invalid);
            }
            let (id, data) = value?;
            let header: Header = serde_json::from_slice(&data).map_err(|_| Error::Invalid)?;
            if self.authorize_read(role, &header).is_ok() && header.title.contains(query) {
                matches.push(id);
            }
        }
        Ok(matches)
    }

    pub fn summary(&self, role: Role, id: &str) -> Result<Summary, Error> {
        Ok(self.readable_row(&self.db, role, id)?.header.into())
    }

    fn authorize_read(&self, role: Role, header: &Header) -> Result<(), Error> {
        let principal = match role {
            Role::Reader => "reader",
            Role::OtherReader => "other",
            Role::Operator => return Ok(()),
            Role::Approver => return Err(Error::Forbidden),
        };
        if header.readers.iter().any(|reader| reader == principal) {
            Ok(())
        } else {
            Err(Error::Forbidden)
        }
    }

    pub fn read(&self, role: Role, id: &str) -> Result<Vec<u8>, Error> {
        let db = self.db.unchecked_transaction()?;
        let entry = self.readable_row(&db, role, id)?;
        let body = match (entry.body, entry.object, entry.object_digest) {
            (Some(body), None, None) => Ok(body),
            (None, Some(object), Some(expected)) => {
                let record = object_digest(id, entry.header.revision, &expected)?;
                if self.bucket.key(&record) != object {
                    return Err(Error::Integrity);
                }
                let body = self.bucket.read(&object)?;
                if sha(&body) != expected {
                    return Err(Error::Integrity);
                }
                Ok(body)
            }
            _ => Err(Error::Integrity),
        }?;
        let now = Self::now(&db)?;
        if entry.header.kind == Kind::CompletedTicket
            && entry.access_until.is_some_and(|end| now > end)
        {
            // Commit coverage before releasing any bytes to the reader. Later
            // reads in this interval need no write. A failed write fails the read.
            let until: i64 = now
                .checked_add(ACCESS_WINDOW_MS)
                .and_then(|time| time.try_into().ok())
                .ok_or(Error::Invalid)?;
            db.execute(
                "UPDATE items SET access_until = ?2 WHERE id = ?1",
                params![id, until],
            )?;
        }
        db.commit()?;
        Ok(body)
    }

    pub(super) fn begin_restore(&self) -> Result<rusqlite::Transaction<'_>, Error> {
        Ok(rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?)
    }

    pub fn restore(&mut self, role: Role, plan: &Plan) -> Result<usize, Error> {
        verify_role(role, Role::Operator)?;
        self.validate_plan(plan)?;
        self.load_plan(role, plan.digest)?;
        let db = self.begin_restore()?;
        let mut changed = 0;
        for item in &plan.items {
            let current = row(&db, &item.id)?;
            if current.header.revision != item.revision {
                return Err(Error::Changed);
            }
            if let Some(object) = current.object {
                if object != item.object
                    || current.object_digest != Some(item.plaintext_digest)
                    || self.bucket.key(&object_digest(
                        &item.id,
                        item.revision,
                        &item.plaintext_digest,
                    )?) != object
                {
                    return Err(Error::Changed);
                }
                let body = self.verify_cold(item)?;
                changed += db.execute(
                    "UPDATE items SET body = ?2, object = NULL, object_digest = NULL WHERE id = ?1",
                    params![item.id, body],
                )?;
            } else if current
                .body
                .as_ref()
                .is_none_or(|body| sha(body) != item.plaintext_digest)
            {
                return Err(Error::Changed);
            }
        }
        if changed > 0 {
            db.execute(
                "UPDATE metadata SET approval_epoch = approval_epoch + 1",
                [],
            )?;
            db.execute(
                "UPDATE archive_policy
                 SET paused = 1, approved_until = NULL, generation = generation + 1",
                [],
            )?;
        }
        db.commit()?;
        Ok(changed)
    }

    pub fn cold_path(&self, plan: &Plan, id: &str) -> Result<std::path::PathBuf, Error> {
        self.bucket.path(plan.object(id))
    }
}
