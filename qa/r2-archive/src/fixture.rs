use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    sync::atomic::{AtomicU64, Ordering},
};

use ring::digest;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};

use super::object_store::{Bucket, OVERHEAD};

pub const MAX_PAYLOAD: usize = 1024 * 1024;
const MAX_ROWS: usize = 4096;
pub const MIN_AGE_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const NOW_MS: u64 = 2 * MIN_AGE_MS;
static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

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

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Exclusions {
    pub active_claim: bool,
    pub hold: bool,
    pub unresolved_review: bool,
    pub needed_for_replay: bool,
    pub pinned_payload: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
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
    fn exclude(&self) -> Option<Reason> {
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
            || self.receipt_valid_until_ms.is_some_and(|end| end > NOW_MS)
        {
            Some(Reason::Replay)
        } else if exclusions.pinned_payload {
            Some(Reason::PinnedPayload)
        } else if matches!(self.kind, Kind::OpenTicket | Kind::CurrentRevision) {
            Some(Reason::OpenOrCurrent)
        } else if self
            .closed_at_ms
            .is_none_or(|closed| closed == 0 || closed > NOW_MS)
        {
            Some(Reason::Unknown)
        } else if self
            .closed_at_ms
            .is_some_and(|closed| NOW_MS - closed < MIN_AGE_MS)
        {
            Some(Reason::WithinGrace)
        } else {
            None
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

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct Estimate {
    pub puts: u64,
    pub verification_gets: u64,
    pub hot_updates: u64,
    pub encrypted_bytes: u64,
    pub operations_micros: u128,
    pub monthly_storage_micros: u128,
}

#[derive(Clone, Serialize)]
struct Item {
    id: String,
    revision: u64,
    record_digest: [u8; 32],
    plaintext_digest: [u8; 32],
    object: String,
}

pub struct Plan {
    fixture: u64,
    items: Vec<Item>,
    digest: [u8; 32],
    pub scanned: usize,
    pub exclusions: BTreeMap<Reason, usize>,
    pub estimate: Estimate,
}

impl Plan {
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
    fixture: u64,
    digest: [u8; 32],
}

struct Stored {
    header: Header,
    body: Option<Vec<u8>>,
    object: Option<String>,
    object_digest: Option<[u8; 32]>,
}

pub struct Fixture {
    directory: tempfile::TempDir,
    id: u64,
    pub db: Connection,
    pub bucket: Bucket,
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
    let (header, body, object, object_digest) = db
        .query_row(
            "SELECT header, body, object, object_digest FROM items WHERE id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get::<_, Option<Vec<u8>>>(3)?,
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
    })
}

impl Fixture {
    pub fn new() -> Result<Self, Error> {
        let directory = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let bucket = Bucket::new(&directory.path().join("bucket"))?;
        let db = Connection::open(directory.path().join("hot.db"))?;
        db.execute_batch(
            "CREATE TABLE items(
            id TEXT PRIMARY KEY, header BLOB NOT NULL, body BLOB, object TEXT, object_digest BLOB,
            CHECK ((body IS NULL) <> (object IS NULL)),
            CHECK ((object IS NULL) = (object_digest IS NULL)),
            CHECK (object_digest IS NULL OR length(object_digest) = 32)
        ) STRICT;",
        )?;
        Ok(Self {
            directory,
            id: NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed),
            db,
            bucket,
        })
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
            "INSERT INTO items VALUES (?1, ?2, ?3, NULL, NULL)",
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
        let mut items = Vec::new();
        let mut excluded = BTreeMap::new();
        let mut encrypted_bytes = 0;
        for id in &ids {
            let stored = row(&db, id)?;
            let reason = stored
                .header
                .exclude()
                .or(stored.object.as_ref().map(|_| Reason::AlreadyArchived));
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
        let count = items.len() as u64;
        let estimate = Estimate {
            puts: count,
            verification_gets: 2 * count,
            hot_updates: count,
            encrypted_bytes,
            operations_micros: (u128::from(count)
                * (u128::from(tariff.put_micros_per_million)
                    + 2 * u128::from(tariff.get_micros_per_million)
                    + u128::from(tariff.hot_write_micros_per_million)))
            .div_ceil(1_000_000),
            monthly_storage_micros: (u128::from(encrypted_bytes)
                * u128::from(tariff.storage_micros_per_gb_month))
            .div_ceil(1_000_000_000),
        };
        let digest = sha(&encode(&(
            self.id,
            &items,
            ids.len(),
            &excluded,
            &estimate,
        ))?);
        Ok(Plan {
            fixture: self.id,
            items,
            digest,
            scanned: ids.len(),
            exclusions: excluded,
            estimate,
        })
    }

    pub fn approve(&self, role: Role, plan: &Plan) -> Result<Approval, Error> {
        verify_role(role, Role::Approver)?;
        self.validate_plan(plan)?;
        Ok(Approval {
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

    fn validate_item(&self, db: &Connection, item: &Item) -> Result<Stored, Error> {
        let current = row(db, &item.id)?;
        if current.header.revision != item.revision
            || current.header.exclude().is_some()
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
        let mut staged = 0;
        for item in plan.items.iter().take(max_objects) {
            let current = self.validate_item(&self.db, item)?;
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
        let mut changed = 0;
        let db = self.db.unchecked_transaction()?;
        for item in &plan.items {
            let current = self.validate_item(&db, item)?;
            self.verify_cold(item)?;
            if current.body.is_some() {
                changed += db.execute(
                    "UPDATE items SET body = NULL, object = ?2, object_digest = ?3 WHERE id = ?1",
                    params![item.id, item.object, item.plaintext_digest],
                )?;
            }
        }
        db.commit()?;
        Ok(changed)
    }

    fn readable_row(&self, role: Role, id: &str) -> Result<Stored, Error> {
        let entry = row(&self.db, id).map_err(|error| {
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

    pub fn summary(&self, role: Role, id: &str) -> Result<Header, Error> {
        Ok(self.readable_row(role, id)?.header)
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
        let entry = self.readable_row(role, id)?;
        match (entry.body, entry.object, entry.object_digest) {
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
        }
    }

    pub fn restore(&mut self, role: Role, plan: &Plan) -> Result<usize, Error> {
        verify_role(role, Role::Operator)?;
        self.validate_plan(plan)?;
        let db = self.db.unchecked_transaction()?;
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
        db.commit()?;
        Ok(changed)
    }

    pub fn cold_path(&self, plan: &Plan, id: &str) -> Result<std::path::PathBuf, Error> {
        self.bucket.path(plan.object(id))
    }
}
