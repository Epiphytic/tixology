//! Durable upload reservations. Hosts bracket archive I/O with these operations.
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_ticket_archive::{ArchiveRecord, MAX_PAYLOAD, ObjectReference};

use crate::{
    Db, Failure, Operation, Request,
    authority::{READ, WRITE},
    workspace_artifacts as artifacts,
};

pub const SCHEMA_VERSION: u32 = 150;
pub const CHUNK: usize = MAX_PAYLOAD;
pub const MAX_FILE_BYTES: usize = 256 * CHUNK;
const MAX_ACTIVE: i64 = 32;
const CLEANUP_RETRY_SECONDS: i64 = 10;

#[derive(Clone, Copy)]
pub struct Limits {
    file: usize,
    quota: usize,
    ttl: i64,
}

impl Limits {
    pub fn configured(mut value: impl FnMut(&str) -> Option<String>) -> Option<Self> {
        fn number(
            raw: Option<String>,
            default: usize,
            range: std::ops::RangeInclusive<usize>,
        ) -> Option<usize> {
            let number = match raw {
                Some(raw) => raw.parse().ok()?,
                None => default,
            };
            range.contains(&number).then_some(number)
        }
        Some(Self {
            file: number(
                value("TIXOLOGY_ARTIFACT_MAX_UPLOAD_BYTES"),
                64 * CHUNK,
                1..=MAX_FILE_BYTES,
            )?,
            quota: number(
                value("TIXOLOGY_ARTIFACT_UPLOAD_QUOTA_BYTES"),
                256 * CHUNK,
                1..=u32::MAX as usize,
            )?,
            ttl: number(
                value("TIXOLOGY_ARTIFACT_UPLOAD_TTL_SECONDS"),
                3600,
                1..=86400,
            )? as i64,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route<'a> {
    Begin(&'a str),
    Status(&'a str),
    Chunk(&'a str, usize),
    Finalize(&'a str),
    Classify(&'a str),
    Recover(&'a str),
    Read(&'a str, usize),
    Abort(&'a str),
    Quota,
}

pub fn route<'a>(method: &str, target: &'a str) -> Option<Route<'a>> {
    if method == "GET" && target == "/artifact-uploads/quota" {
        return Some(Route::Quota);
    }
    if let Some(path) = target.strip_prefix("/artifact-uploads/") {
        let (id, tail) = path.split_once('/').unwrap_or((path, ""));
        if !artifacts::id_valid(id) {
            return None;
        }
        return match (method, tail) {
            ("POST", "") => Some(Route::Begin(id)),
            ("GET", "") => Some(Route::Status(id)),
            ("DELETE", "") => Some(Route::Abort(id)),
            ("POST", "finalize") => Some(Route::Finalize(id)),
            ("POST", "classify") => Some(Route::Classify(id)),
            ("POST", "recover") => Some(Route::Recover(id)),
            ("PUT", tail) => Some(Route::Chunk(id, position(tail)?)),
            _ => None,
        };
    }
    if method == "GET" {
        let (id, tail) = target.strip_prefix("/artifacts/")?.split_once('/')?;
        if artifacts::id_valid(id) {
            return Some(Route::Read(id, position(tail)?));
        }
    }
    None
}

pub fn chunk_target(method: &str, target: &str) -> bool {
    let Some(project) = target.strip_prefix("/projects/") else {
        return false;
    };
    let Some(path) = project.find('/').map(|offset| &project[offset..]) else {
        return false;
    };
    matches!(route(method, path), Some(Route::Chunk(..)))
}

fn position(tail: &str) -> Option<usize> {
    let value = tail.strip_prefix("chunks/")?;
    let index = value.parse::<usize>().ok()?;
    (index < MAX_FILE_BYTES / CHUNK && value == index.to_string()).then_some(index)
}

pub fn denied() -> Failure {
    Failure::forbidden()
}

pub fn unavailable() -> Failure {
    artifacts::unavailable()
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn missing() -> Failure {
    Failure::new(404, "artifact upload not found")
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    size: usize,
    sha256: String,
    media_type: String,
    provenance: String,
    retention_policy: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    size: usize,
    sha256: String,
    media_type: String,
    provenance: String,
    retention_policy: String,
    media_options: Option<crate::workspace_media::Options>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Session {
    pub id: String,
    pub generation: String,
    pub owner: String,
    pub origin: String,
    pub created_at: i64,
    pub expires_at: i64,
    state: String,
    media_options: Option<String>,
    media: Option<String>,
    #[serde(flatten)]
    expected: Manifest,
    pub key_version: u32,
}

impl Session {
    fn active(&self, now: i64) -> bool {
        self.state == "active" && self.expires_at > now
    }

    fn published(&self) -> bool {
        self.state == "published"
    }

    fn count(&self) -> usize {
        self.expected.size.div_ceil(CHUNK)
    }

    fn progress(&self) -> Value {
        json!({"id": self.id, "generation": self.generation, "size": self.expected.size,
            "chunk_size": CHUNK, "expires_at": self.expires_at})
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Chunk {
    pub position: usize,
    pub size: usize,
    pub sha256: String,
    pub object_key: String,
    stored: u8,
}

impl Chunk {
    pub fn record(&self, session: &Session) -> Result<ArchiveRecord, Failure> {
        let mut digest = [0; 32];
        hex::decode_to_slice(&self.sha256, &mut digest).map_err(|_| unavailable())?;
        ArchiveRecord::from_digest(
            &session.origin,
            &format!(
                "workspace-upload/{}/{}/{}",
                session.id, session.generation, self.position
            ),
            1,
            digest,
        )
        .map_err(|_| unavailable())
    }

    pub fn reference(&self, session: &Session) -> ObjectReference {
        ObjectReference {
            key: self.object_key.clone(),
            key_version: session.key_version,
        }
    }
}

pub struct Context<'a> {
    operation: Operation<'a>,
    origin: &'a str,
}

impl<'a> Context<'a> {
    pub fn new(
        db: &'a dyn Db,
        request: &'a Request,
        project: &'a str,
        origin: &'a str,
        now_micros: i64,
        expiry: Option<i64>,
    ) -> Result<Self, Failure> {
        let operation = artifacts::operation(db, request, project, now_micros, expiry)?;
        Ok(Self { operation, origin })
    }

    pub fn authorize(&self, route: &Route<'_>) -> Result<(), Failure> {
        let evidence = match *route {
            Route::Read(id, _) => crate::build_evidence::upload_access(&self.operation, id, false)?,
            Route::Begin(id)
            | Route::Status(id)
            | Route::Abort(id)
            | Route::Finalize(id)
            | Route::Chunk(id, _) => {
                crate::build_evidence::upload_access(&self.operation, id, true)?
            }
            Route::Quota | Route::Classify(_) | Route::Recover(_) => false,
        };
        if evidence {
            return Ok(());
        }
        artifacts::authorize(
            &self.operation,
            match route {
                Route::Read(..) | Route::Quota => READ,
                _ => WRITE,
            },
        )
    }

    pub fn quota(&self, limits: Limits) -> Result<Value, Failure> {
        let rows = self.operation.query(
            "SELECT COALESCE(SUM(CASE WHEN state='published' THEN size ELSE 0 END),0) AS used,
             COALESCE(SUM(CASE WHEN state='active' OR (state='retired' AND cleanup_at IS NOT NULL)
                              THEN size ELSE 0 END),0) AS reserved,
             COUNT(CASE WHEN state='active' AND expires_at>?1 THEN 1 END) AS active FROM workspace_uploads",
            &[json!(self.operation.req.now)],
        )?;
        let row = rows.first().ok_or_else(Failure::internal)?;
        Ok(
            json!({"used_bytes": row["used"], "reserved_bytes": row["reserved"], "active_uploads": row["active"],
            "quota_bytes": limits.quota, "max_upload_bytes": limits.file, "chunk_size": CHUNK}),
        )
    }

    fn entry(&self, id: &str) -> Result<Option<Session>, Failure> {
        crate::workspace_retirement::guard(self.operation.db, id, self.operation.req.now)?;
        self.operation
            .query("SELECT * FROM workspace_uploads WHERE id=?1", &[json!(id)])?
            .into_iter()
            .next()
            .map(decode)
            .transpose()
    }

    pub fn own(&self, id: &str) -> Result<Session, Failure> {
        self.entry(id)?
            .filter(|session| session.owner == self.operation.req.principal)
            .ok_or_else(missing)
    }

    pub fn begin(&self, id: &str, limits: Limits, key_version: u32) -> Result<Value, Failure> {
        let input: Begin = serde_json::from_slice(&self.operation.req.body)
            .map_err(|_| Failure::bad_request("invalid artifact upload manifest"))?;
        let options = input.media_options.unwrap_or_default();
        options.validate()?;
        if options.source_id.is_some() {
            return Err(Failure::bad_request(
                "previews require single-object uploads",
            ));
        }
        let options = serde_json::to_string(&options).map_err(|_| Failure::internal())?;
        let manifest = Manifest {
            size: input.size,
            sha256: input.sha256,
            media_type: input.media_type,
            provenance: input.provenance,
            retention_policy: input.retention_policy,
        };
        crate::build_evidence::upload_manifest(
            &self.operation,
            id,
            manifest.size,
            &manifest.sha256,
        )?;
        if manifest.size > limits.file {
            return Err(Failure::new(
                413,
                "artifact upload exceeds configured size limit",
            ));
        }
        if manifest.sha256.len() != 64
            || !manifest
                .sha256
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            || !artifacts::bounded(&manifest.media_type, 255)
            || !artifacts::bounded(&manifest.provenance, 512)
            || !artifacts::bounded(&manifest.retention_policy, 128)
        {
            return Err(Failure::bad_request("invalid artifact upload manifest"));
        }
        if let Some(existing) = self.entry(id)? {
            if existing.owner == self.operation.req.principal
                && existing.expected == manifest
                && existing.media_options.as_deref().unwrap_or(&options) == options
                && (existing.active(self.operation.req.now) || existing.published())
            {
                return Ok(existing.progress());
            }
            return Err(conflict("artifact upload identifier already registered"));
        }
        if artifacts::lookup(&self.operation, id)?.is_some()
            || crate::workspace_retirement::write_reserved(self.operation.db, id)?
            || crate::workspace_transcription::reserved(&self.operation, id)?
        {
            return Err(conflict("artifact identifier already registered"));
        }
        let quota = self.quota(limits)?;
        let used = quota["used_bytes"].as_u64().ok_or_else(Failure::internal)?;
        let reserved = quota["reserved_bytes"]
            .as_u64()
            .ok_or_else(Failure::internal)?;
        let active = quota["active_uploads"]
            .as_i64()
            .ok_or_else(Failure::internal)?;
        if used + reserved + manifest.size as u64 > limits.quota as u64 || active >= MAX_ACTIVE {
            return Err(Failure::new(429, "artifact upload quota exhausted"));
        }
        let mut generation = [0; 16];
        getrandom::fill(&mut generation).map_err(|_| unavailable())?;
        self.operation.query(
            "INSERT INTO workspace_uploads
             (id, generation, owner, origin, created_at, expires_at, state, size, sha256,
              media_type, provenance, retention_policy, key_version, media_options)
             VALUES (?1,?2,?3,?4,?5,?6,'active',?7,?8,?9,?10,?11,?12,?13)",
            &[
                json!(id),
                json!(hex::encode(generation)),
                json!(self.operation.req.principal),
                json!(self.origin),
                json!(self.operation.req.now),
                json!(self.operation.req.now + limits.ttl),
                json!(manifest.size),
                json!(manifest.sha256),
                json!(manifest.media_type),
                json!(manifest.provenance),
                json!(manifest.retention_policy),
                json!(key_version),
                json!(options),
            ],
        )?;
        Ok(self.own(id)?.progress())
    }

    fn next_position(&self, session: &Session) -> Result<usize, Failure> {
        let rows = self.operation.query(
            "SELECT COUNT(*) AS next FROM workspace_upload_chunks WHERE generation=?1 AND stored=1",
            &[json!(session.generation)],
        )?;
        rows.first()
            .and_then(|row| row["next"].as_u64())
            .and_then(|count| usize::try_from(count).ok())
            .ok_or_else(Failure::internal)
    }

    pub fn status(&self, id: &str) -> Result<Value, Failure> {
        let session = self.own(id)?;
        if session.state == "retired" {
            return Ok(
                json!({"id": session.id, "state": session.state, "expires_at": session.expires_at}),
            );
        }
        let mut reply = session.progress();
        reply["state"] = json!(&session.state);
        reply["sha256"] = json!(&session.expected.sha256);
        reply["media_type"] = json!(&session.expected.media_type);
        reply["provenance"] = json!(&session.expected.provenance);
        reply["retention_policy"] = json!(&session.expected.retention_policy);
        reply["next_position"] = json!(self.next_position(&session)?);
        Ok(reply)
    }

    pub fn draft(&self, session: &Session, index: usize) -> Result<Chunk, Failure> {
        if !session.active(self.operation.req.now) {
            return Err(conflict("artifact upload is no longer active"));
        }
        if index >= session.count() {
            return Err(conflict("artifact chunk is outside manifest"));
        }
        let expected = (session.expected.size - index * CHUNK).min(CHUNK);
        if self.operation.req.body.len() != expected {
            return Err(Failure::bad_request("incorrect artifact chunk size"));
        }
        Ok(Chunk {
            position: index,
            size: expected,
            sha256: hex::encode(Sha256::digest(&self.operation.req.body)),
            object_key: String::new(),
            stored: 0,
        })
    }

    pub fn reserve(
        &self,
        session: &Session,
        mut chunk: Chunk,
        reference: ObjectReference,
    ) -> Result<Chunk, Failure> {
        if reference.key_version != session.key_version {
            return Err(unavailable());
        }
        if let Some(existing) = self.at(session, chunk.position)? {
            if existing.sha256 == chunk.sha256
                && existing.size == chunk.size
                && existing.object_key == reference.key
            {
                return Ok(existing);
            }
            return Err(conflict("artifact chunk position already reserved"));
        }
        if self.next_position(session)? != chunk.position {
            return Err(conflict("artifact chunk is out of order"));
        }
        chunk.object_key = reference.key;
        self.operation.query(
            "INSERT INTO workspace_upload_chunks (generation, position, size, sha256, object_key, stored)
             VALUES (?1,?2,?3,?4,?5,0)",
            &[json!(session.generation), json!(chunk.position), json!(chunk.size), json!(chunk.sha256), json!(chunk.object_key)],
        )?;
        Ok(chunk)
    }

    fn at(&self, session: &Session, index: usize) -> Result<Option<Chunk>, Failure> {
        self.operation
            .query(
                "SELECT * FROM workspace_upload_chunks WHERE generation=?1 AND position=?2",
                &[json!(session.generation), json!(index)],
            )?
            .into_iter()
            .next()
            .map(decode)
            .transpose()
    }

    pub fn commit_chunk(&self, session: &Session, chunk: &Chunk) -> Result<Value, Failure> {
        let current = self.own(&session.id)?;
        let saved = self.at(&current, chunk.position)?.ok_or_else(missing)?;
        if current.generation != session.generation
            || !current.active(self.operation.req.now)
            || saved.sha256 != chunk.sha256
            || saved.object_key != chunk.object_key
        {
            return Err(conflict("artifact upload reservation changed"));
        }
        self.operation.query(
            "UPDATE workspace_upload_chunks SET stored=1 WHERE generation=?1 AND position=?2",
            &[json!(session.generation), json!(chunk.position)],
        )?;
        Ok(json!({"next_position": chunk.position + 1}))
    }

    pub fn chunks(&self, session: &Session) -> Result<Vec<Chunk>, Failure> {
        if !session.active(self.operation.req.now) {
            return Err(conflict("artifact upload is no longer active"));
        }
        self.complete_chunks(session)
    }

    fn complete_chunks(&self, session: &Session) -> Result<Vec<Chunk>, Failure> {
        let chunks: Vec<Chunk> = self.operation.query(
            "SELECT * FROM workspace_upload_chunks WHERE generation=?1 AND stored=1 ORDER BY position",
            &[json!(session.generation)],
        )?.into_iter().map(decode).collect::<Result<_,_>>()?;
        if chunks.len() != session.count() {
            return Err(conflict("artifact upload is incomplete"));
        }
        Ok(chunks)
    }

    pub fn published_reply(&self, session: &Session) -> Result<Option<Value>, Failure> {
        if !session.published() {
            return Ok(None);
        }
        let lookup =
            artifacts::lookup(&self.operation, &session.id)?.ok_or_else(Failure::internal)?;
        Ok(Some(artifacts::downloadable(&lookup).body))
    }

    fn classification_options(&self) -> Result<crate::workspace_media::Options, Failure> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Input {
            media_options: Option<crate::workspace_media::Options>,
        }
        artifacts::authorize(&self.operation, READ)?;
        let input: Input = serde_json::from_slice(&self.operation.req.body)
            .map_err(|_| Failure::bad_request("invalid media classification options"))?;
        let options = input.media_options.unwrap_or_default();
        options.validate()?;
        if options.source_id.is_some() {
            return Err(Failure::bad_request(
                "reclassification cannot attach a preview",
            ));
        }
        Ok(options)
    }

    fn classification_policy(
        &self,
        verification: Verification,
    ) -> Result<crate::workspace_media::Options, Failure> {
        if verification == Verification::Recover {
            artifacts::authorize(&self.operation, READ)?;
            return crate::workspace_media::Options::recovery(&self.operation.req.body);
        }
        self.classification_options()
    }

    fn classify_preparation(
        &self,
        id: &str,
        verification: Verification,
    ) -> Result<Prepared, Failure> {
        let options = self.classification_policy(verification)?;
        let session = self.own(id)?;
        if !session.published() {
            return Err(conflict("artifact is unpublished"));
        }
        if let Some(reply) = self.reclassified_reply(&session, &options, verification)? {
            return Ok(Prepared::Immediate(reply));
        }
        let chunks = self.complete_chunks(&session)?;
        Ok(Prepared::Verify(session, chunks, verification))
    }

    fn reclassified_reply(
        &self,
        current: &Session,
        options: &crate::workspace_media::Options,
        verification: Verification,
    ) -> Result<Option<Value>, Failure> {
        let Some(media) = current.media.as_deref() else {
            return Ok(None);
        };
        if verification == Verification::Recover {
            let inspection: crate::workspace_media::Inspection =
                serde_json::from_str(media).map_err(|_| Failure::internal())?;
            if inspection != crate::workspace_media::private_unverified() {
                return Err(conflict("artifact media policy is already recorded"));
            }
        }
        let recorded: crate::workspace_media::Options = current
            .media_options
            .as_deref()
            .map(|value| serde_json::from_str(value).map_err(|_| Failure::internal()))
            .transpose()?
            .unwrap_or_default();
        if recorded != *options {
            return Err(conflict("artifact media policy is already recorded"));
        }
        self.published_reply(current)
    }

    fn publish(
        &self,
        session: &Session,
        chunks: &[Chunk],
        size: usize,
        digest: String,
        mut media: crate::workspace_media::Inspection,
        verification: Verification,
    ) -> Result<Value, Failure> {
        let current = self.own(&session.id)?;
        let options: crate::workspace_media::Options = match verification {
            Verification::Publish => {
                if let Some(reply) = self.published_reply(&current)? {
                    return Ok(reply);
                }
                if !current.active(self.operation.req.now) {
                    return Err(conflict("artifact upload is no longer active"));
                }
                session
                    .media_options
                    .as_deref()
                    .map(|raw| serde_json::from_str(raw).map_err(|_| Failure::internal()))
                    .transpose()?
                    .unwrap_or_default()
            }
            Verification::Reclassify | Verification::Recover => {
                let options = self.classification_policy(verification)?;
                if !current.published() {
                    return Err(conflict("artifact is unpublished"));
                }
                if let Some(reply) = self.reclassified_reply(&current, &options, verification)? {
                    return Ok(reply);
                }
                options
            }
        };
        if &current != session || self.complete_chunks(&current)? != chunks {
            return Err(conflict("artifact upload reservation changed"));
        }
        if size != session.expected.size || digest != session.expected.sha256 {
            return Err(conflict("artifact upload does not match size or digest"));
        }
        options.permit(&media)?;
        if !options.capture_time {
            media.capture_time = None;
        }
        if matches!(verification, Verification::Publish)
            && artifacts::lookup(&self.operation, &session.id)?.is_some()
        {
            return Err(conflict("artifact identifier already registered"));
        }
        self.operation.query(
            "UPDATE workspace_uploads SET state='published', media=?3, media_options=?4
             WHERE id=?1 AND generation=?2",
            &[
                json!(session.id),
                json!(session.generation),
                json!(serde_json::to_string(&media).map_err(|_| Failure::internal())?),
                json!(serde_json::to_string(&options).map_err(|_| Failure::internal())?),
            ],
        )?;
        if matches!(verification, Verification::Publish) {
            crate::build_evidence::finalize_upload(&self.operation, &session.id)?;
        }
        self.published_reply(&self.own(&session.id)?)?
            .ok_or_else(Failure::internal)
    }

    pub fn read(&self, id: &str, index: usize) -> Result<(Session, Chunk), Failure> {
        let session = self
            .entry(id)?
            .filter(Session::published)
            .ok_or_else(missing)?;
        let stored = artifacts::lookup(&self.operation, id)?.ok_or_else(missing)?;
        if !artifacts::classified(&stored) {
            return Err(missing());
        }
        artifacts::check_media_read(&self.operation, &stored)?;
        let chunk = self
            .at(&session, index)?
            .filter(|chunk| chunk.stored == 1)
            .ok_or_else(missing)?;
        Ok((session, chunk))
    }

    pub fn abort(&self, id: &str) -> Result<Value, Failure> {
        let session = self.own(id)?;
        if session.published() {
            return Err(conflict("artifact already published"));
        }
        self.operation.query(
            "UPDATE workspace_uploads SET state='retired', cleanup_at=?2 WHERE id=?1 AND state='active'",
            &[json!(id), json!(self.operation.req.now)],
        )?;
        Ok(json!({"aborted": true}))
    }
}

fn decode<T: serde::de::DeserializeOwned>(row: Value) -> Result<T, Failure> {
    serde_json::from_value(row).map_err(|_| Failure::internal())
}

pub(super) fn claimed(db: &dyn Db, id: &str) -> Result<bool, Failure> {
    Ok(!query(
        db,
        "SELECT id FROM workspace_uploads WHERE id=?1",
        &[json!(id)],
    )?
    .is_empty())
}

fn query(db: &dyn Db, sql: &str, args: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, args).map_err(|_| Failure::internal())
}

/// Retire the generation before storage I/O and keep its exact keys charged
/// to quota until the backend has installed every conditional-write fence.
pub fn retire_due(db: &dyn Db, now: i64) -> Result<Vec<(String, Vec<String>)>, Failure> {
    query(
        db,
        "UPDATE workspace_uploads SET state='retired', cleanup_at=?1 WHERE state='active' AND expires_at<=?1",
        &[json!(now)],
    )?;
    query(db,
        &format!("SELECT generation FROM workspace_uploads u WHERE state='retired' AND cleanup_at<=?1 AND {}
         ORDER BY cleanup_attempts, cleanup_at, generation LIMIT 8", unpublished(db)?),
        &[json!(now)])?.into_iter().map(|row| {
        let generation = row["generation"].as_str().ok_or_else(Failure::internal)?.to_owned();
        let keys = query(db, "SELECT object_key FROM workspace_upload_chunks WHERE generation=?1 ORDER BY position LIMIT 8",
            &[json!(generation)])?.into_iter()
            .map(|row| row["object_key"].as_str().map(str::to_owned).ok_or_else(Failure::internal))
            .collect::<Result<Vec<_>,_>>()?;
        // Reserve cleanup before releasing the host lock for storage I/O.
        query(db, "UPDATE workspace_uploads SET cleanup_at=?2, cleanup_attempts=cleanup_attempts+1 WHERE generation=?1",
            &[json!(generation), json!(now + 90)])?;
        Ok((generation, keys))
    }).collect()
}

pub fn cleanup_checked(
    db: &dyn Db,
    generation: &str,
    now: i64,
    fenced: &[String],
    failed: bool,
) -> Result<(), Failure> {
    if query(
        db,
        &format!(
            "SELECT 1 FROM workspace_uploads u
        WHERE generation=?1 AND state='retired' AND {}",
            unpublished(db)?
        ),
        &[json!(generation)],
    )?
    .is_empty()
    {
        return Ok(());
    }
    // Delete only positively fenced pointers. A crash here retains the full
    // reservation until the final key has been fenced and removed.
    query(
        db,
        "DELETE FROM workspace_upload_chunks WHERE generation IN
         (SELECT generation FROM workspace_uploads WHERE generation=?1 AND state='retired')
         AND object_key IN (SELECT value FROM json_each(?2))",
        &[json!(generation), json!(json!(fenced).to_string())],
    )?;
    query(
        db,
        "UPDATE workspace_uploads SET cleanup_at=NULL, size=0, sha256='', media_type='',
         provenance='', retention_policy='' WHERE generation=?1 AND state='retired'
         AND NOT EXISTS (SELECT 1 FROM workspace_upload_chunks WHERE generation=?1)",
        &[json!(generation)],
    )?;
    query(
        db,
        "UPDATE workspace_uploads SET cleanup_at=?2 WHERE generation=?1
         AND state='retired' AND cleanup_at IS NOT NULL",
        &[
            json!(generation),
            json!(now + if failed { CLEANUP_RETRY_SECONDS } else { 1 }),
        ],
    )?;
    Ok(())
}

fn evidence_schema(db: &dyn Db) -> Result<bool, Failure> {
    Ok(!query(
        db,
        "SELECT 1 FROM sqlite_schema WHERE name='build_evidence'",
        &[],
    )?
    .is_empty())
}

// Previous releases could retire published evidence before qualifying all
// references. Keep those pending generations charged and out of storage I/O.
// The upload reaper handles only uploads that never entered the evidence catalog.
fn unpublished(db: &dyn Db) -> Result<&'static str, Failure> {
    if !evidence_schema(db)? {
        return Ok("1=1");
    }
    // A build-evidence reservation predates upload publication. Publication
    // records its media inspection in the same UPDATE that changes state.
    // A schema without that witness must protect all reserved evidence.
    let media_witness = !query(
        db,
        "SELECT 1 FROM pragma_table_info('workspace_uploads') WHERE name='media'",
        &[],
    )?
    .is_empty();
    Ok(if media_witness {
        "(u.media IS NULL OR NOT EXISTS (SELECT 1 FROM build_evidence e WHERE e.id=u.id))"
    } else {
        "NOT EXISTS (SELECT 1 FROM build_evidence e WHERE e.id=u.id)"
    })
}

pub fn next_deadline(db: &dyn Db) -> Result<Option<i64>, Failure> {
    Ok(query(
        db,
        &format!(
            "SELECT min(CASE state WHEN 'active' THEN expires_at ELSE cleanup_at END) AS deadline
         FROM workspace_uploads u WHERE state='active' OR (state='retired' AND {})",
            unpublished(db)?
        ),
        &[],
    )?
    .first()
    .and_then(|row| row["deadline"].as_i64()))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    Publish,
    Reclassify,
    Recover,
}

pub enum Prepared {
    Immediate(Value),
    Write(Session, Chunk),
    Verify(Session, Vec<Chunk>, Verification),
    Read(Session, Chunk),
}

impl Prepared {
    pub fn session(&self) -> Option<&Session> {
        match self {
            Self::Immediate(_) => None,
            Self::Write(session, _) | Self::Verify(session, _, _) | Self::Read(session, _) => {
                Some(session)
            }
        }
    }
}

pub enum Archived {
    Stored(Session, Chunk),
    Verified(
        Session,
        Vec<Chunk>,
        usize,
        String,
        crate::workspace_media::Inspection,
        Verification,
    ),
    Read(Session, Chunk, Vec<u8>),
}

pub enum Output {
    Metadata(Value),
    Bytes(Vec<u8>),
}

pub fn prepare(
    context: &Context<'_>,
    route: &Route<'_>,
    limits: Limits,
    version: impl FnOnce() -> Result<u32, Failure>,
    reference: impl FnOnce(&Session, &Chunk) -> Result<ObjectReference, Failure>,
) -> Result<Prepared, Failure> {
    context.authorize(route)?;
    match *route {
        Route::Quota => context.quota(limits).map(Prepared::Immediate),
        Route::Status(id) => context.status(id).map(Prepared::Immediate),
        Route::Begin(id) => context
            .begin(id, limits, version()?)
            .map(Prepared::Immediate),
        Route::Abort(id) => context.abort(id).map(Prepared::Immediate),
        Route::Chunk(id, index) => {
            let session = context.own(id)?;
            let draft = context.draft(&session, index)?;
            let pointer = reference(&session, &draft)?;
            let chunk = context.reserve(&session, draft, pointer)?;
            if chunk.stored == 1 {
                return Ok(Prepared::Immediate(json!({"next_position": index + 1})));
            }
            Ok(Prepared::Write(session, chunk))
        }
        Route::Finalize(id) => {
            let session = context.own(id)?;
            if let Some(reply) = context.published_reply(&session)? {
                return Ok(Prepared::Immediate(reply));
            }
            let chunks = context.chunks(&session)?;
            Ok(Prepared::Verify(session, chunks, Verification::Publish))
        }
        Route::Classify(id) => context.classify_preparation(id, Verification::Reclassify),
        Route::Recover(id) => context.classify_preparation(id, Verification::Recover),
        Route::Read(id, index) => {
            let (session, chunk) = context.read(id, index)?;
            Ok(Prepared::Read(session, chunk))
        }
    }
}

pub async fn archive(
    store: &impl tixology_ticket_archive::objects::ObjectStore,
    keys: &tixology_ticket_archive::ArchiveKeyRing,
    prepared: Prepared,
    body: &[u8],
) -> Result<Archived, Failure> {
    use tixology_ticket_archive::objects::put_verified;

    match prepared {
        Prepared::Immediate(_) => Err(unavailable()),
        Prepared::Write(session, chunk) => {
            let reference = put_verified(store, keys, &chunk.record(&session)?, body)
                .await
                .map_err(|_| unavailable())?;
            if reference != chunk.reference(&session) {
                return Err(unavailable());
            }
            Ok(Archived::Stored(session, chunk))
        }
        Prepared::Read(session, chunk) => {
            let bytes = archive_chunk(store, keys, &session, &chunk).await?;
            Ok(Archived::Read(session, chunk, bytes))
        }
        Prepared::Verify(session, chunks, verification) => {
            let mut hash = Sha256::new();
            let mut size = 0;
            let mut inspector = (verification != Verification::Recover)
                .then(|| crate::workspace_media::Inspector::new(&session.expected.media_type));
            for chunk in &chunks {
                let bytes = archive_chunk(store, keys, &session, chunk).await?;
                size += bytes.len();
                if let Some(inspector) = &mut inspector {
                    inspector.push(&bytes)?;
                }
                hash.update(bytes);
            }
            Ok(Archived::Verified(
                session,
                chunks,
                size,
                hex::encode(hash.finalize()),
                inspector
                    .map(|value| value.finish())
                    .transpose()?
                    .unwrap_or_else(crate::workspace_media::private_unverified),
                verification,
            ))
        }
    }
}

async fn archive_chunk(
    store: &impl tixology_ticket_archive::objects::ObjectStore,
    keys: &tixology_ticket_archive::ArchiveKeyRing,
    session: &Session,
    chunk: &Chunk,
) -> Result<Vec<u8>, Failure> {
    let bytes = tixology_ticket_archive::objects::read_object(
        store,
        keys,
        &chunk.record(session)?,
        &chunk.reference(session),
        chunk.size,
    )
    .await
    .map_err(|_| unavailable())?;
    if bytes.len() != chunk.size {
        return Err(unavailable());
    }
    Ok(bytes)
}

pub fn finish(context: &Context<'_>, archived: Archived) -> Result<Output, Failure> {
    match archived {
        Archived::Stored(session, chunk) => {
            context.commit_chunk(&session, &chunk).map(Output::Metadata)
        }
        Archived::Verified(session, chunks, size, digest, media, verification) => context
            .publish(&session, &chunks, size, digest, media, verification)
            .map(Output::Metadata),
        Archived::Read(session, chunk, bytes) => {
            if context.read(&session.id, chunk.position)? != (session, chunk) {
                return Err(unavailable());
            }
            Ok(Output::Bytes(bytes))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::rdf_validation_tests::Sqlite;
    use rusqlite::Connection;

    #[test]
    fn pre_evidence_upload_schema_keeps_cleanup_and_deadlines_available() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            include_str!("../../../migrations/0150_workspace_uploads.sql"),
            "INSERT INTO workspace_uploads VALUES
              ('one','generation','owner','origin',1,10,'active',NULL,1,'digest','media','fixture','retain',1,0);
             INSERT INTO workspace_upload_chunks VALUES ('generation',0,1,'digest','v1/key',0);"
        )).unwrap();
        assert_eq!(next_deadline(&db).unwrap(), Some(10));
        assert_eq!(
            retire_due(&db, 10).unwrap(),
            vec![("generation".into(), vec!["v1/key".into()])]
        );
    }

    #[test]
    fn published_evidence_requires_the_retention_coordinator_even_after_last_release() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            "PRAGMA foreign_keys=OFF;",
            include_str!("../../../migrations/0150_workspace_uploads.sql"),
            include_str!("../../../migrations/0153_build_evidence.sql"),
            include_str!("../../../migrations/0156_artifact_source_holds.sql"),
            "INSERT INTO artifact_source_holds (artifact,destination,key) VALUES ('one','first','a'),('one','second','b');
             INSERT INTO workspace_uploads VALUES
              ('one','generation','owner','origin',1,10,'published',NULL,1,'digest','media','fixture','retain',1,0);
             INSERT INTO workspace_upload_chunks VALUES ('generation',0,1,'digest','v1/key',1);
             INSERT INTO build_evidence VALUES
              ('one','run','owner','upload','iri','digest',1,'fixture','proof',1,10);"
        )).unwrap();
        assert!(retire_due(&db, 10).unwrap().is_empty());
        assert_eq!(next_deadline(&db).unwrap(), None);
        db.0.execute(
            "DELETE FROM artifact_source_holds WHERE destination='first'",
            [],
        )
        .unwrap();
        assert!(retire_due(&db, 11).unwrap().is_empty());
        db.0.execute(
            "DELETE FROM artifact_source_holds WHERE destination='second'",
            [],
        )
        .unwrap();
        assert!(retire_due(&db, 12).unwrap().is_empty());
        assert_eq!(next_deadline(&db).unwrap(), None);
        db.0.execute(
            "UPDATE workspace_uploads SET state='retired',cleanup_at=12",
            [],
        )
        .unwrap();
        assert!(retire_due(&db, 12).unwrap().is_empty());
        assert_eq!(next_deadline(&db).unwrap(), None);
        cleanup_checked(&db, "generation", 12, &["v1/key".into()], false).unwrap();
        assert_eq!(
            query(&db, "SELECT size FROM workspace_uploads", &[]).unwrap(),
            vec![json!({"size":1})]
        );
    }

    #[test]
    fn unfinalized_evidence_reservation_can_still_free_staged_bytes() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            "PRAGMA foreign_keys=OFF;",
            include_str!("../../../migrations/0149_workspace_artifacts.sql"),
            include_str!("../../../migrations/0150_workspace_uploads.sql"),
            include_str!("../../../migrations/0152_workspace_media.sql"),
            include_str!("../../../migrations/0153_build_evidence.sql"),
            "INSERT INTO workspace_uploads VALUES
              ('staged','staging','owner','origin',1,10,'active',NULL,1,'digest','media','fixture','retain',1,0,NULL,NULL),
              ('published','published','owner','origin',1,10,'retired',10,1,'digest','media','fixture','retain',1,0,'{}',NULL);
             INSERT INTO workspace_upload_chunks VALUES ('staging',0,1,'digest','v1/staged',1),('published',0,1,'digest','v1/published',1);
             INSERT INTO build_evidence VALUES
              ('staged','run','owner','upload','iri:staged','digest',1,'fixture','proof',1,10),
              ('published','run','owner','upload','iri:published','digest',1,'fixture','proof',1,10);"
        )).unwrap();
        assert_eq!(next_deadline(&db).unwrap(), Some(10));
        assert_eq!(
            retire_due(&db, 10).unwrap(),
            vec![("staging".into(), vec!["v1/staged".into()])]
        );
        cleanup_checked(&db, "staging", 10, &["v1/staged".into()], false).unwrap();
        assert_eq!(next_deadline(&db).unwrap(), None);
    }

    #[test]
    fn migration_holds_existing_evidence_without_a_complete_link_inventory() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            "PRAGMA foreign_keys=OFF;",
            include_str!("../../../migrations/0150_workspace_uploads.sql"),
            include_str!("../../../migrations/0153_build_evidence.sql"),
            "INSERT INTO workspace_uploads VALUES
              ('legacy','generation','owner','origin',1,10,'published',NULL,1,'digest','media','fixture','retain',1,0);
             INSERT INTO build_evidence VALUES
              ('legacy','run','owner','upload','iri','digest',1,'fixture','proof',1,10);",
            include_str!("../../../migrations/0156_artifact_source_holds.sql"),
        )).unwrap();
        assert!(retire_due(&db, 10_000).unwrap().is_empty());
        assert_eq!(next_deadline(&db).unwrap(), None);
        assert_eq!(
            query(&db, "SELECT artifact FROM artifact_legacy_holds", &[]).unwrap(),
            vec![json!({"artifact":"legacy"})]
        );
    }

    #[test]
    fn retired_generation_rechecks_exact_key_and_fences_late_commit() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            include_str!("../../../migrations/0149_workspace_artifacts.sql"),
            include_str!("../../../migrations/0150_workspace_uploads.sql"),
            include_str!("../../../migrations/0152_workspace_media.sql"),
            include_str!("../../../migrations/0153_build_evidence.sql"),
            include_str!("../../../migrations/0154_workspace_transcription.sql"),
            include_str!("../../../migrations/0158_workspace_retirement.sql"),
        ))
        .unwrap();
        db.0.execute_batch(
            "INSERT INTO workspace_uploads
              (id,generation,owner,origin,created_at,expires_at,state,size,sha256,media_type,provenance,retention_policy,key_version)
              VALUES ('one','generation','owner','origin',1,10,'active',1,'digest','media','fixture','retain',1);
             INSERT INTO workspace_upload_chunks VALUES ('generation',0,1,'digest','v1/key',0);"
        ).unwrap();
        let request = Request {
            method: "PUT".into(),
            route: "/fixture".into(),
            body: vec![1],
            principal: "owner".into(),
            event_id: String::new(),
            valid_until: 99,
            now: 10,
            operator: "owner".into(),
        };
        let context = Context {
            operation: Operation::new(&db, &request, "fixture", 10_000_000),
            origin: "origin",
        };
        let limits = Limits {
            quota: 1,
            file: 1,
            ttl: 60,
        };
        let original = context.own("one").unwrap();
        assert_eq!(context.quota(limits).unwrap()["reserved_bytes"], 1);
        let pending = context.at(&original, 0).unwrap().unwrap();
        assert!(retire_due(&db, 9).unwrap().is_empty());
        let batch = vec![("generation".to_owned(), vec!["v1/key".to_owned()])];
        assert_eq!(retire_due(&db, 10).unwrap(), batch);
        assert_eq!(
            context
                .commit_chunk(&original, &pending)
                .unwrap_err()
                .status,
            409
        );
        assert!(context.read("one", 0).is_err());
        cleanup_checked(&db, "generation", 11, &[], true).unwrap();
        assert_eq!(context.quota(limits).unwrap()["reserved_bytes"], 1);
        assert!(retire_due(&db, 20).unwrap().is_empty());
        assert_eq!(retire_due(&db, 21).unwrap(), batch);
        cleanup_checked(&db, "generation", 22, &batch[0].1, false).unwrap();
        assert_eq!(context.quota(limits).unwrap()["reserved_bytes"], 0);
        assert!(retire_due(&db, 10_000).unwrap().is_empty());
        assert_eq!(next_deadline(&db).unwrap(), None);
        assert!(context.at(&original, 0).unwrap().is_none());
        assert!(claimed(&db, "one").unwrap());
    }

    #[test]
    fn retired_generation_cleanup_limits_key_work_per_batch() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(include_str!(
            "../../../migrations/0150_workspace_uploads.sql"
        ))
        .unwrap();
        db.0.execute_batch(include_str!("../../../migrations/0153_build_evidence.sql"))
            .unwrap();
        db.0.execute_batch(
            "INSERT INTO workspace_uploads VALUES
             ('one','generation','owner','origin',1,10,'active',NULL,16,'digest','media','fixture','retain',1,0);
             WITH RECURSIVE positions(n) AS (SELECT 0 UNION ALL SELECT n+1 FROM positions WHERE n<15)
             INSERT INTO workspace_upload_chunks
             SELECT 'generation',n,1,'digest','opaque-key-'||n,1 FROM positions;",
        ).unwrap();
        let first = retire_due(&db, 10).unwrap();
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].1.len(), 8);
        let limits = Limits {
            quota: 16,
            file: 16,
            ttl: 60,
        };
        let request = Request {
            method: "GET".into(),
            route: "/fixture".into(),
            body: vec![],
            principal: "owner".into(),
            event_id: String::new(),
            valid_until: 99,
            now: 10,
            operator: "owner".into(),
        };
        let context = Context {
            operation: Operation::new(&db, &request, "fixture", 10_000_000),
            origin: "origin",
        };
        cleanup_checked(&db, "generation", 10, &first[0].1[..4], true).unwrap();
        assert_eq!(context.quota(limits).unwrap()["reserved_bytes"], 16);
        assert!(retire_due(&db, 19).unwrap().is_empty());
        let second = retire_due(&db, 20).unwrap();
        assert_eq!(second[0].1.len(), 8);
        assert_eq!(second[0].1[0], "opaque-key-4");
        cleanup_checked(&db, "generation", 20, &second[0].1, false).unwrap();
        assert_eq!(context.quota(limits).unwrap()["reserved_bytes"], 16);
        let third = retire_due(&db, 21).unwrap();
        assert_eq!(third[0].1.len(), 4);
        cleanup_checked(&db, "generation", 21, &third[0].1, false).unwrap();
        assert_eq!(context.quota(limits).unwrap()["reserved_bytes"], 0);
        assert_eq!(next_deadline(&db).unwrap(), None);
    }

    #[test]
    fn large_retirement_burst_drains_and_prioritizes_pending_first_attempts() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(include_str!(
            "../../../migrations/0150_workspace_uploads.sql"
        ))
        .unwrap();
        db.0.execute_batch(include_str!("../../../migrations/0153_build_evidence.sql"))
            .unwrap();
        db.0.execute_batch(
            "WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<2500)
             INSERT INTO workspace_uploads
              (id,generation,owner,origin,created_at,expires_at,state,size,sha256,media_type,provenance,retention_policy,key_version)
             SELECT n,n,'owner','origin',1,10,'active',1,'digest','media','fixture','retain',1 FROM ids;
             INSERT INTO workspace_upload_chunks
             SELECT generation,0,1,'digest','opaque-key-'||generation,1 FROM workspace_uploads;",
        ).unwrap();
        let first = retire_due(&db, 10).unwrap();
        assert_eq!(first.len(), 8);
        for (generation, _) in &first {
            cleanup_checked(&db, generation, 10, &[], true).unwrap();
        }
        let mut count = 0;
        loop {
            let pending = retire_due(&db, 20).unwrap();
            if pending.is_empty() {
                break;
            }
            let never_attempted = (2492usize.saturating_sub(count)).min(pending.len());
            assert!(
                pending[..never_attempted]
                    .iter()
                    .all(|item| !first.contains(item))
            );
            count += pending.len();
            for (generation, keys) in pending {
                cleanup_checked(&db, &generation, 20, &keys, false).unwrap();
            }
        }
        assert_eq!(count, 2500);
        assert_eq!(next_deadline(&db).unwrap(), None);
    }
}
