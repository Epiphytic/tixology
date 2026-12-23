//! Project artifact catalog. Only verified archive pointers enter the catalog.
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_ticket_archive::{ArchiveRecord, MAX_PAYLOAD, ObjectReference};
use url::{Host, Url};

use crate::{
    Db, Failure, Operation, Reply, Request,
    authority::{READ, WRITE},
};

pub const MAX_BODY: usize = MAX_PAYLOAD.div_ceil(3) * 4 + 4096;
const SCOPE: &str = "/task/";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Metadata {
    id: String,
    owner: String,
    origin: String,
    created_at: i64,
    provenance: String,
    url: Option<String>,
    media_type: Option<String>,
    size: Option<usize>,
    sha256: Option<String>,
    retention_policy: Option<String>,
    #[serde(skip_serializing)]
    media: Option<String>,
    #[serde(skip_serializing)]
    media_options: Option<String>,
    #[serde(skip_serializing)]
    transcript_job: Option<String>,
    #[serde(skip_serializing)]
    transcript_generation: Option<i64>,
    #[serde(skip_serializing)]
    transcript_source: Option<String>,
    #[serde(skip_serializing)]
    transcript_source_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExternalInput {
    url: String,
    provenance: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadInput {
    data: String,
    media_type: String,
    provenance: String,
    retention_policy: String,
    media_options: Option<crate::workspace_media::Options>,
    transcription: Option<crate::workspace_transcription::Proof>,
}

#[derive(Deserialize)]
pub(super) struct Stored {
    #[serde(flatten)]
    pub(super) metadata: Metadata,
    object_key: Option<String>,
    key_version: Option<u32>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Read {
    project: String,
    id: String,
    digest: [u8; 32],
    size: usize,
    legacy_media_type: Option<String>,
    pub reference: ObjectReference,
}

pub struct Write {
    project: String,
    metadata: Metadata,
    proof: Option<crate::workspace_transcription::Proof>,
    pub bytes: Vec<u8>,
}

pub enum Prepared {
    Reply(Reply),
    Read(Read),
    Write(Box<Write>),
}

pub(super) fn id_valid(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl Metadata {
    fn iri(&self) -> String {
        format!(
            "urn:tixology:artifact:{}:{}",
            hex::encode(&self.origin),
            self.id
        )
    }
}

fn archive_id(id: &str) -> String {
    format!("workspace-artifact/{id}")
}

pub fn unavailable() -> Failure {
    Failure::new(503, "artifact archive unavailable")
}

fn missing() -> Failure {
    Failure::new(404, "artifact not found")
}

fn invalid() -> Failure {
    Failure::bad_request("invalid artifact metadata")
}

fn mismatch() -> Failure {
    Failure::new(409, "artifact identifier already registered")
}

enum Route {
    List,
    Register,
    Metadata,
    Bytes,
    Capture,
    Recover,
    Link,
}

fn route<'a>(method: &str, target: &'a str) -> Option<(Route, &'a str)> {
    if method == "GET" {
        if target == "/artifacts" {
            return Some((Route::List, ""));
        }
        if let Some(after) = target.strip_prefix("/artifacts?after=") {
            return Some((Route::List, after));
        }
    }
    let path = target.strip_prefix("/artifacts/")?;
    match (method, path.split_once('/')) {
        ("PUT", None) => Some((Route::Register, path)),
        ("GET", None) => Some((Route::Metadata, path)),
        ("GET", Some((id, "bytes"))) => Some((Route::Bytes, id)),
        ("GET", Some((id, "capture"))) => Some((Route::Capture, id)),
        ("POST", Some((id, "link"))) => Some((Route::Link, id)),
        ("POST", Some((id, "recover"))) => Some((Route::Recover, id)),
        _ => None,
    }
}

pub fn matches(method: &str, target: &str) -> bool {
    route(method, target).is_some()
}

pub fn archive_route(method: &str, target: &str) -> bool {
    matches!(
        route(method, target),
        Some((Route::Register | Route::Bytes, _))
    )
}

pub(super) fn bounded(text: &str, max: usize) -> bool {
    !text.trim().is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

const MAX_URL_BYTES: usize = 2048;

fn public_url(input: &str) -> Result<String, Failure> {
    let invalid = || Failure::bad_request("invalid external artifact URL");
    let authority = input
        .strip_prefix("https://")
        .ok_or_else(invalid)?
        .split('/')
        .next()
        .ok_or_else(invalid)?;
    if authority.is_empty()
        || !bounded(input, MAX_URL_BYTES)
        || input.chars().any(char::is_whitespace)
        || input.contains(['\\', '?', '#'])
        || authority.contains(['@', '%'])
    {
        return Err(invalid());
    }
    let url = Url::parse(input).map_err(|_| invalid())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid());
    }
    let Some(Host::Domain(domain)) = url.host() else {
        return Err(invalid());
    };
    let domain = domain.trim_end_matches('.');
    if !domain.contains('.')
        || domain.split('.').any(str::is_empty)
        || [
            "localhost",
            "local",
            "internal",
            "lan",
            "home.arpa",
            "onion",
        ]
        .iter()
        .any(|suffix| domain == *suffix || domain.ends_with(&format!(".{suffix}")))
    {
        return Err(invalid());
    }
    if url.as_str().len() > MAX_URL_BYTES {
        return Err(invalid());
    }
    Ok(url.into())
}

pub(super) fn lookup(operation: &Operation<'_>, id: &str) -> Result<Option<Stored>, Failure> {
    crate::workspace_retirement::guard(operation.db, id, operation.req.now)?;
    lookup_storage(operation, id)
}

fn lookup_storage(operation: &Operation<'_>, id: &str) -> Result<Option<Stored>, Failure> {
    operation
        .query(
            "SELECT id,owner,origin,created_at,provenance,url,media_type,size,sha256,retention_policy,object_key,key_version,media,media_options,transcript_job,transcript_generation,transcript_source,transcript_source_digest
             FROM workspace_artifacts WHERE id=?1
             UNION ALL
             SELECT id,owner,origin,created_at,provenance,NULL,media_type,size,sha256,retention_policy,NULL,NULL,media,media_options,NULL,NULL,NULL,NULL
             FROM workspace_uploads WHERE id=?1 AND state='published'",
            &[json!(id)],
        )?
        .into_iter()
        .next()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .transpose()
}

pub(super) fn metadata_reply(metadata: &Metadata) -> Reply {
    let mut body = json!(metadata);
    if let Some(media) = &metadata.media {
        let mut public: Value = serde_json::from_str(media).unwrap_or(Value::Null);
        if let Some(fields) = public.as_object_mut() {
            fields.remove("capture_time");
        }
        body["media"] = public;
    }
    if let Ok(options) = media_options(metadata)
        && let Some(source_id) = options.source_id
    {
        body["source"] = json!({"id":source_id,"sha256":options.source_sha256});
    }
    if let Some(source) = &metadata.transcript_source {
        body["transcript_of"] =
            json!({"source_id":source,"sha256":metadata.transcript_source_digest});
    }
    body["iri"] = json!(metadata.iri());
    body["kind"] = json!(if metadata.url.is_some() {
        "external_url"
    } else {
        "archive_upload"
    });
    Reply { status: 200, body }
}

fn same_registration(current: &Metadata, requested: &Metadata) -> bool {
    let mut requested = requested.clone();
    requested.created_at = current.created_at;
    requested.origin.clone_from(&current.origin);
    if current.media.is_none()
        && media_options(&requested).is_ok_and(|options| options == Default::default())
    {
        requested.media = None;
        requested.media_options.clone_from(&current.media_options);
    }
    *current == requested
}

fn insert(
    operation: &Operation<'_>,
    metadata: &Metadata,
    pointer: Option<&ObjectReference>,
) -> Result<Reply, Failure> {
    if crate::workspace_uploads::claimed(operation.db, &metadata.id)?
        || metadata.transcript_job.is_none()
            && crate::workspace_transcription::reserved(operation, &metadata.id)?
    {
        return Err(mismatch());
    }
    if crate::build_evidence::reserved(operation, &metadata.id)? {
        return Err(mismatch());
    }
    if let Some(current) = lookup(operation, &metadata.id)? {
        if !same_registration(&current.metadata, metadata) {
            return Err(mismatch());
        }
        return Ok(downloadable(&current));
    }
    operation.query(
        "INSERT INTO workspace_artifacts
         (id, owner, origin, created_at, provenance, url, media_type, size, sha256, retention_policy, object_key, key_version, media, media_options, transcript_job, transcript_generation, transcript_source, transcript_source_digest)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
         ON CONFLICT(id) DO NOTHING",
        &[
            json!(metadata.id), json!(metadata.owner), json!(metadata.origin), json!(metadata.created_at),
            json!(metadata.provenance), json!(metadata.url), json!(metadata.media_type),
            json!(metadata.size), json!(metadata.sha256), json!(metadata.retention_policy),
            json!(pointer.map(|p| &p.key)), json!(pointer.map(|p| p.key_version)), json!(metadata.media), json!(metadata.media_options),
            json!(metadata.transcript_job),json!(metadata.transcript_generation),json!(metadata.transcript_source),json!(metadata.transcript_source_digest),
        ],
    )?;
    let current = lookup(operation, &metadata.id)?.ok_or_else(Failure::internal)?;
    if !same_registration(&current.metadata, metadata) {
        return Err(mismatch());
    }
    Ok(downloadable(&current))
}

pub(super) fn authorize(operation: &Operation<'_>, action: u8) -> Result<(), Failure> {
    if operation.check_permission("task", SCOPE, action, false)? {
        return Ok(());
    }
    Err(if action == READ {
        missing()
    } else {
        Failure::forbidden()
    })
}

pub(super) fn link_metadata(
    operation: &Operation<'_>,
    id: &str,
    linking: bool,
) -> Result<Reply, Failure> {
    if let Some(alias) = crate::build_evidence::log_artifact(operation, id, linking)? {
        return Ok(alias);
    }
    authorize(operation, READ)?;
    if linking {
        authorize(operation, WRITE)?;
    }
    crate::build_evidence::require_linkable_file(operation, id)?;
    let stored = lookup(operation, id)?.ok_or_else(missing)?;
    authorize_transcript(operation, &stored.metadata)?;
    Ok(downloadable(&stored))
}

pub(super) struct RetentionTarget {
    pub owner: String,
    pub created_at: i64,
    pub kind: &'static str,
    pub source: Option<String>,
}

pub(super) fn retention_target(
    operation: &Operation<'_>,
    id: &str,
) -> Result<RetentionTarget, Failure> {
    let stored = lookup_storage(operation, id)?.ok_or_else(missing)?;
    authorize_transcript(operation, &stored.metadata)?;
    crate::build_evidence::retention_visible(operation, id)?;
    Ok(RetentionTarget {
        kind: if stored.metadata.url.is_some() {
            "external_url"
        } else {
            "archive_upload"
        },
        source: media_options(&stored.metadata)?
            .source_id
            .or(stored.metadata.transcript_source),
        owner: stored.metadata.owner,
        created_at: stored.metadata.created_at,
    })
}

pub(super) fn downloadable(stored: &Stored) -> Reply {
    let mut reply = metadata_reply(&stored.metadata);
    if stored.metadata.url.is_none() {
        reply.body["download"] =
            json!({"mode":if stored.object_key.is_some() {"bytes"} else {"chunks"}});
    }
    reply
}

pub(super) fn operation<'a>(
    db: &'a dyn Db,
    req: &'a Request,
    project: &'a str,
    now_micros: i64,
    credential_expires_at: Option<i64>,
) -> Result<Operation<'a>, Failure> {
    if req.body.len() > super::project_body_limit(&req.method, &req.route) {
        return Err(Failure::new(413, "request body too large"));
    }
    if req.now > req.valid_until || credential_expires_at.is_some_and(|expires| req.now >= expires)
    {
        return Err(Failure::new(401, "authentication event expired"));
    }
    let operation = Operation::new(db, req, project, now_micros);
    if req.principal.starts_with("pool:") || operation.key_revoked(&req.principal)? {
        return Err(Failure::forbidden());
    }
    Ok(operation)
}

pub fn prepare(
    db: &dyn Db,
    req: &Request,
    project: &str,
    project_url: &str,
    now_micros: i64,
    expiry: Option<i64>,
) -> Result<Prepared, Failure> {
    let operation = operation(db, req, project, now_micros, expiry)?;
    let (action, id) = route(&req.method, &req.route).ok_or_else(missing)?;
    if id_valid(id)
        && matches!(action, Route::Metadata | Route::Link)
        && let Some(alias) =
            crate::build_evidence::log_artifact(&operation, id, matches!(action, Route::Link))?
    {
        return Ok(Prepared::Reply(if matches!(action, Route::Link) {
            Reply {
                status: 200,
                body: json!({"iri":alias.body["iri"]}),
            }
        } else {
            alias
        }));
    }
    authorize(
        &operation,
        if matches!(
            action,
            Route::List | Route::Metadata | Route::Bytes | Route::Capture
        ) {
            READ
        } else {
            WRITE
        },
    )?;
    if matches!(action, Route::List) {
        if !id.is_empty() && !id_valid(id) {
            return Err(Failure::bad_request("invalid artifact cursor"));
        }
        let mut rows = operation.query(
            "SELECT id,owner,origin,created_at,provenance,url,media_type,size,sha256,retention_policy,media,media_options,transcript_job,transcript_generation,transcript_source,transcript_source_digest
             FROM workspace_artifacts WHERE id>?1 AND id NOT IN (
               SELECT m.artifact FROM workspace_retirement_members m JOIN workspace_retirements r USING(operation)
               WHERE r.retired_at IS NOT NULL OR r.expires_at>?2)
             UNION ALL
             SELECT id,owner,origin,created_at,provenance,NULL,media_type,size,sha256,retention_policy,media,media_options,NULL,NULL,NULL,NULL
             FROM workspace_uploads WHERE id>?1 AND state='published' AND id NOT IN (
               SELECT m.artifact FROM workspace_retirement_members m JOIN workspace_retirements r USING(operation)
               WHERE r.retired_at IS NOT NULL OR r.expires_at>?2)
             ORDER BY id LIMIT 101",
            &[json!(id),json!(req.now)],
        )?;
        let more = rows.len() > 100;
        rows.truncate(100);
        let next = more
            .then(|| {
                rows.last()
                    .and_then(|row| row["id"].as_str())
                    .map(str::to_owned)
            })
            .flatten();
        let mut items = Vec::new();
        for row in rows {
            let metadata: Metadata =
                serde_json::from_value(row).map_err(|_| Failure::internal())?;
            match authorize_transcript(&operation, &metadata) {
                Ok(()) => items.push(metadata_reply(&metadata).body),
                Err(error) if error.status == 404 => {}
                Err(error) => return Err(error),
            }
        }
        return Ok(Prepared::Reply(Reply {
            status: 200,
            body: json!({"artifacts":items,"after":next}),
        }));
    }
    if !id_valid(id) {
        return Err(missing());
    }

    if matches!(action, Route::Register) {
        if crate::build_evidence::reserved(&operation, id)? {
            return Err(mismatch());
        }
        return register(&operation, id, project_url);
    }
    let stored = lookup(&operation, id)?.ok_or_else(missing)?;
    authorize_transcript(&operation, &stored.metadata)?;
    match action {
        Route::Link => Ok(Prepared::Reply(Reply {
            status: 200,
            body: json!({"iri": stored.metadata.iri()}),
        })),
        Route::Metadata => Ok(Prepared::Reply(downloadable(&stored))),
        Route::Recover => recover(&operation, stored),
        Route::Capture => {
            if req.principal != stored.metadata.owner
                || !media_options(&stored.metadata)?.capture_time
            {
                return Err(missing());
            }
            let capture_time = inspection(&stored.metadata)?
                .and_then(|media| media.capture_time)
                .ok_or_else(missing)?;
            Ok(Prepared::Reply(Reply {
                status: 200,
                body: json!({"capture_time": capture_time}),
            }))
        }
        Route::Register | Route::List => unreachable!("collection operation already returned"),
        Route::Bytes => {
            check_media_read(&operation, &stored)?;

            let (Some(object_key), Some(key_version), Some(sha256), Some(size)) = (
                stored.object_key,
                stored.key_version,
                stored.metadata.sha256,
                stored.metadata.size,
            ) else {
                return Err(missing());
            };
            let mut digest = [0; 32];
            hex::decode_to_slice(sha256, &mut digest).map_err(|_| Failure::internal())?;
            Ok(Prepared::Read(Read {
                project: stored.metadata.origin,
                id: id.into(),
                digest,
                size,
                legacy_media_type: if stored.metadata.media.is_none() {
                    stored.metadata.media_type
                } else {
                    None
                },
                reference: ObjectReference {
                    key: object_key,
                    key_version,
                },
            }))
        }
    }
}

fn register(operation: &Operation<'_>, id: &str, project_url: &str) -> Result<Prepared, Failure> {
    crate::workspace_retirement::guard(operation.db, id, operation.req.now)?;
    if crate::workspace_uploads::claimed(operation.db, id)? {
        return Err(mismatch());
    }
    let body: Value = serde_json::from_slice(&operation.req.body).map_err(|_| invalid())?;
    let mut metadata = Metadata {
        id: id.into(),
        owner: operation.req.principal.clone(),
        origin: project_url.into(),
        created_at: operation.req.now,
        provenance: String::new(),
        url: None,
        media_type: None,
        size: None,
        sha256: None,
        retention_policy: None,
        media: None,
        media_options: None,
        transcript_job: None,
        transcript_generation: None,
        transcript_source: None,
        transcript_source_digest: None,
    };
    if body.get("url").is_some() {
        if crate::workspace_transcription::reserved(operation, id)? {
            return Err(mismatch());
        }
        let input: ExternalInput = serde_json::from_value(body).map_err(|_| invalid())?;
        if !bounded(&input.provenance, 512) {
            return Err(invalid());
        }
        metadata.provenance = input.provenance;
        metadata.url = Some(public_url(&input.url)?);
        return Ok(Prepared::Reply(insert(operation, &metadata, None)?));
    }
    let input: UploadInput = serde_json::from_value(body).map_err(|_| invalid())?;
    if !bounded(&input.provenance, 512)
        || !bounded(&input.media_type, 255)
        || !bounded(&input.retention_policy, 128)
    {
        return Err(invalid());
    }
    let bytes = STANDARD.decode(input.data).map_err(|_| invalid())?;
    if bytes.len() > MAX_PAYLOAD {
        return Err(Failure::new(413, "artifact payload too large"));
    }
    metadata.provenance = input.provenance;
    metadata.media_type = Some(input.media_type.clone());
    metadata.retention_policy = Some(input.retention_policy);
    let (bytes, options, inspection) = if let Some(proof) = &input.transcription {
        if input.media_options.is_some() || input.media_type != "application/json" {
            return Err(invalid());
        }
        let publication =
            crate::workspace_transcription::prepare_publication(operation, id, proof, &bytes)?;
        metadata.transcript_job = Some(publication.job);
        metadata.transcript_generation = Some(publication.generation);
        metadata.transcript_source = Some(publication.source_id);
        metadata.transcript_source_digest = Some(publication.source_digest);
        metadata.provenance = "local-transcription".into();
        metadata.retention_policy = Some(publication.retention);
        let inspection =
            serde_json::from_str(&publication.media).map_err(|_| Failure::internal())?;
        (publication.bytes, publication.options, inspection)
    } else {
        if crate::workspace_transcription::reserved(operation, id)? {
            return Err(mismatch());
        }
        let mut inspection = crate::workspace_media::inspect(&input.media_type, &bytes)?;
        let options = input.media_options.unwrap_or_default();
        options.validate()?;
        options.permit(&inspection)?;
        if !options.capture_time {
            inspection.capture_time = None;
        }
        (bytes, options, inspection)
    };
    metadata.media = Some(serde_json::to_string(&inspection).map_err(|_| Failure::internal())?);
    metadata.media_options =
        Some(serde_json::to_string(&options).map_err(|_| Failure::internal())?);
    metadata.size = Some(bytes.len());
    metadata.sha256 = Some(hex::encode(Sha256::digest(&bytes)));
    validate_derivative(operation, &metadata, &options, &inspection)?;
    if options.source_id.is_some() {
        preview_capacity(operation, &metadata.id, bytes.len())?;
    }
    if let Some(current) = lookup(operation, id)? {
        if same_registration(&current.metadata, &metadata) {
            return Ok(Prepared::Reply(downloadable(&current)));
        }
        return Err(mismatch());
    }
    Ok(Prepared::Write(Box::new(Write {
        project: operation.project.into(),
        metadata,
        proof: input.transcription,
        bytes,
    })))
}

impl Write {
    pub fn record(&self) -> Result<ArchiveRecord, Failure> {
        ArchiveRecord::new(
            &self.metadata.origin,
            &archive_id(&self.metadata.id),
            1,
            &self.bytes,
        )
        .map_err(|_| unavailable())
    }

    pub fn reserve(
        &self,
        db: &dyn Db,
        req: &Request,
        now_micros: i64,
        expiry: Option<i64>,
        reference: &ObjectReference,
    ) -> Result<(), Failure> {
        let operation = operation(db, req, &self.project, now_micros, expiry)?;
        authorize(&operation, WRITE)?;
        if self.committed(&operation, reference)?.is_some() {
            return Ok(());
        }
        if let Some(proof) = &self.proof {
            crate::workspace_transcription::publication_current(
                &operation,
                &self.metadata.id,
                proof,
            )?;
        }
        if crate::build_evidence::reserved(&operation, &self.metadata.id)?
            || self.proof.is_none()
                && crate::workspace_transcription::reserved(&operation, &self.metadata.id)?
        {
            return Err(mismatch());
        }
        let options = media_options(&self.metadata)?;
        self.reservation(req, &options, reference)?
            .reserve(db, operation.req.now)
    }

    fn reservation<'a>(
        &'a self,
        req: &'a Request,
        options: &'a crate::workspace_media::Options,
        reference: &'a ObjectReference,
    ) -> Result<crate::workspace_retirement::WriteReservation<'a>, Failure> {
        Ok(crate::workspace_retirement::WriteReservation {
            artifact: &self.metadata.id,
            source: self
                .metadata
                .transcript_source
                .as_deref()
                .or(options.source_id.as_deref()),
            owner: &req.principal,
            origin: &self.metadata.origin,
            digest: self
                .metadata
                .sha256
                .as_deref()
                .ok_or_else(Failure::internal)?,
            reference,
        })
    }

    pub fn commit(
        self,
        db: &dyn Db,
        req: &Request,
        now_micros: i64,
        expiry: Option<i64>,
        reference: &ObjectReference,
    ) -> Result<Reply, Failure> {
        let operation = operation(db, req, &self.project, now_micros, expiry)?;
        authorize(&operation, WRITE)?;
        if let Some(reply) = self.committed(&operation, reference)? {
            return Ok(reply);
        }
        if let Some(proof) = &self.proof {
            crate::workspace_transcription::publication_current(
                &operation,
                &self.metadata.id,
                proof,
            )?;
        }
        let options = media_options(&self.metadata)?;
        self.reservation(req, &options, reference)?
            .require(db, operation.req.now)?;
        let inspection = inspection(&self.metadata)?.ok_or_else(Failure::internal)?;
        validate_derivative(&operation, &self.metadata, &options, &inspection)?;
        if options.source_id.is_some() {
            preview_capacity(&operation, &self.metadata.id, self.bytes.len())?;
        }
        insert(&operation, &self.metadata, Some(reference))
    }

    fn committed(
        &self,
        operation: &Operation<'_>,
        reference: &ObjectReference,
    ) -> Result<Option<Reply>, Failure> {
        let Some(stored) = lookup(operation, &self.metadata.id)? else {
            return Ok(None);
        };
        if !same_registration(&stored.metadata, &self.metadata)
            || stored.object_key.as_ref() != Some(&reference.key)
            || stored.key_version != Some(reference.key_version)
        {
            return Err(mismatch());
        }
        authorize_transcript(operation, &stored.metadata)?;
        Ok(Some(downloadable(&stored)))
    }
}

fn preview_capacity(operation: &Operation<'_>, id: &str, bytes: usize) -> Result<(), Failure> {
    let used = operation.query(
        "SELECT COALESCE(SUM(size),0) AS bytes FROM workspace_artifacts
         WHERE json_extract(media_options,'$.source_id') IS NOT NULL AND id<>?1",
        &[json!(id)],
    )?;
    if used
        .first()
        .and_then(|row| row["bytes"].as_u64())
        .ok_or_else(Failure::internal)?
        + bytes as u64
        > 32 * 1024 * 1024
    {
        return Err(Failure::new(429, "artifact preview quota exhausted"));
    }
    Ok(())
}

fn recover(operation: &Operation<'_>, mut stored: Stored) -> Result<Prepared, Failure> {
    use crate::workspace_media::{Options, private_unverified};

    authorize(operation, READ)?;
    if stored.object_key.is_none() || operation.req.principal != stored.metadata.owner {
        return Err(missing());
    }
    let options = Options::recovery(&operation.req.body)?;
    let private = private_unverified();
    if let Some(existing) = inspection(&stored.metadata)? {
        if existing == private && media_options(&stored.metadata)? == options {
            return Ok(Prepared::Reply(downloadable(&stored)));
        }
        return Err(mismatch());
    }
    stored.metadata.media = Some(serde_json::to_string(&private).map_err(|_| Failure::internal())?);
    stored.metadata.media_options =
        Some(serde_json::to_string(&options).map_err(|_| Failure::internal())?);
    operation.query(
        "UPDATE workspace_artifacts SET media=?2, media_options=?3 WHERE id=?1 AND media IS NULL",
        &[
            json!(stored.metadata.id),
            json!(stored.metadata.media),
            json!(stored.metadata.media_options),
        ],
    )?;
    Ok(Prepared::Reply(downloadable(&stored)))
}

fn inspection(metadata: &Metadata) -> Result<Option<crate::workspace_media::Inspection>, Failure> {
    metadata
        .media
        .as_deref()
        .map(|media| serde_json::from_str(media).map_err(|_| Failure::internal()))
        .transpose()
}

fn media_options(metadata: &Metadata) -> Result<crate::workspace_media::Options, Failure> {
    metadata
        .media_options
        .as_deref()
        .map(|value| serde_json::from_str(value).map_err(|_| Failure::internal()))
        .transpose()
        .map(Option::unwrap_or_default)
}

fn validate_derivative(
    operation: &Operation<'_>,
    metadata: &Metadata,
    options: &crate::workspace_media::Options,
    media: &crate::workspace_media::Inspection,
) -> Result<(), Failure> {
    let Some(source_id) = &options.source_id else {
        return Ok(());
    };
    authorize(operation, READ)?;
    let source = lookup(operation, source_id)?.ok_or_else(missing)?;
    if metadata.id == *source_id
        || source.metadata.sha256 != options.source_sha256
        || media_options(&source.metadata)?.source_id.is_some()
        || media.sensitive
        || !matches!(media.format.as_str(), "image/png" | "image/jpeg")
        || inspection(&source.metadata)?.and_then(|value| value.preview_sha256) != metadata.sha256
    {
        return Err(invalid());
    }
    Ok(())
}

fn authorize_transcript(operation: &Operation<'_>, metadata: &Metadata) -> Result<(), Failure> {
    if let Some(job) = &metadata.transcript_job {
        crate::workspace_transcription::authorize_read(operation, job, &metadata.id)?;
    }
    Ok(())
}

pub(super) struct TranscriptionSource {
    pub owner: String,
    pub sha256: String,
    pub size: u64,
    pub duration_ms: u64,
    pub format: String,
    pub retention: String,
    pub options: crate::workspace_media::Options,
    pub sensitive: bool,
    pub streamed: bool,
}

fn transcription_source_metadata(stored: &Stored) -> Result<TranscriptionSource, Failure> {
    let metadata = &stored.metadata;
    let media = inspection(metadata)?.ok_or_else(missing)?;
    if metadata.transcript_job.is_some()
        || !matches!(media.format.as_str(), "audio/wav" | "video/mp4")
    {
        return Err(Failure::bad_request(
            "transcription requires inspected WAV or MP4",
        ));
    }
    Ok(TranscriptionSource {
        owner: metadata.owner.clone(),
        sha256: metadata.sha256.clone().ok_or_else(missing)?,
        size: metadata.size.ok_or_else(missing)? as u64,
        duration_ms: media
            .duration_ms
            .filter(|duration| *duration > 0)
            .ok_or_else(missing)?,
        format: media.format,
        retention: metadata.retention_policy.clone().ok_or_else(missing)?,
        options: media_options(metadata)?,
        sensitive: media.sensitive,
        streamed: stored.object_key.is_none(),
    })
}

pub(super) fn transcription_source(
    operation: &Operation<'_>,
    id: &str,
) -> Result<TranscriptionSource, Failure> {
    authorize(operation, READ)?;
    transcription_source_metadata(&lookup(operation, id)?.ok_or_else(missing)?)
}

pub(super) fn transcription_source_access(
    operation: &Operation<'_>,
    id: &str,
) -> Result<TranscriptionSource, Failure> {
    authorize(operation, READ)?;
    let stored = lookup(operation, id)?.ok_or_else(missing)?;
    let source = transcription_source_metadata(&stored)?;
    check_media_read(operation, &stored)?;
    Ok(source)
}

pub(super) fn classified(stored: &Stored) -> bool {
    stored.metadata.media.is_some()
}

pub(super) fn check_media_read(operation: &Operation<'_>, stored: &Stored) -> Result<(), Failure> {
    let options = media_options(&stored.metadata)?;
    if let Some(media) = inspection(&stored.metadata)? {
        if media.sensitive
            && !(options.retain_location
                && options.display_location
                && operation.req.principal == stored.metadata.owner)
        {
            return Err(missing());
        }
        validate_derivative(operation, &stored.metadata, &options, &media)?;
    }
    Ok(())
}

impl Read {
    pub fn record(&self) -> Result<ArchiveRecord, Failure> {
        ArchiveRecord::from_digest(&self.project, &archive_id(&self.id), 1, self.digest)
            .map_err(|_| unavailable())
    }

    pub fn reply(&self, bytes: Vec<u8>) -> Result<Reply, Failure> {
        if bytes.len() != self.size {
            return Err(unavailable());
        }
        if let Some(declared) = &self.legacy_media_type {
            let inspected =
                crate::workspace_media::inspect(declared, &bytes).map_err(|_| missing())?;
            if inspected.sensitive {
                return Err(missing());
            }
        }
        Ok(Reply {
            status: 200,
            body: json!({"data": STANDARD.encode(bytes)}),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::public_url;

    #[test]
    fn late_archive_insert_cannot_take_a_reserved_evidence_identifier() {
        use super::*;
        use crate::authority::rdf_validation_tests::Sqlite;
        let db = Sqlite(rusqlite::Connection::open_in_memory().unwrap());
        db.0.execute_batch(concat!(
            "CREATE TABLE ticket_ci_runs(run_id TEXT PRIMARY KEY);",
            include_str!("../../../migrations/0149_workspace_artifacts.sql"),
            include_str!("../../../migrations/0150_workspace_uploads.sql"),
            include_str!("../../../migrations/0152_workspace_media.sql"),
            include_str!("../../../migrations/0153_build_evidence.sql"),
            include_str!("../../../migrations/0154_workspace_transcription.sql"),
            include_str!("../../../migrations/0160_workspace_retirement.sql"),
            "INSERT INTO ticket_ci_runs VALUES ('run');"
        ))
        .unwrap();
        let req = Request {
            method: "PUT".into(),
            route: "/artifacts/item".into(),
            body: Vec::new(),
            principal: "uploader".into(),
            event_id: "event".into(),
            now: 1,
            valid_until: 2,
            operator: "uploader".into(),
        };
        let op = Operation::new(&db, &req, "project", 1_000_000);
        assert!(lookup(&op, "item").unwrap().is_none());
        // Evidence takes the identifier while the ordinary upload is writing bytes.
        db.0.execute("INSERT INTO build_evidence VALUES
            ('item','run','listener','manifest','iri','evidence-digest',1,'predicate','proof',1,10)", []).unwrap();
        let metadata = Metadata {
            id: "item".into(),
            owner: "uploader".into(),
            origin: "origin".into(),
            created_at: 1,
            provenance: "fixture".into(),
            url: None,
            media_type: Some("application/octet-stream".into()),
            size: Some(1),
            sha256: Some("different-digest".into()),
            retention_policy: Some("fixture".into()),
            media: None,
            media_options: None,
            transcript_job: None,
            transcript_generation: None,
            transcript_source: None,
            transcript_source_digest: None,
        };
        let pointer = ObjectReference {
            key: "fixture".into(),
            key_version: 1,
        };
        assert_eq!(
            insert(&op, &metadata, Some(&pointer))
                .err()
                .map(|error| error.status),
            Some(409)
        );
        assert!(lookup(&op, "item").unwrap().is_none());
    }

    #[test]
    fn external_url_bounds_input_and_canonical_bytes() {
        let prefix = "https://example.invalid/";
        let exact = format!("{prefix}{}", "a".repeat(2048 - prefix.len()));
        assert_eq!(public_url(&exact).unwrap(), exact);
        assert_eq!(public_url(&(exact + "a")).unwrap_err().status, 400);

        let unicode = format!(
            "{prefix}{}{}",
            "é".repeat((2048 - prefix.len()) / 6),
            "a".repeat((2048 - prefix.len()) % 6)
        );
        assert!(unicode.len() < 2048);
        assert_eq!(public_url(&unicode).unwrap().len(), 2048);
        assert_eq!(public_url(&(unicode + "a")).unwrap_err().status, 400);
    }

    #[test]
    fn external_url_accepts_canonical_https_dns_names() {
        assert_eq!(
            public_url("https://EXAMPLE.invalid:443/a/../b").unwrap(),
            "https://example.invalid/b"
        );
        for invalid in [
            "https://",
            "https://example.invalid/a?secret=1",
            "https://example.invalid/a#secret",
            "https://abc%40def@example.invalid/",
            "https://example.invalid\\x",
            "https://[::1]",
            "https://192.168.1.1",
            "https://127.1",
            "https://a.internal.",
            "https://intranet",
            "http://example.invalid/",
        ] {
            assert_eq!(public_url(invalid).unwrap_err().status, 400, "{invalid}");
        }
    }
}
