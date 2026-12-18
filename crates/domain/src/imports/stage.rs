use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology::rdf::packing::{self, MAX_PART_BYTES, ManifestV1, PartV1};

use super::{
    Import, Policy, conflict, parse_time,
    rdf_index::{IndexBudget, parse_rdf_part, sweep_retired_rdf_index},
    rdf_mirror::has_mirror_schema,
    validate_binding,
};
use crate::{
    Db, Failure, Operation,
    authority::{APPEND, READ, SUGGEST, WRITE},
    forest::{not_found, tree},
};

mod proposal;
mod validation;

pub(super) struct CheckedPublication(());

const PROTOCOL: &str = "rdf-stage-v1";
const READ_ROUTE: &str = "/imports/rdf-stage/read";
pub(super) const MAX_PARTS: usize = 64;
const MAX_BYTES: usize = 5 * 1024 * 1024 / 2;
const MAX_RESERVED_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
const MAX_RESERVED_PROJECT_BYTES: usize = 256 * 1024 * 1024;
const MAX_STATEMENTS: usize = 10_240;
const MAX_LINKS: usize = 2048;
const IDLE_TTL: i64 = 24 * 60 * 60;
const RECEIPT_TTL: i64 = 7 * 24 * 60 * 60;
pub const RDF_STAGE_EXPIRY_SCHEMA_VERSION: u32 = 50;
const MAX_OPEN_PER_OWNER: i64 = 4;
const MAX_OPEN_PER_PROJECT: i64 = 16;
const MAX_RECEIPTS_PER_PROJECT: i64 = 4096;
const ARCHIVE_GRACE: i64 = 30 * 24 * 60 * 60;
const ARCHIVE_GC_BATCH: usize = 1;
const OBSOLETE_STAGE_BATCH: i64 = 16;
const ACTIVE_HEAD: &str = "(SELECT version FROM import_graphs
    WHERE destination=stage.destination AND source=stage.source)";
const DELETED_HEAD: &str = "(SELECT version FROM rdf_mirror_deleted_heads
    WHERE destination=stage.destination AND source=stage.source)";

fn obsolete_automatic_stage(has_deleted_heads: bool) -> String {
    let deleted = if has_deleted_heads {
        DELETED_HEAD
    } else {
        "NULL"
    };
    format!(
        "stage.automatic=1 AND stage.version IS NULL
        AND stage.expected_version<>coalesce({ACTIVE_HEAD},{deleted},0)"
    )
}

const UNPUBLISHED_PAYLOAD: &str = "NOT EXISTS (
    SELECT 1 FROM rdf_publications WHERE payload_stage=stage.id
) AND EXISTS (
    SELECT 1 FROM rdf_transfer_payload_parts WHERE stage_id=stage.id
)";
const LEGACY_PAYLOAD: &str = "EXISTS (SELECT 1 FROM rdf_stage_parts WHERE stage_id=stage.id)";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    destination: String,
    source: String,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    #[default]
    Publish,
    Proposal,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Begin {
    destination: String,
    source: String,
    expected_version: i64,
    manifest: String,
    policy: Option<Policy>,
    updated_at: Option<String>,
    operation: Option<String>,
    #[serde(default)]
    mode: Mode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PartRead {
    destination: String,
    source: String,
    version: i64,
    part: usize,
}

pub(crate) struct StagedRdfContext {
    pub(crate) item: Value,
    pub(crate) links: Vec<(String, String)>,
}

#[derive(Deserialize)]
struct Stage {
    id: String,
    intent: String,
    mode: Mode,
    destination: String,
    source: String,
    manifest: String,
    expected_version: i64,
    policy: String,
    updated_at: Option<i64>,
    expires_at: i64,
    version: Option<i64>,
    result: Option<String>,
}

struct Publication<'a> {
    destination: &'a str,
    source: &'a str,
    manifest: &'a ManifestV1,
    index: Option<&'a str>,
    index_stage: Option<&'a str>,
    payload: Option<&'a str>,
    links: &'a BTreeSet<(String, String)>,
    checksum_references: Option<&'a BTreeSet<String>>,
}

impl Stage {
    fn mutation(&self) -> u8 {
        match (tree(&self.destination), self.mode) {
            ("history", _) => APPEND,
            (_, Mode::Proposal) => SUGGEST,
            _ => WRITE,
        }
    }
}

fn manifest(text: &str) -> Result<ManifestV1, Failure> {
    let invalid = || Failure::bad_request("invalid staged RDF manifest");
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(invalid());
    }
    let nibble = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(invalid()),
    };
    let bytes = pairs
        .iter()
        .map(|&[high, low]| Ok(nibble(high)? * 16 + nibble(low)?))
        .collect::<Result<Vec<u8>, Failure>>()?;
    ManifestV1::decode(&bytes).map_err(|_| invalid())
}

fn verify_rdf_transport_part(
    source: &str,
    content: &[u8],
    descriptor: &PartV1,
) -> Result<(), Failure> {
    let digest: [u8; 32] = Sha256::digest(content).into();
    if content.len() != descriptor.byte_length as usize || digest != descriptor.digest {
        return Err(conflict(source, "RDF part does not match manifest"));
    }
    Ok(())
}

fn check_publication_limits(manifest: &ManifestV1) -> Result<(), Failure> {
    // Validation advances in bounded slices. Enforce the overall atomic
    // publication budget independently of the upload reservation limits.
    if manifest.parts().len() > MAX_PARTS
        || transport_bytes(manifest) > MAX_BYTES
        || manifest
            .parts()
            .iter()
            .map(|part| part.statements as usize)
            .sum::<usize>()
            > MAX_STATEMENTS
    {
        return Err(Failure::new(413, "RDF publication exceeds staged limits"));
    }
    Ok(())
}

fn transport_bytes(manifest: &ManifestV1) -> usize {
    manifest
        .parts()
        .iter()
        .map(|part| part.byte_length as usize)
        .sum()
}

/// Return the next idle expiry or indicate that obsolete or retired transfers need cleanup.
pub fn next_rdf_stage_deadline(db: &dyn Db, now: i64) -> Result<Option<i64>, Failure> {
    let obsolete = obsolete_automatic_stage(has_mirror_schema(db)?);
    let has_proposals = super::rdf_index::has_proposal_pins(db)?;
    let unbound_index = super::rdf_index::proposal_index_filter(has_proposals);
    let has_intake = super::rdf_index::has_neighborhood_sessions(db)?;
    let unbound_intake = if has_intake {
        super::rdf_index::UNPINNED_INTAKE_INDEX
    } else {
        ""
    };
    let intake_deadline = if has_intake {
        "UNION ALL SELECT min(session.expires_at) FROM rdf_neighborhood_sessions AS session
         WHERE session.scope_key GLOB 'intake-v1:*' AND session.expires_at>?1
           AND EXISTS (
               SELECT 1 FROM json_each(session.source_revisions) AS pin
               JOIN rdf_index_revisions AS revision ON revision.id=pin.value
               WHERE revision.retired=1 AND revision.stage_gc=1
           )"
    } else {
        ""
    };
    let proposal_deadline = if has_proposals {
        "UNION ALL SELECT min(expires_at) FROM proposals
          WHERE outcome='pending' AND expires_at IS NOT NULL"
    } else {
        ""
    };
    let garbage = if has_validation_storage(db)? {
        format!(
            "OR EXISTS (
                SELECT 1 FROM rdf_stages stage
                WHERE stage.version IS NOT NULL AND (
                    {LEGACY_PAYLOAD} OR ({UNPUBLISHED_PAYLOAD})
                    OR EXISTS(SELECT 1 FROM rdf_validation_named WHERE stage_id=stage.id)
                    OR EXISTS(SELECT 1 FROM rdf_validation_blank WHERE stage_id=stage.id)
                )
            )"
        )
    } else {
        String::new()
    };
    let mut rows = db
        .query(
            &format!(
                "SELECT min(deadline) AS deadline FROM (
            SELECT min(expires_at) AS deadline FROM rdf_stages
            {proposal_deadline}
            {intake_deadline}
            UNION ALL SELECT ?1 WHERE EXISTS (
                SELECT 1 FROM rdf_index_revisions WHERE retired=1 AND stage_gc=1 {unbound_index} {unbound_intake}
            ) OR EXISTS (
                SELECT 1 FROM rdf_stages stage
                WHERE stage.expires_at>?1 AND {obsolete}
            ) {garbage}
        )"
            ),
            &[json!(now)],
        )
        .map_err(|_| Failure::internal())?;
    Ok(rows.pop().ok_or_else(Failure::internal)?["deadline"].as_i64())
}

fn has_validation_storage(db: &dyn Db) -> Result<bool, Failure> {
    // The native timer also maintains projects that have not migrated yet.
    db.query(
        "SELECT 1 FROM sqlite_schema WHERE name='rdf_transfer_payload_parts'",
        &[],
    )
    .map(|rows| !rows.is_empty())
    .map_err(|_| Failure::internal())
}

fn expire_obsolete_rdf_stages(db: &dyn Db, now: i64) -> Result<(), Failure> {
    let obsolete = obsolete_automatic_stage(has_mirror_schema(db)?);
    db.query(
        &format!(
            "UPDATE rdf_stages SET expires_at=?1 WHERE id IN (
            SELECT stage.id FROM rdf_stages stage
            WHERE stage.expires_at>?1 AND {obsolete}
            ORDER BY stage.expires_at,stage.id LIMIT ?2
        )"
        ),
        &[json!(now), json!(OBSOLETE_STAGE_BATCH)],
    )
    .map_err(|_| Failure::internal())?;
    Ok(())
}

/// Mark at most 16 obsolete transfers. Collect up to 80 legacy parts, 64
/// prepared parts, one validation slice, and 24 stages. Sweep at most 73
/// additional rows from one retired index.
pub fn reap_rdf_stages(db: &dyn Db, now: i64) -> Result<(), Failure> {
    expire_obsolete_rdf_stages(db, now)?;
    let query = |sql: &str| {
        db.query(sql, &[json!(now)])
            .map_err(|_| Failure::internal())
    };
    let validation_storage = has_validation_storage(db)?;
    if super::rdf_index::has_proposal_pins(db)? {
        query(
            "UPDATE proposals SET outcome='expired',reviewed_at=expires_at*1000000
               WHERE id IN (SELECT id FROM proposals WHERE outcome='pending' AND expires_at<=?1
                            ORDER BY expires_at,id LIMIT 256)",
        )?;
    }
    let ready = if validation_storage {
        &format!(
            "AND NOT ({UNPUBLISHED_PAYLOAD})
             AND NOT EXISTS (SELECT 1 FROM rdf_validation_named WHERE stage_id=stage.id)
             AND NOT EXISTS (SELECT 1 FROM rdf_validation_blank WHERE stage_id=stage.id)"
        )
    } else {
        ""
    };
    let ready = format!(
        "SELECT stage.id FROM rdf_stages stage
         WHERE stage.expires_at<=?1 AND NOT ({LEGACY_PAYLOAD}) {ready}
         ORDER BY stage.expires_at,stage.id LIMIT 24"
    );
    query(
        "DELETE FROM rdf_stage_parts WHERE (stage_id,part) IN (
            SELECT expired.id, parts.part FROM rdf_stages expired
            CROSS JOIN rdf_stage_parts parts ON parts.stage_id=expired.id
            WHERE expired.expires_at<=?1 OR expired.version IS NOT NULL
            ORDER BY expired.expires_at,expired.id,parts.part LIMIT 80
         )",
    )?;
    if validation_storage {
        reap_validation_storage(db, now)?;
    }
    query(&format!(
        "UPDATE rdf_index_revisions SET stage_gc=1 WHERE stage_id IN ({ready})"
    ))?;
    query(&format!("DELETE FROM rdf_stages WHERE id IN ({ready})"))?;
    sweep_retired_rdf_index(db, now, true)
}

fn reap_validation_storage(db: &dyn Db, now: i64) -> Result<(), Failure> {
    let query = |sql: &str| {
        db.query(sql, &[json!(now)])
            .map_err(|_| Failure::internal())
    };
    if let Some(row) = query(
        "SELECT id,min(named,blank) AS slice FROM (
            SELECT expired.id,
                   coalesce((SELECT min(slice) FROM rdf_validation_named WHERE stage_id=expired.id),2147483647) AS named,
                   coalesce((SELECT min(slice) FROM rdf_validation_blank WHERE stage_id=expired.id),2147483647) AS blank
              FROM rdf_stages expired
              WHERE expired.expires_at<=?1 OR expired.version IS NOT NULL
              ORDER BY expired.expires_at,expired.id
         ) WHERE min(named,blank)<2147483647 LIMIT 1",
    )?.pop() {
        for table in ["rdf_validation_named", "rdf_validation_blank"] {
            db.query(
                &format!("DELETE FROM {table} WHERE stage_id=?1 AND slice=?2"),
                &[row["id"].clone(), row["slice"].clone()],
            ).map_err(|_| Failure::internal())?;
        }
    }
    query(
        "DELETE FROM rdf_transfer_payload_parts WHERE (stage_id,part) IN (
            SELECT expired.id, parts.part FROM rdf_stages expired
            CROSS JOIN rdf_transfer_payload_parts parts ON parts.stage_id=expired.id
            WHERE (expired.expires_at<=?1 OR expired.version IS NOT NULL)
              AND NOT EXISTS (SELECT 1 FROM rdf_publications WHERE payload_stage=expired.id)
            ORDER BY expired.expires_at,expired.id,parts.part LIMIT 64
         )",
    )?;
    Ok(())
}

#[derive(Deserialize)]
struct StageQuota {
    retained_rows: i64,
    unexpired_receipts: i64,
    expired_rows: i64,
    open_transfers: i64,
    principal_open_transfers: i64,
    reserved_bytes: u64,
    oldest_receipt_expiry: Option<i64>,
}

impl StageQuota {
    fn admission_failure(&self, requested_bytes: usize) -> Option<&'static str> {
        if self.open_transfers >= MAX_OPEN_PER_PROJECT {
            Some("rdf_staging_project_open_capacity")
        } else if self.principal_open_transfers >= MAX_OPEN_PER_OWNER {
            Some("rdf_staging_principal_open_capacity")
        } else if self.retained_rows >= MAX_RECEIPTS_PER_PROJECT {
            Some("rdf_staging_receipt_capacity")
        } else if self.reserved_bytes > (MAX_RESERVED_PROJECT_BYTES - requested_bytes) as u64 {
            Some("rdf_staging_reserved_byte_capacity")
        } else {
            None
        }
    }
}

impl Operation<'_> {
    pub(crate) fn rdf_stage_capabilities() -> Value {
        // The shortest legal begin body has a specification root binding,
        // a one-byte source, version zero, and no optional fields.
        const MIN_BEGIN_ENVELOPE_BYTES: usize =
            br#"{"destination":"/spec/","source":"a","expected_version":0,"manifest":""}"#.len();
        let begin_body_limit = crate::project_body_limit("POST", "/imports/rdf-stage");
        let max_parts_on_wire =
            ((begin_body_limit - MIN_BEGIN_ENVELOPE_BYTES - 2 * packing::MANIFEST_FIXED_BYTES)
                / (2 * packing::MANIFEST_PART_BYTES))
                .min(packing::MAX_PARTS);

        json!({
            "protocol": PROTOCOL,
            "max_parts": MAX_PARTS,
            "max_bytes": MAX_BYTES,
            "max_statements": MAX_STATEMENTS,
            "max_part_bytes": MAX_PART_BYTES,
            "transfer_reservation": {
                "max_reserved_bytes_per_transfer": MAX_RESERVED_UPLOAD_BYTES,
                "max_reserved_bytes_per_project": MAX_RESERVED_PROJECT_BYTES,
                "max_open_per_principal": MAX_OPEN_PER_OWNER,
                "max_open_per_project": MAX_OPEN_PER_PROJECT,
            },
            "manifest_wire": {
                "encoding": "lowercase_hex",
                "max_begin_body_bytes": begin_body_limit,
                "fixed_decoded_bytes": packing::MANIFEST_FIXED_BYTES,
                "decoded_bytes_per_part": packing::MANIFEST_PART_BYTES,
                "max_base_bytes": packing::MAX_BASE_BYTES,
                "max_statements_per_part": packing::MAX_PART_STATEMENTS,
                "max_parts_upper_bound": max_parts_on_wire,
                "max_data_bytes_upper_bound": max_parts_on_wire * MAX_PART_BYTES,
            },
            "publication": {"validation": "generation-v1"},
            "proposals": true,
            "source_checksum": super::rdf_checksum::capability(),
            "single_request_publication": {
                "max_parts": MAX_PARTS,
                "max_bytes": MAX_BYTES,
                "max_statements": MAX_STATEMENTS,
                "max_local_spec_links": MAX_LINKS,
            },
        })
    }

    fn stage_scope(
        &self,
        destination: &str,
        source: &str,
        mode: Option<Mode>,
        audit_mutation: bool,
    ) -> Result<(), Failure> {
        validate_binding(destination, source)?;
        let tree = tree(destination);
        let mutation = match (tree, mode) {
            ("spec", Some(Mode::Proposal)) => SUGGEST,
            ("spec", _) => WRITE,
            ("history", Some(Mode::Proposal)) => {
                return Err(Failure::bad_request(
                    "RDF proposals require a specification destination",
                ));
            }
            ("history", _) => APPEND,
            _ => {
                return Err(Failure::bad_request(
                    "staged RDF destination must be in the specification or history tree",
                ));
            }
        };
        if !self.permitted(tree, destination, READ)? {
            return Err(not_found());
        }
        if mode.is_some() && !self.check_permission(tree, destination, mutation, audit_mutation)? {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(super) fn import_version(&self, destination: &str, source: &str) -> Result<i64, Failure> {
        let deleted = if has_mirror_schema(self.db)? {
            "(SELECT version FROM rdf_mirror_deleted_heads WHERE destination=?1 AND source=?2)"
        } else {
            "NULL"
        };
        self.query(
            &format!(
                "SELECT coalesce(
                (SELECT version FROM import_graphs WHERE destination=?1 AND source=?2),
                {deleted}, 0
             ) AS version"
            ),
            &[json!(destination), json!(source)],
        )?
        .pop()
        .map_or(Ok(0), |row| {
            row["version"].as_i64().ok_or_else(Failure::internal)
        })
    }

    pub(crate) fn rdf_stage_version(&self) -> Result<Value, Failure> {
        let binding: Binding = self.parse()?;
        self.stage_scope(
            &binding.destination,
            &binding.source,
            Some(Mode::Publish),
            true,
        )?;
        Ok(json!({"version":self.import_version(&binding.destination,&binding.source)?}))
    }

    fn stage(&self, id: &str) -> Result<Option<Stage>, Failure> {
        if id.len() != 64
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
        {
            return Err(not_found());
        }
        self.query(
            "SELECT id, intent, mode, destination, source, manifest, expected_version, policy,
              updated_at, expires_at, version, result FROM rdf_stages
              WHERE id = ?1 AND owner = ?2 AND expires_at > ?3",
            &[json!(id), json!(self.req.principal), json!(self.req.now)],
        )?
        .pop()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .transpose()
    }

    fn owned_stage(&self, id: &str, audit_mutation: bool) -> Result<Stage, Failure> {
        let stage = self.stage(id)?.ok_or_else(not_found)?;
        self.stage_scope(
            &stage.destination,
            &stage.source,
            Some(stage.mode),
            audit_mutation,
        )
        .map_err(|error| {
            if error.status == 403 {
                not_found()
            } else {
                error
            }
        })?;
        Ok(stage)
    }

    fn stage_response(&self, stage: &Stage) -> Result<Value, Failure> {
        if let Some(version) = stage.version {
            let result: Value =
                serde_json::from_str(stage.result.as_deref().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())?;
            if stage.mode == Mode::Proposal {
                return Ok(json!({"id":stage.id,"state":"committed","version":version,
                    "missing":[],"expires_at":stage.expires_at,"result":result}));
            }
            let active_version = self.import_version(&stage.destination, &stage.source)?;
            return Ok(
                json!({"id":stage.id,"state":"committed","version":version,"missing":[],
                "active": version == active_version, "active_version": active_version,
                "expires_at":stage.expires_at,"result":result}),
            );
        }
        let count = manifest(&stage.manifest)?.parts().len();
        let mut present = vec![false; count];
        for row in self.query(
            "SELECT part FROM rdf_stage_parts WHERE stage_id=?1
             UNION SELECT part FROM rdf_transfer_payload_parts WHERE stage_id=?1
             UNION SELECT part FROM rdf_index_parts
                WHERE revision=(SELECT id FROM rdf_index_revisions WHERE stage_id=?1)",
            &[json!(stage.id)],
        )? {
            let index = row["part"].as_u64().ok_or_else(Failure::internal)? as usize;
            *present.get_mut(index).ok_or_else(Failure::internal)? = true;
        }
        let missing: Vec<_> = present
            .iter()
            .enumerate()
            .filter_map(|(index, seen)| (!seen).then_some(index))
            .collect();
        Ok(
            json!({"id":stage.id,"state":"staged","version":stage.expected_version,
                  "missing":missing,"expires_at":stage.expires_at}),
        )
    }

    fn stage_quota(&self) -> Result<StageQuota, Failure> {
        let obsolete = obsolete_automatic_stage(has_mirror_schema(self.db)?);
        let row = self
            .query(
                &format!(
                    "SELECT count(*) AS retained_rows,
                     count(*) FILTER (WHERE version IS NOT NULL AND expires_at>?2) AS unexpired_receipts,
                     count(*) FILTER (WHERE expires_at<=?2) AS expired_rows,
                     count(*) FILTER (WHERE live) AS open_transfers,
                     count(*) FILTER (WHERE live AND owner=?1) AS principal_open_transfers,
                     coalesce(sum(bytes) FILTER (WHERE reserved),0) AS reserved_bytes,
                     min(expires_at) FILTER (WHERE version IS NOT NULL AND expires_at>?2) AS oldest_receipt_expiry
                     FROM (
                        SELECT owner,version,expires_at,bytes,(
                            version IS NULL AND expires_at>?2 AND NOT ({obsolete})
                        ) AS live,
                        (version IS NULL OR {LEGACY_PAYLOAD} OR ({UNPUBLISHED_PAYLOAD})) AS reserved
                        FROM rdf_stages stage
                     )"
                ),
                &[json!(self.req.principal), json!(self.req.now)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        serde_json::from_value(row).map_err(|_| Failure::internal())
    }

    pub(crate) fn rdf_stage_quota(&self) -> Result<Value, Failure> {
        self.require_project_administrator()?;
        let quota = self.stage_quota()?;
        Ok(json!({
            "protocol": "rdf-stage-quota-v1",
            "evaluated_at": self.req.now,
            "usage": {
                "retained_rows": quota.retained_rows,
                "unexpired_receipts": quota.unexpired_receipts,
                "expired_rows": quota.expired_rows,
                "open_transfers": quota.open_transfers,
                "principal_open_transfers": quota.principal_open_transfers,
                "reserved_bytes": quota.reserved_bytes,
                "oldest_receipt_expiry": quota.oldest_receipt_expiry,
            },
            "limits": {
                "retained_rows": MAX_RECEIPTS_PER_PROJECT,
                "open_transfers": MAX_OPEN_PER_PROJECT,
                "principal_open_transfers": MAX_OPEN_PER_OWNER,
                "reserved_bytes": MAX_RESERVED_PROJECT_BYTES,
            },
        }))
    }

    pub(crate) fn rdf_stage_status(&self, id: &str) -> Result<Value, Failure> {
        self.stage_response(&self.owned_stage(id, true)?)
    }

    pub(crate) fn advance_rdf_stage(&self, id: &str) -> Result<Value, Failure> {
        self.parse_empty()?;
        if self.req.now > self.req.valid_until {
            return Err(Failure::new(401, "authentication event expired"));
        }
        let stage = self.owned_stage(id, false)?;
        self.check_open_stage_source_version(&stage)?;
        let expected = manifest(&stage.manifest)?;
        let mut response = self.touch_rdf_stage(stage)?;
        if response["state"] == "staged" {
            let stage = self.stage(id)?.ok_or_else(not_found)?;
            let complete = response["missing"].as_array().is_some_and(Vec::is_empty);
            let validated = if complete {
                check_publication_limits(&expected)?;
                if stage.mode == Mode::Proposal && stage.expected_version != 0 {
                    self.advance_rdf_backfill()?;
                }
                self.validate_rdf_stage(&stage, &expected)?
            } else {
                false
            };
            response["validated"] = json!(validated);
        }
        Ok(response)
    }

    fn check_open_stage_source_version(&self, stage: &Stage) -> Result<(), Failure> {
        if stage.version.is_none()
            && self.import_version(&stage.destination, &stage.source)? != stage.expected_version
        {
            return Err(conflict(&stage.source, "RDF source version changed"));
        }
        Ok(())
    }

    fn touch_rdf_stage(&self, mut stage: Stage) -> Result<Value, Failure> {
        let expires = self
            .req
            .now
            .checked_add(IDLE_TTL)
            .ok_or_else(Failure::internal)?;
        if stage.version.is_none() && expires > stage.expires_at {
            self.query(
                "UPDATE rdf_stages SET expires_at=?2 WHERE id=?1",
                &[json!(stage.id), json!(expires)],
            )?;
            stage.expires_at = expires;
        }
        self.stage_response(&stage)
    }

    pub(crate) fn begin_rdf_stage(&self) -> Result<Value, Failure> {
        let input: Begin = self.parse()?;
        self.stage_scope(&input.destination, &input.source, Some(input.mode), true)?;
        if !(0..9_007_199_254_740_991).contains(&input.expected_version) {
            return Err(Failure::bad_request("invalid expected RDF version"));
        }
        if let Some(operation) = input.operation.as_ref() {
            crate::validate_id(operation)?;
        }
        let parsed = manifest(&input.manifest)?;
        if input.mode == Mode::Proposal {
            if input.policy.is_some() || input.updated_at.is_some() {
                return Err(Failure::bad_request(
                    "RDF proposals do not accept policy or updated_at",
                ));
            }
            check_publication_limits(&parsed)?;
        }
        // The exact part lengths are enforced on arrival. Reserve the wire
        // bytes, each part row and the metadata stored for this transfer.
        let reserved = transport_bytes(&parsed)
            + 128 * parsed.parts().len()
            + input.destination.len()
            + input.source.len()
            + input.manifest.len()
            + self.req.principal.len()
            + input.operation.as_ref().map_or(0, String::len)
            + 512;
        if reserved > MAX_RESERVED_UPLOAD_BYTES {
            return Err(Failure::new(
                413,
                "RDF upload exceeds staging reservation limit",
            ));
        }
        let policy = input.policy.unwrap_or(Policy::ConflictOnChange);
        let updated_at = input.updated_at.as_deref().map(parse_time).transpose()?;
        let binding = json!([
            PROTOCOL,
            self.project,
            self.req.principal,
            input.destination,
            input.source
        ]);
        let hash = |value: Value| format!("{:x}", Sha256::digest(value.to_string()));
        let intent = hash(json!([binding, input.manifest, policy, updated_at]));
        let automatic = input.operation.is_none();
        let active = self.import_version(&input.destination, &input.source)?;
        if let Some(operation) = &input.operation {
            let recent = self
                .query(
                    "SELECT id FROM rdf_stages WHERE owner=?1 AND destination=?2 AND source=?3
                    AND mode=?4 AND operation=?5 AND expires_at>?6",
                    &[
                        json!(self.req.principal),
                        json!(input.destination),
                        json!(input.source),
                        json!(input.mode),
                        json!(operation),
                        json!(self.req.now),
                    ],
                )?
                .pop();
            // The previous schema encoded the operation in the upload ID alone.
            let stage = if let Some(row) = recent {
                self.stage(row["id"].as_str().ok_or_else(Failure::internal)?)?
            } else if input.mode == Mode::Publish {
                self.stage(&hash(json!([binding, "explicit", operation])))?
            } else {
                None
            };
            if let Some(stage) = stage {
                if stage.intent != intent {
                    return Err(conflict(
                        &input.source,
                        "RDF operation names different publication content",
                    ));
                }
                if ((stage.mode == Mode::Publish || stage.version.is_none())
                    && stage.version.unwrap_or(stage.expected_version) != active)
                    || (input.expected_version != stage.expected_version
                        && Some(input.expected_version) != stage.version)
                {
                    return Err(conflict(
                        &input.source,
                        "RDF operation source version changed",
                    ));
                }
                return self.touch_rdf_stage(stage);
            }
        } else {
            // A committed retry can use either the original CAS base or the
            // committed version from a fresh lookup by an existing client.
            let retry = self
                .query(
                    "SELECT id FROM rdf_stages
                 WHERE owner=?1 AND intent=?2 AND mode=?3 AND automatic=1 AND expires_at>?4
                   AND ((version IS NULL AND expected_version=?5 AND expected_version=?6)
                     OR (version IS NOT NULL AND (?5=version OR ?5=expected_version)
                         AND (mode='proposal' OR version=?6)))
                 ORDER BY version DESC, expires_at DESC,id LIMIT 1",
                    &[
                        json!(self.req.principal),
                        json!(intent),
                        json!(input.mode),
                        json!(self.req.now),
                        json!(input.expected_version),
                        json!(active),
                    ],
                )?
                .pop();
            if let Some(row) = retry {
                let id = row["id"].as_str().ok_or_else(Failure::internal)?;
                return self.touch_rdf_stage(self.owned_stage(id, true)?);
            }
        }
        if active != input.expected_version {
            return Err(conflict(&input.source, "RDF source version changed"));
        }

        expire_obsolete_rdf_stages(self.db, self.req.now)?;
        self.reap_unpinned_rdf_publications()?;
        self.sweep_rdf_index()?;
        // Obsolete transfers release slots even when the marking batch is
        // full. Keep their reservation until the stage and fallback parts
        // are deleted. The index budget separately charges retired rows.
        if let Some(code) = self.stage_quota()?.admission_failure(reserved) {
            let mut failure = Failure::new(429, "RDF staging quota exhausted");
            if self.require_project_administrator().is_ok() {
                failure.body["code"] = json!(code);
            }
            return Err(failure);
        }
        let expires = self
            .req
            .now
            .checked_add(IDLE_TTL)
            .ok_or_else(Failure::internal)?;
        let row = self.query(
            "INSERT INTO rdf_stages (id,owner,intent,automatic,destination,source,expected_version,
                 manifest,policy,updated_at,bytes,expires_at,mode,operation)
             VALUES (lower(hex(randomblob(32))),?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
             RETURNING id",
            &[
                json!(self.req.principal), json!(intent), json!(u8::from(automatic)),
                json!(input.destination), json!(input.source), json!(input.expected_version),
                json!(input.manifest), json!(serde_json::to_string(&policy)
                    .map_err(|_|Failure::internal())?), json!(updated_at),
                json!(reserved), json!(expires), json!(input.mode), json!(input.operation),
            ],
        )?.pop().ok_or_else(Failure::internal)?;
        self.advance_rdf_backfill()?;
        self.rdf_stage_status(row["id"].as_str().ok_or_else(Failure::internal)?)
    }

    pub(crate) fn put_rdf_stage_part(&self, id: &str, part: &str) -> Result<Value, Failure> {
        let fresh_event = self.record_event()?;
        let stage = self.owned_stage(id, fresh_event)?;
        self.check_open_stage_source_version(&stage)?;
        let parsed = manifest(&stage.manifest)?;
        let index = part
            .parse::<usize>()
            .ok()
            .filter(|index| index.to_string() == part)
            .filter(|index| *index < parsed.parts().len())
            .ok_or_else(|| Failure::bad_request("invalid RDF part index"))?;
        let descriptor = &parsed.parts()[index];
        verify_rdf_transport_part(&stage.source, &self.req.body, descriptor)?;
        if !fresh_event {
            let response = self.stage_response(&stage)?;
            if response["missing"]
                .as_array()
                .ok_or_else(Failure::internal)?
                .contains(&json!(index))
            {
                return Err(Failure::new(409, "mutation event already consumed"));
            }
            return Ok(response);
        }
        let content = std::str::from_utf8(&self.req.body)
            .map_err(|_| Failure::bad_request("RDF part is not UTF-8"))?;
        if stage.version.is_none() {
            self.store_staged_rdf_part(&stage, index, content, descriptor.statements as usize)?;
        }
        self.touch_rdf_stage(stage)
    }

    fn store_staged_rdf_part(
        &self,
        stage: &Stage,
        part: usize,
        content: &str,
        statements: usize,
    ) -> Result<(), Failure> {
        let revision = self.find_stage_index(&stage.id)?;
        if !self
            .query(
                "SELECT 1 FROM rdf_index_parts WHERE revision=?1 AND part=?2",
                &[json!(revision), json!(part)],
            )?
            .is_empty()
        {
            return Ok(());
        }
        let triples = parse_rdf_part(content, statements)?;
        if !self
            .query(
                "SELECT 1 FROM rdf_stage_parts WHERE stage_id=?1 AND part=?2
                 UNION ALL SELECT 1 FROM rdf_transfer_payload_parts WHERE stage_id=?1 AND part=?2",
                &[json!(stage.id), json!(part)],
            )?
            .is_empty()
        {
            return Ok(());
        }
        if !self.rdf_index_has_capacity(
            IndexBudget::Normal,
            revision.is_none(),
            content.len(),
            statements,
        )? {
            if stage.mode == Mode::Proposal {
                return Err(Failure::new(429, "RDF proposal requires index capacity"));
            }
            self.query(
                "INSERT INTO rdf_stage_parts(stage_id,part,turtle) VALUES(?1,?2,?3)",
                &[json!(stage.id), json!(part), json!(content)],
            )?;
            return Ok(());
        }
        let revision = match revision {
            Some(revision) => revision,
            None => self.create_stage_index(stage)?,
        };
        self.store_rdf_index_part(&revision, part, content, &triples)
    }

    fn find_stage_index(&self, stage_id: &str) -> Result<Option<String>, Failure> {
        self.query(
            "SELECT id FROM rdf_index_revisions WHERE stage_id=?1",
            &[json!(stage_id)],
        )?
        .pop()
        .map(|row| {
            row["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(Failure::internal)
        })
        .transpose()
    }

    fn create_stage_index(&self, stage: &Stage) -> Result<String, Failure> {
        let id = format!(
            "{:x}",
            Sha256::digest(
                json!(["staged RDF revision", stage.id, self.req.event_id,]).to_string()
            )
        );
        self.create_rdf_index(
            IndexBudget::Normal,
            &id,
            Some(&stage.id),
            &stage.destination,
            &stage.source,
            None,
        )
    }

    pub(crate) fn commit_rdf_stage(&self, id: &str) -> Result<Value, Failure> {
        self.parse_empty()?;
        let fresh_event = self.record_event()?;
        let stage = self.owned_stage(id, false)?;
        if let Some(version) = stage.version {
            if stage.mode == Mode::Publish
                && version != self.import_version(&stage.destination, &stage.source)?
            {
                return Err(conflict(
                    &stage.source,
                    "RDF publication receipt is no longer active",
                ));
            }
            return self.stage_response(&stage);
        }
        self.check_open_stage_source_version(&stage)?;

        if !fresh_event {
            return Err(Failure::new(409, "mutation event already consumed"));
        }
        let expected = manifest(&stage.manifest)?;
        check_publication_limits(&expected)?;
        self.require_unowned(&stage.destination, &stage.source)?;
        let mut validation = self.require_rdf_validation(&stage)?;
        self.stage_scope(&stage.destination, &stage.source, Some(stage.mode), true)?;
        if stage.mode == Mode::Proposal {
            let result = self.submit_staged_rdf(&stage, &validation)?;
            return self.finish_rdf_transfer(&stage, stage.expected_version, result);
        }
        let head = self.validation_head(&stage)?;
        self.check_publication_schema(&stage, &mut validation, head.as_ref(), true)?;
        let result = self.apply_validated_rdf(
            Import {
                destination: stage.destination.clone(),
                source: stage.source.clone(),
                content: String::new(),
                policy: serde_json::from_str(&stage.policy).map_err(|_| Failure::internal())?,
                updated_at: stage.updated_at,
            },
            validation.same,
            head.map(|head| head.updated_at),
            None,
            Some(CheckedPublication(())),
        )?;
        let version = self.import_version(&stage.destination, &stage.source)?;
        if version != stage.expected_version {
            self.archive_rdf_publication(
                version,
                Publication {
                    destination: &stage.destination,
                    source: &stage.source,
                    manifest: &expected,
                    index: validation.index.as_deref(),
                    index_stage: Some(&stage.id),
                    payload: validation.archive.then_some(&stage.id),
                    links: &validation.links,
                    checksum_references: Some(&validation.references[0]),
                },
            )?;
        }
        self.finish_rdf_transfer(&stage, version, result)
    }

    fn finish_rdf_transfer(
        &self,
        stage: &Stage,
        version: i64,
        result: Value,
    ) -> Result<Value, Failure> {
        let id = &stage.id;
        self.query(
            "DELETE FROM rdf_stage_validation WHERE stage_id=?1",
            &[json!(id)],
        )?;
        let expires = self
            .req
            .now
            .checked_add(RECEIPT_TTL)
            .ok_or_else(Failure::internal)?;
        self.query(
            "UPDATE rdf_stages SET version=?2,result=?3,expires_at=?4 WHERE id=?1",
            &[
                json!(id),
                json!(version),
                json!(result.to_string()),
                json!(expires),
            ],
        )?;
        self.query(
            "UPDATE rdf_index_revisions SET stage_id=NULL,retired=1,stage_gc=1 WHERE stage_id=?1",
            &[json!(id)],
        )?;
        self.rdf_stage_status(id)
    }

    fn archive_rdf_publication(
        &self,
        version: i64,
        publication: Publication<'_>,
    ) -> Result<(), Failure> {
        let Publication {
            destination,
            source,
            manifest,
            index,
            index_stage,
            payload,
            links,
            checksum_references,
        } = publication;
        let bytes = transport_bytes(manifest);
        self.query(
            "INSERT INTO rdf_publications(
                 destination,source,version,bytes,parts,links,published_at,actor,event_id,publication_sequence,payload_stage
             ) SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,value,?10 FROM rdf_publication_sequence
               WHERE singleton=1",
            &[
                json!(destination),
                json!(source),
                json!(version),
                json!(bytes),
                json!(manifest.parts().len()),
                json!(json!(links).to_string()),
                json!(self.req.now),
                json!(self.req.principal),
                json!(self.req.event_id),
                json!(payload),
            ],
        )?;
        if let Some(revision) = index {
            let promoted = self.query(
                "UPDATE rdf_index_revisions SET stage_id=NULL,version=?2,ready=1,transport_ready=1,parts=?3
                 WHERE id=?1 AND stage_id IS ?4 AND version IS NULL AND retired=0 RETURNING id",
                &[json!(revision), json!(version), json!(manifest.parts().len()), json!(index_stage)],
            )?;
            if promoted.is_empty() {
                return Err(Failure::internal());
            }
            self.query(
                "DELETE FROM rdf_backfill_pending WHERE destination=?1 AND source=?2 AND version=?3",
                &[json!(destination),json!(source),json!(version)],
            )?;
        } else if payload.is_none() && !manifest.parts().is_empty() {
            return Err(Failure::internal());
        }
        if let Some(references) = checksum_references {
            self.record_staged_checksum(destination, source, version, manifest, references)?;
        }
        self.capture_rdf_mirror_revision(destination, source)?;
        Ok(())
    }

    fn reap_unpinned_rdf_publications(&self) -> Result<(), Failure> {
        let cutoff = self.req.now.saturating_sub(ARCHIVE_GRACE);
        let mirror_pin = if has_mirror_schema(self.db)? {
            "AND NOT EXISTS (
                SELECT 1 FROM rdf_mirror_snapshots pin
                WHERE pin.destination=archived.destination AND pin.source=archived.source
                  AND pin.staged_version=archived.version
            )"
        } else {
            ""
        };
        self.query(
            &format!("DELETE FROM rdf_publications WHERE (destination,source,version) IN (
                SELECT archived.destination,archived.source,archived.version FROM rdf_publications archived
                WHERE archived.superseded_at <= ?1
                AND NOT EXISTS (
                    SELECT 1 FROM import_graphs active
                    WHERE active.destination=archived.destination AND active.source=archived.source
                      AND active.version=archived.version AND active.staged=1
                )
                AND NOT EXISTS (
                    SELECT 1 FROM task_revision_context pin
                    WHERE pin.kind='project_ontologies'
                      AND json_extract(pin.content,'$.delivery.protocol')='rdf-stage-v1'
                      AND json_extract(pin.content,'$.destination')=archived.destination
                      AND json_extract(pin.content,'$.source')=archived.source
                      AND json_extract(pin.content,'$.version')=archived.version
                )
                {mirror_pin}
                ORDER BY archived.superseded_at,archived.destination,archived.source,archived.version LIMIT ?2
            )"),
            &[json!(cutoff),json!(ARCHIVE_GC_BATCH)],
        )?;
        Ok(())
    }

    pub(crate) fn abort_rdf_stage(&self, id: &str) -> Result<Value, Failure> {
        self.parse_empty()?;
        let stage = self.owned_stage(id, true)?;
        if stage.version.is_some() {
            return Err(conflict(
                &stage.source,
                "committed RDF staging cannot be cancelled",
            ));
        }
        self.query(
            "UPDATE rdf_stages SET expires_at=?2 WHERE id=?1",
            &[json!(id), json!(self.req.now)],
        )?;
        self.query(
            "UPDATE rdf_index_revisions SET stage_id=NULL,retired=1,stage_gc=1 WHERE stage_id=?1",
            &[json!(id)],
        )?;
        Ok(json!({"id":id,"state":"aborted"}))
    }

    pub(crate) fn read_rdf_publication_part(&self) -> Result<Value, Failure> {
        let read: PartRead = self.parse()?;
        self.stage_scope(&read.destination, &read.source, None, false)?;
        if !(1..=9_007_199_254_740_991).contains(&read.version) || read.part >= MAX_PARTS {
            return Err(Failure::bad_request("invalid published RDF part selector"));
        }
        let row = self
            .query(
                "SELECT coalesce(content.turtle, legacy.turtle, prepared.turtle) AS turtle, publication.parts
             FROM rdf_publications publication
             LEFT JOIN rdf_index_revisions revision ON revision.destination=publication.destination
                 AND revision.source=publication.source AND revision.version=publication.version AND revision.transport_ready=1
             LEFT JOIN rdf_index_parts part ON part.revision=revision.id AND part.part=?4
             LEFT JOIN rdf_part_content content ON content.digest=part.digest
             LEFT JOIN rdf_publication_parts legacy ON legacy.destination=publication.destination
                 AND legacy.source=publication.source AND legacy.version=publication.version
                 AND legacy.part=?4
             LEFT JOIN rdf_transfer_payload_parts prepared ON prepared.stage_id=publication.payload_stage
                 AND prepared.part=?4
             WHERE publication.destination=?1 AND publication.source=?2 AND publication.version=?3
                 AND coalesce(content.turtle,legacy.turtle,prepared.turtle) IS NOT NULL",
                &[
                    json!(read.destination),
                    json!(read.source),
                    json!(read.version),
                    json!(read.part),
                ],
            )?
            .pop()
            .ok_or_else(not_found)?;
        let turtle =
            self.visible_rdf_part(row["turtle"].as_str().ok_or_else(Failure::internal)?)?;
        let parts = row["parts"].as_u64().ok_or_else(Failure::internal)? as usize;
        let next = (read.part + 1 < parts).then_some(read.part + 1);
        Ok(
            json!({"destination":read.destination,"source":read.source,"version":read.version,
            "part":read.part,"turtle":turtle,"next_part":next}),
        )
    }

    pub(crate) fn staged_rdf_context(
        &self,
        destination: &str,
        source: &str,
        version: i64,
    ) -> Result<Option<StagedRdfContext>, Failure> {
        self.query(
            "SELECT bytes,parts,links FROM rdf_publications WHERE destination=?1 AND source=?2 AND version=?3",
            &[json!(destination),json!(source),json!(version)],
        )?.pop().map(|row| {
            let links=serde_json::from_str(row["links"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
            Ok(StagedRdfContext {
                item: json!({"version":version,"delivery":{"protocol":PROTOCOL,"route":READ_ROUTE,
                    "parts":row["parts"],"bytes":row["bytes"]}}),
                links,
            })
        }).transpose()
    }
}

#[cfg(test)]
mod quota_tests {
    use super::*;

    #[test]
    fn staging_admission_distinguishes_existing_limits_without_changing_boundaries() {
        let mut usage = StageQuota {
            retained_rows: 0,
            unexpired_receipts: 0,
            expired_rows: 0,
            open_transfers: 0,
            principal_open_transfers: 0,
            reserved_bytes: 256 * 1024 * 1024 - 100,
            oldest_receipt_expiry: None,
        };
        assert_eq!(usage.admission_failure(100), None);
        assert_eq!(
            usage.admission_failure(101),
            Some("rdf_staging_reserved_byte_capacity")
        );
        usage.retained_rows = 4095;
        usage.expired_rows = 1;
        usage.unexpired_receipts = 4094;
        assert_eq!(usage.admission_failure(100), None);
        usage.retained_rows += 1;
        assert_eq!(
            usage.admission_failure(100),
            Some("rdf_staging_receipt_capacity")
        );
        usage.retained_rows = 0;
        usage.expired_rows = 0;
        usage.unexpired_receipts = 0;
        usage.principal_open_transfers = 3;
        usage.open_transfers = 15;
        assert_eq!(usage.admission_failure(100), None);
        usage.principal_open_transfers = 4;
        assert_eq!(
            usage.admission_failure(100),
            Some("rdf_staging_principal_open_capacity")
        );
        usage.open_transfers = 16;
        assert_eq!(
            usage.admission_failure(100),
            Some("rdf_staging_project_open_capacity")
        );
    }
}
