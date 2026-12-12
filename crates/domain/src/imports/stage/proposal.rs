use std::fmt::Write;

use super::*;
use crate::imports::rdf::EXTERNAL_REFERENCE_VOCAB;
use crate::proposals::{Scopes, proposal_not_found};

const REVIEW_TTL: i64 = 14 * 24 * 60 * 60;
const MAX_PROPOSALS_PER_OWNER: i64 = 16;
const MAX_PROPOSALS_PER_PROJECT: i64 = 64;
const MAX_PINNED_BYTES: i64 = 64 * 1024 * 1024;
const MAX_REFERENCES_BYTES: usize = 128 * 1024;

#[derive(Deserialize)]
pub(super) struct Pin {
    pub(super) destination: String,
    pub(super) source: String,
    base_version: i64,
    before_revision: Option<String>,
    pub(super) after_revision: String,
    pub(super) manifest: String,
    references_by_id: String,
    checksum_references: Option<String>,
    links: String,
}

#[derive(Deserialize)]
struct Revision {
    id: String,
    bytes: i64,
}

fn revision(row: Value) -> Result<Revision, Failure> {
    serde_json::from_value(row).map_err(|_| Failure::internal())
}

impl Operation<'_> {
    pub(super) fn submit_staged_rdf(
        &self,
        stage: &Stage,
        validation: &validation::Validation,
    ) -> Result<Value, Failure> {
        if validation.same {
            return Err(conflict(&stage.source, "proposal makes no semantic change"));
        }
        let mut change = validation.proposal_subjects.clone();
        change.insert(stage.destination.clone());
        let scopes = Scopes {
            change,
            read: validation.proposal_references.values().cloned().collect(),
        };
        self.require_suggestion(&scopes)?;
        let references = json!(validation.proposal_references).to_string();
        if references.len() > MAX_REFERENCES_BYTES {
            return Err(Failure::new(
                413,
                "RDF proposal references exceed review limits",
            ));
        }

        let before = if self.validation_head(stage)?.is_none() {
            None
        } else {
            Some(
                self.query(
                    "SELECT id,bytes FROM rdf_index_revisions
                 WHERE destination=?1 AND source=?2 AND version=?3 AND ready=1",
                    &[
                        json!(stage.destination),
                        json!(stage.source),
                        json!(stage.expected_version),
                    ],
                )?
                .pop()
                .ok_or_else(|| conflict(&stage.source, "proposal base index is not ready"))
                .and_then(revision)?,
            )
        };
        let expected = manifest(&stage.manifest)?;
        // An empty replacement has no uploaded part to create an index.
        let after_id = match validation.index.as_deref() {
            Some(id) => id.to_owned(),
            None if expected.parts().is_empty() => self.create_stage_index(stage)?,
            None => return Err(Failure::new(429, "RDF proposal requires index capacity")),
        };
        let after = self
            .query(
                "SELECT id,bytes FROM rdf_index_revisions WHERE id=?1 AND stage_id=?2
                 AND (SELECT count(*) FROM rdf_index_parts WHERE revision=?1)=?3",
                &[
                    json!(after_id),
                    json!(stage.id),
                    json!(expected.parts().len()),
                ],
            )?
            .pop()
            .ok_or_else(Failure::internal)
            .and_then(revision)?;
        let bytes = after.bytes + before.as_ref().map_or(0, |revision| revision.bytes);
        let retained = self
            .query(
                "SELECT count(*) AS total,count(*) FILTER(WHERE p.proposer=?1) AS owned,
                    coalesce(sum(pin.bytes),0) AS bytes
             FROM rdf_proposal_revisions pin JOIN proposals p ON p.id=pin.proposal_id",
                &[json!(self.req.principal)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if retained["total"].as_i64().ok_or_else(Failure::internal)? >= MAX_PROPOSALS_PER_PROJECT
            || retained["owned"].as_i64().ok_or_else(Failure::internal)? >= MAX_PROPOSALS_PER_OWNER
            || retained["bytes"].as_i64().ok_or_else(Failure::internal)? + bytes > MAX_PINNED_BYTES
        {
            return Err(Failure::new(429, "RDF proposal quota exhausted"));
        }
        let expires = self
            .req
            .now
            .checked_add(REVIEW_TTL)
            .ok_or_else(Failure::internal)?;
        let after_digest = format!("{:x}", Sha256::digest(expected.encode()));
        let proposal = self.insert_proposal(
            &json!({
                "kind":"staged_ontology_edit",
                "destination":stage.destination,"source":stage.source,
                "expected_version":stage.expected_version,"after_digest":after_digest,
            }),
            &scopes,
            &json!({"version":stage.expected_version}),
            Some(expires),
        )?;
        self.query(
            "INSERT INTO rdf_proposal_revisions VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            &[
                proposal["id"].clone(),
                json!(stage.destination),
                json!(stage.source),
                json!(stage.expected_version),
                json!(before.as_ref().map(|revision| &revision.id)),
                json!(after.id),
                json!(stage.manifest),
                json!(references),
                json!(json!(validation.links).to_string()),
                json!(bytes),
                json!(json!(validation.references[0]).to_string()),
            ],
        )?;
        self.query(
            "UPDATE rdf_index_revisions SET stage_id=NULL,parts=?2 WHERE id=?1",
            &[json!(after.id), json!(expected.parts().len())],
        )?;
        Ok(json!({"proposal":proposal["id"],"expires_at":expires}))
    }

    pub(super) fn staged_proposal_pin(&self, id: &str) -> Result<Pin, Failure> {
        self.query(
            "SELECT pin.* FROM rdf_proposal_revisions pin JOIN proposals p ON p.id=pin.proposal_id
             WHERE p.id=?1 AND p.outcome='pending' AND p.expires_at>?2",
            &[json!(id), json!(self.req.now)],
        )?
        .pop()
        .ok_or_else(proposal_not_found)
        .and_then(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
    }

    fn proposal_paths_current(&self, pin: &Pin) -> Result<bool, Failure> {
        Ok(self
            .query(
                "SELECT 1 FROM json_each(?1) ref LEFT JOIN nodes node ON node.id=ref.key
             WHERE node.path IS NOT ref.value LIMIT 1",
                &[json!(pin.references_by_id)],
            )?
            .is_empty())
    }

    pub(crate) fn check_staged_proposal_base(&self, id: &str) -> Result<(), Failure> {
        let pin = self.staged_proposal_pin(id)?;
        if self.import_version(&pin.destination, &pin.source)? != pin.base_version
            || !self.proposal_paths_current(&pin)?
        {
            return Err(Failure::new(409, "proposal base revision conflict"));
        }
        // A pending proposal can predate the ownership check on submission.
        // Use the local-reference set to bound the named subject lookups.
        let attached = self.query(
            "SELECT 1 FROM json_each(?1) node
             CROSS JOIN rdf_assertions a
             WHERE a.revision=?2 AND a.subject='<urn:tixology:node:' || ?3 || ':' || node.key || '>'
             AND a.predicate >= ?4 AND a.predicate < ?5
             UNION ALL
             SELECT 1 FROM rdf_assertions a WHERE a.revision=?2
             AND a.subject >= '<urn:tixology:project:' AND a.subject < '<urn:tixology:project;'
             AND a.predicate >= ?4 AND a.predicate < ?5 LIMIT 1",
            &[
                json!(pin.references_by_id),
                json!(pin.after_revision),
                json!(self.project),
                json!(EXTERNAL_REFERENCE_VOCAB),
                json!("urn:tixology:external-reference;"),
            ],
        )?;
        if !attached.is_empty() {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(crate) fn apply_staged_proposal(&self, id: &str) -> Result<Value, Failure> {
        let pin = self.staged_proposal_pin(id)?;
        let expected = manifest(&pin.manifest)?;
        let links: BTreeSet<(String, String)> =
            serde_json::from_str(&pin.links).map_err(|_| Failure::internal())?;
        self.check_proposal_schema(id, false)?;
        self.apply_validated_rdf(
            Import {
                destination: pin.destination.clone(),
                source: pin.source.clone(),
                content: String::new(),
                policy: Policy::TrustImport,
                updated_at: Some(self.now_micros),
            },
            false,
            pin.before_revision.as_ref().map(|_| None),
            None,
            Some(CheckedPublication(())),
        )?;
        let version = self.import_version(&pin.destination, &pin.source)?;
        let checksum_references = pin
            .checksum_references
            .as_deref()
            .map(serde_json::from_str)
            .transpose()
            .map_err(|_| Failure::internal())?;
        self.archive_rdf_publication(
            version,
            Publication {
                destination: &pin.destination,
                source: &pin.source,
                manifest: &expected,
                index: Some(&pin.after_revision),
                index_stage: None,
                payload: None,
                links: &links,
                checksum_references: checksum_references.as_ref(),
            },
        )?;
        Ok(json!({"destination":pin.destination,"source":pin.source,"version":version}))
    }

    pub(crate) fn staged_proposal_diff(&self, id: &str) -> Result<Value, Failure> {
        self.require_staged_proposal_visibility(id)?;
        let pin = self.staged_proposal_pin(id)?;
        if !self.proposal_paths_current(&pin)? {
            return Err(proposal_not_found());
        }
        let part = match self.req.route.split_once('?') {
            None => 0,
            Some((_, query)) => query
                .strip_prefix("after=")
                .and_then(|part| part.parse::<u32>().ok())
                .map(|part| i64::from(part) + 1)
                .ok_or_else(|| Failure::bad_request("invalid RDF proposal diff cursor"))?,
        };
        let before = pin.before_revision.as_deref();
        let after = Some(pin.after_revision.as_str());
        let more = !self
            .query(
                "SELECT 1 FROM rdf_index_parts WHERE revision IN (?1,?2) AND part>?3 LIMIT 1",
                &[json!(before), json!(after), json!(part)],
            )?
            .is_empty();
        Ok(json!({
            "before": self.staged_diff_slice(before, after, part)?,
            "after": self.staged_diff_slice(after, before, part)?,
            "next": more.then_some(part),
        }))
    }

    fn staged_diff_slice(
        &self,
        revision: Option<&str>,
        other: Option<&str>,
        part: i64,
    ) -> Result<Option<String>, Failure> {
        // Scan one indexed transport part. Named terms compare by set.
        // Blank identifiers have meaning only within their own revision.
        let rows = self.query(
            "SELECT a.subject,a.predicate,a.object
             FROM rdf_assertions a WHERE a.revision=?1 AND a.first_part=?2
             AND (a.subject GLOB '_:*' OR a.object GLOB '_:*' OR NOT EXISTS (
                 SELECT 1 FROM rdf_assertions b
                 WHERE b.revision=?3 AND b.subject=a.subject AND b.predicate=a.predicate AND b.object=a.object
             )) ORDER BY a.subject,a.predicate,a.object",
            &[json!(revision), json!(part), json!(other)],
        )?;
        let mut result = String::new();
        for row in rows {
            let term = |name: &str| row[name].as_str().ok_or_else(Failure::internal);
            writeln!(
                result,
                "{} <{}> {} .",
                term("subject")?,
                term("predicate")?,
                term("object")?
            )
            .expect("writing to String");
        }
        Ok((!result.is_empty()).then_some(result))
    }
}
