use std::collections::BTreeSet;
use std::fmt::Write;

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology::rdf::packing::{MAX_PART_BYTES, ManifestV1};

use super::{
    rdf::{MAX_GRAPH_BYTES, MAX_LOCAL_REFERENCES, iris, read_graph},
    rdf_backfill::{decode_chunk, inline_backfill_part},
    stage::MAX_PARTS,
    validate_binding,
};
use crate::{
    Failure, Operation,
    authority::READ,
    forest::{not_found, tree},
};

const PROFILE: &str = "tix-rdf-committed-parts-v1";
const CHECKSUM_ROUTE: &str = "/imports/rdf-stage/checksum";
const PART_ROUTE: &str = "/imports/rdf-stage/checksum/part";
const BACKFILL_ROUTE: &str = "/imports/rdf-stage/checksum/backfill";
type PartDigest = [u8; 32];

pub(super) fn capability() -> Value {
    json!({"profile":PROFILE,"route":CHECKSUM_ROUTE,"part_route":PART_ROUTE,
           "backfill_route":BACKFILL_ROUTE,"scope":"whole-project-read"})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selector {
    destination: String,
    source: String,
    version: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PartSelector {
    destination: String,
    source: String,
    version: i64,
    part: usize,
}

struct Revision {
    destination: String,
    source: String,
    version: i64,
    staged_parts: Option<usize>,
}

impl Revision {
    fn binding(&self) -> [Value; 3] {
        [
            json!(self.destination),
            json!(self.source),
            json!(self.version),
        ]
    }
}

#[derive(Default)]
struct Proof {
    parts: Vec<PartDigest>,
    references: BTreeSet<String>,
    complete: bool,
}

impl Proof {
    fn response(&self, revision: &Revision) -> Value {
        let mut response = json!({
            "destination": revision.destination, "source": revision.source, "version": revision.version,
            "profile": PROFILE, "state": if self.complete {"verified"} else {"unverified"},
        });
        if self.complete {
            let mut hash = Sha256::new();
            hash.update(b"TIXRDFCP1");
            hash.update((self.parts.len() as u32).to_be_bytes());
            for digest in &self.parts {
                hash.update(digest);
            }
            response["sha256"] = json!(format!("{:x}", hash.finalize()));
            response["parts"] = json!(self.parts.iter().map(hex_digest).collect::<Vec<_>>());
        }
        response
    }

    fn include(&mut self, project: &str, document: &str) -> Result<(), Failure> {
        let prefix = format!("urn:tixology:node:{project}:");
        for triple in read_graph(document).map_err(|_| invalid_bytes())? {
            for (iri, _) in iris(triple.as_ref()) {
                if iri.starts_with("urn:tixology:node:") {
                    let id = iri.strip_prefix(&prefix).ok_or_else(invalid_bytes)?;
                    crate::validate_id(id).map_err(|_| invalid_bytes())?;
                    self.references.insert(id.to_owned());
                    if self.references.len() > MAX_LOCAL_REFERENCES {
                        return Err(invalid_bytes());
                    }
                }
            }
        }
        if !document.is_empty() {
            self.parts.push(Sha256::digest(document).into());
        }
        Ok(())
    }
}

fn hex_digest(digest: &PartDigest) -> String {
    let mut output = String::with_capacity(64);
    for byte in digest {
        write!(output, "{byte:02x}").expect("writing to String");
    }
    output
}

fn invalid_bytes() -> Failure {
    Failure::new(409, "stored RDF payload cannot be verified")
}

impl Operation<'_> {
    pub(crate) fn rdf_checksum(&self) -> Result<Value, Failure> {
        let selector: Selector = self.parse()?;
        let revision = self.checksum_revision(selector)?;
        let proof = self.load_checksum(&revision)?;
        self.authorize_checksum_references(&proof)?;
        Ok(proof.response(&revision))
    }

    pub(crate) fn rdf_checksum_part(&self) -> Result<Value, Failure> {
        let PartSelector {
            destination,
            source,
            version,
            part,
        } = self.parse()?;
        let revision = self.checksum_revision(Selector {
            destination,
            source,
            version: Some(version),
        })?;
        let proof = self.load_checksum(&revision)?;
        self.authorize_checksum_references(&proof)?;
        let digest = proof
            .parts
            .get(part)
            .filter(|_| proof.complete)
            .ok_or_else(not_found)?;
        let document = self.checksum_payload(&revision, part)?;
        let actual: PartDigest = Sha256::digest(&document).into();
        if &actual != digest {
            return Err(invalid_bytes());
        }
        Ok(
            json!({"destination":revision.destination,"source":revision.source,"version":version,
                  "part":part,"turtle":document,"sha256":hex_digest(digest)}),
        )
    }

    pub(crate) fn backfill_rdf_checksum(&self) -> Result<Value, Failure> {
        let selector: Selector = self.parse()?;
        if selector.version.is_none() {
            return Err(Failure::bad_request(
                "RDF checksum backfill requires an exact version",
            ));
        }
        let revision = self.checksum_revision(selector)?;
        let mut proof = self.load_checksum(&revision)?;
        if !proof.complete {
            let part = proof.parts.len();
            if revision.staged_parts != Some(0) {
                let document = self.checksum_payload(&revision, part)?;
                if revision.staged_parts.is_none() {
                    self.verify_legacy_inline_index(&revision, &document)?;
                }
                proof.include(self.project, &document)?;
            }
            proof.complete = revision
                .staged_parts
                .is_none_or(|parts| parts == proof.parts.len());
            self.save_checksum(&revision, &proof)?;
        }
        self.authorize_checksum_references(&proof)?;
        Ok(proof.response(&revision))
    }

    fn checksum_revision(&self, selector: Selector) -> Result<Revision, Failure> {
        let Selector {
            destination,
            source,
            version,
        } = selector;
        validate_binding(&destination, &source)?;
        // Whole-source validators can reveal any change to their input. Gate
        // them before looking at the binding, independent of its content.
        for root in ["/task/", "/spec/", "/history/"] {
            if !self.permitted(tree(root), root, READ)? {
                return Err(not_found());
            }
        }
        let binding = [json!(destination), json!(source)];
        let head = self
            .query(
                "SELECT version,staged FROM import_graphs INDEXED BY rdf_source_head_checksum
             WHERE destination=?1 AND source=?2",
                &binding,
            )?
            .pop();
        let head_version = head.as_ref().and_then(|row| row["version"].as_i64());
        let version = version.or(head_version).ok_or_else(not_found)?;
        if !(1..=9_007_199_254_740_991).contains(&version) {
            return Err(Failure::bad_request("invalid RDF checksum revision"));
        }
        let mut revision = Revision {
            destination,
            source,
            version,
            staged_parts: None,
        };
        if head_version == Some(version) && head.is_some_and(|row| row["staged"] == 0) {
            return Ok(revision);
        }
        let row = self.query(
            "SELECT parts FROM rdf_publications WHERE destination=?1 AND source=?2 AND version=?3",
            &revision.binding(),
        )?.pop().ok_or_else(not_found)?;
        revision.staged_parts = Some(
            row["parts"]
                .as_u64()
                .and_then(|parts| usize::try_from(parts).ok())
                .filter(|&parts| parts <= MAX_PARTS)
                .ok_or_else(invalid_bytes)?,
        );
        Ok(revision)
    }

    fn authorize_checksum_references(&self, proof: &Proof) -> Result<(), Failure> {
        if proof.references.is_empty() {
            return Ok(());
        }
        // Root read grants already cover every existing path. Deleted node
        // references are filtered from the ordinary export and stay hidden.
        let row = self
            .query(
                "SELECT count(*) AS present FROM json_each(?1)
             JOIN nodes ON nodes.id=json_each.value",
                &[json!(json!(proof.references).to_string())],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if row["present"].as_u64() != Some(proof.references.len() as u64) {
            return Err(not_found());
        }
        Ok(())
    }

    fn load_checksum(&self, revision: &Revision) -> Result<Proof, Failure> {
        let Some(row) = self
            .query(
                "SELECT parts,references_json,complete FROM rdf_committed_proofs
             WHERE destination=?1 AND source=?2 AND version=?3",
                &revision.binding(),
            )?
            .pop()
        else {
            return Ok(Proof::default());
        };
        let parts: Vec<PartDigest> =
            serde_json::from_str(row["parts"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        let references: BTreeSet<String> = serde_json::from_str(
            row["references_json"]
                .as_str()
                .ok_or_else(Failure::internal)?,
        )
        .map_err(|_| Failure::internal())?;
        let complete = row["complete"] == 1;
        if references.len() > MAX_LOCAL_REFERENCES
            || parts.len() > revision.staged_parts.unwrap_or(1)
            || (complete
                && revision
                    .staged_parts
                    .is_some_and(|count| count != parts.len()))
        {
            return Err(invalid_bytes());
        }
        Ok(Proof {
            parts,
            references,
            complete,
        })
    }

    fn save_checksum(&self, revision: &Revision, proof: &Proof) -> Result<(), Failure> {
        let [destination, source, version] = revision.binding();
        self.query(
            "INSERT INTO rdf_committed_proofs(destination,source,version,parts,references_json,complete)
             VALUES(?1,?2,?3,?4,?5,?6)
             ON CONFLICT(destination,source,version) DO UPDATE SET
                parts=excluded.parts,references_json=excluded.references_json,complete=excluded.complete
             WHERE complete=0",
            &[destination,source,version,json!(json!(proof.parts).to_string()),
              json!(json!(proof.references).to_string()),json!(u8::from(proof.complete))],
        )?;
        Ok(())
    }

    pub(super) fn record_inline_checksum(
        &self,
        destination: &str,
        source: &str,
        document: &str,
    ) -> Result<(), Failure> {
        let row = self
            .query(
                "SELECT version FROM import_graphs INDEXED BY rdf_source_head_checksum
             WHERE destination=?1 AND source=?2 AND staged=0",
                &[json!(destination), json!(source)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let version = row["version"].as_i64().ok_or_else(Failure::internal)?;
        let revision = Revision {
            destination: destination.into(),
            source: source.into(),
            version,
            staged_parts: None,
        };
        let mut proof = Proof {
            complete: true,
            ..Proof::default()
        };
        proof.include(self.project, document)?;
        self.save_checksum(&revision, &proof)
    }

    pub(super) fn record_staged_checksum(
        &self,
        destination: &str,
        source: &str,
        version: i64,
        manifest: &ManifestV1,
        references: &BTreeSet<String>,
    ) -> Result<(), Failure> {
        let revision = Revision {
            destination: destination.into(),
            source: source.into(),
            version,
            staged_parts: Some(manifest.parts().len()),
        };
        self.save_checksum(
            &revision,
            &Proof {
                parts: manifest.parts().iter().map(|part| part.digest).collect(),
                references: references.clone(),
                complete: true,
            },
        )
    }

    fn verify_legacy_inline_index(
        &self,
        revision: &Revision,
        document: &str,
    ) -> Result<(), Failure> {
        let rows = self.query(
            "SELECT revision.parts, part.part, part.digest FROM rdf_index_revisions revision
             LEFT JOIN rdf_index_parts part ON part.revision=revision.id
             WHERE (revision.destination,revision.source,revision.version)=(?1,?2,?3)
                 AND revision.ready=1 ORDER BY part.part LIMIT ?4",
            &[
                json!(revision.destination),
                json!(revision.source),
                json!(revision.version),
                json!(MAX_PARTS + 1),
            ],
        )?;
        let Some(first) = rows.first() else {
            return Ok(());
        };
        if first["parts"] == 0 && document.is_empty() && rows.len() == 1 && first["part"].is_null()
        {
            return Ok(());
        }
        if rows.len() > MAX_PARTS || first["parts"] != json!(rows.len()) {
            return Err(invalid_bytes());
        }

        let mut remaining = document.as_bytes();
        for (index, row) in rows.into_iter().enumerate() {
            let part = inline_backfill_part(remaining).map_err(|_| invalid_bytes())?;
            if part.is_empty()
                || row["part"] != json!(index)
                || row["digest"].as_str() != Some(&format!("{:x}", Sha256::digest(part)))
            {
                return Err(invalid_bytes());
            }
            remaining = &remaining[part.len()..];
        }
        if !remaining.is_empty() {
            return Err(invalid_bytes());
        }
        Ok(())
    }

    fn checksum_payload(&self, revision: &Revision, part: usize) -> Result<String, Failure> {
        let [destination, source, version] = revision.binding();
        let rows = if let Some(count) = revision.staged_parts {
            if part >= count {
                return Err(not_found());
            }
            self.query(
                "SELECT hex(substr(CAST(
                            CASE WHEN revision.id IS NOT NULL THEN content.turtle
                                 ELSE coalesce(legacy.turtle, prepared.turtle) END
                        AS BLOB), 1, ?5)) AS raw, part_index.digest
                 FROM rdf_publications publication
                 LEFT JOIN rdf_index_revisions revision ON revision.destination=publication.destination
                    AND revision.source=publication.source AND revision.version=publication.version
                    AND revision.transport_ready=1
                 LEFT JOIN rdf_index_parts part_index ON part_index.revision=revision.id AND part_index.part=?4
                 LEFT JOIN rdf_part_content content ON content.digest=part_index.digest
                 LEFT JOIN rdf_publication_parts legacy ON revision.id IS NULL
                    AND (legacy.destination,legacy.source,legacy.version) =
                        (publication.destination,publication.source,publication.version) AND legacy.part=?4
                 LEFT JOIN rdf_transfer_payload_parts prepared ON revision.id IS NULL
                    AND prepared.stage_id=publication.payload_stage AND prepared.part=?4
                 WHERE (publication.destination,publication.source,publication.version)=(?1,?2,?3)",
                &[destination,source,version,json!(part),json!(MAX_PART_BYTES + 1)],
            )?
        } else {
            self.query(
                "SELECT hex(substr(CAST(document AS BLOB), 1, ?4)) AS raw FROM import_graphs
                 WHERE destination=?1 AND source=?2 AND version=?3 AND staged=0",
                &[destination, source, version, json!(MAX_GRAPH_BYTES + 1)],
            )?
        };
        let row = rows.into_iter().next().ok_or_else(invalid_bytes)?;
        let raw = row["raw"]
            .as_str()
            .and_then(decode_chunk)
            .ok_or_else(invalid_bytes)?;
        let document = String::from_utf8(raw).map_err(|_| invalid_bytes())?;
        let limit = if revision.staged_parts.is_some() {
            MAX_PART_BYTES
        } else {
            MAX_GRAPH_BYTES
        };
        if document.len() > limit || (revision.staged_parts.is_some() && document.is_empty()) {
            return Err(invalid_bytes());
        }
        if let Some(digest) = row["digest"].as_str()
            && digest != format!("{:x}", Sha256::digest(&document))
        {
            return Err(invalid_bytes());
        }
        Ok(document)
    }
}
