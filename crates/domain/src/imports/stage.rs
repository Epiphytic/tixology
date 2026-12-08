use oxttl::NTriplesParser;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology::rdf::packing::{MAX_PART_BYTES, ManifestV1, pack_v1};

use super::{Import, Policy, conflict, parse_time, rdf::read_graph, validate_binding};
use crate::{
    Failure, Operation,
    authority::{APPEND, READ, WRITE},
    forest::{not_found, tree},
};

const PROTOCOL: &str = "rdf-stage-v1";
const READ_ROUTE: &str = "/imports/rdf-stage/read";
const MAX_PARTS: usize = 64;
const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_STATEMENTS: usize = 8192;
const MAX_LINKS: usize = 2048;
const TTL: i64 = 7 * 24 * 60 * 60;
const MAX_OPEN_PER_OWNER: i64 = 2;
const MAX_OPEN_PER_PROJECT: i64 = 8;
const MAX_RECEIPTS_PER_PROJECT: i64 = 1024;
const STAGE_GC_BATCH: usize = 16;
const ARCHIVE_GRACE: i64 = 30 * 24 * 60 * 60;
const ARCHIVE_GC_BATCH: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    destination: String,
    source: String,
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

fn manifest(text: &str) -> Result<ManifestV1, Failure> {
    let invalid = || Failure::bad_request("invalid staged RDF manifest");
    if !text.len().is_multiple_of(2) {
        return Err(invalid());
    }
    let nibble = |byte| match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(invalid()),
    };
    let bytes = text
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| Ok(nibble(pair[0])? * 16 + nibble(pair[1])?))
        .collect::<Result<Vec<u8>, Failure>>()?;
    let parsed = ManifestV1::decode(&bytes).map_err(|_| invalid())?;
    if parsed.parts().len() > MAX_PARTS
        || transport_bytes(&parsed) > MAX_BYTES
        || parsed
            .parts()
            .iter()
            .map(|part| part.statements as usize)
            .sum::<usize>()
            > MAX_STATEMENTS
    {
        return Err(Failure::new(413, "RDF publication exceeds staged limits"));
    }
    Ok(parsed)
}

fn transport_bytes(manifest: &ManifestV1) -> usize {
    manifest
        .parts()
        .iter()
        .map(|part| part.byte_length as usize)
        .sum()
}

impl Operation<'_> {
    pub(crate) fn rdf_stage_capabilities() -> Value {
        json!({"protocol":PROTOCOL,"max_parts":MAX_PARTS,"max_bytes":MAX_BYTES,
            "max_statements":MAX_STATEMENTS,"max_part_bytes":MAX_PART_BYTES})
    }

    fn stage_scope(&self, destination: &str, source: &str, write: bool) -> Result<(), Failure> {
        validate_binding(destination, source)?;
        let tree = tree(destination);
        let mutation = match tree {
            "spec" => WRITE,
            "history" => APPEND,
            _ => {
                return Err(Failure::bad_request(
                    "staged RDF destination must be in the specification or history tree",
                ));
            }
        };
        if !self.permitted(tree, destination, READ)? {
            return Err(not_found());
        }
        if write && !self.permitted(tree, destination, mutation)? {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    fn import_version(&self, destination: &str, source: &str) -> Result<i64, Failure> {
        self.query(
            "SELECT version FROM import_graphs WHERE destination = ?1 AND source = ?2",
            &[json!(destination), json!(source)],
        )?
        .pop()
        .map_or(Ok(0), |row| {
            row["version"].as_i64().ok_or_else(Failure::internal)
        })
    }

    pub(crate) fn rdf_stage_version(&self) -> Result<Value, Failure> {
        let binding: Binding = self.parse()?;
        self.stage_scope(&binding.destination, &binding.source, true)?;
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
            "SELECT id, intent, destination, source, manifest, expected_version, policy,
              updated_at, expires_at, version, result FROM rdf_stages
              WHERE id = ?1 AND owner = ?2 AND expires_at > ?3",
            &[json!(id), json!(self.req.principal), json!(self.req.now)],
        )?
        .pop()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .transpose()
    }

    fn owned_stage(&self, id: &str) -> Result<Stage, Failure> {
        let stage = self.stage(id)?.ok_or_else(not_found)?;
        self.stage_scope(&stage.destination, &stage.source, true)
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
            "SELECT part FROM rdf_stage_parts WHERE stage_id = ?1",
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

    pub(crate) fn rdf_stage_status(&self, id: &str) -> Result<Value, Failure> {
        self.stage_response(&self.owned_stage(id)?)
    }

    pub(crate) fn begin_rdf_stage(&self) -> Result<Value, Failure> {
        let input: Begin = self.parse()?;
        self.stage_scope(&input.destination, &input.source, true)?;
        if !(0..9_007_199_254_740_991).contains(&input.expected_version) {
            return Err(Failure::bad_request("invalid expected RDF version"));
        }
        if let Some(operation) = input.operation.as_ref() {
            crate::validate_id(operation)?;
        }
        let parsed = manifest(&input.manifest)?;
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
        let id = if let Some(operation) = &input.operation {
            let id = hash(json!([binding, "explicit", operation]));
            if let Some(stage) = self.stage(&id)? {
                if stage.intent != intent {
                    return Err(conflict(
                        &input.source,
                        "RDF operation names different publication content",
                    ));
                }
                if stage.version.unwrap_or(stage.expected_version) != active {
                    return Err(conflict(
                        &input.source,
                        "RDF operation was superseded; use a new operation with the current source version",
                    ));
                }
                return self.stage_response(&stage);
            }
            id
        } else {
            // Recover a lost response using either the original CAS base or the
            // version returned by the CLI's fresh lookup. An older superseded
            // receipt never represents the current import.
            let retry = self
                .query(
                    "SELECT id FROM rdf_stages
                 WHERE owner=?1 AND intent=?2 AND version=?3 AND automatic=1
                 AND expires_at>?4 AND (?5=version OR ?5=expected_version)
                 ORDER BY expires_at DESC,id LIMIT 1",
                    &[
                        json!(self.req.principal),
                        json!(intent),
                        json!(active),
                        json!(self.req.now),
                        json!(input.expected_version),
                    ],
                )?
                .pop();
            if let Some(row) = retry {
                let id = row["id"].as_str().ok_or_else(Failure::internal)?;
                return self.rdf_stage_status(id);
            }
            hash(json!([intent, "automatic", input.expected_version]))
        };
        if active != input.expected_version {
            return Err(conflict(&input.source, "RDF source version changed"));
        }
        if let Some(stage) = self.stage(&id)? {
            return self.stage_response(&stage);
        }

        // A retry can reuse its expired deterministic ID even when there
        // are enough older receipts to fill the regular sweep.
        self.query(
            "DELETE FROM rdf_stages WHERE id=?1 AND expires_at<=?2",
            &[json!(id), json!(self.req.now)],
        )?;
        self.query(
            "DELETE FROM rdf_stages WHERE id IN (
                SELECT id FROM rdf_stages WHERE expires_at<=?1 ORDER BY expires_at LIMIT ?2
            )",
            &[json!(self.req.now), json!(STAGE_GC_BATCH - 1)],
        )?;
        self.query(
            "DELETE FROM rdf_stages WHERE expires_at>?1 AND
                automatic=1 AND version IS NULL AND expected_version<>coalesce((
                    SELECT version FROM import_graphs current
                    WHERE current.destination=rdf_stages.destination AND current.source=rdf_stages.source
                ),0)",
            &[json!(self.req.now)],
        )?;
        self.reap_unpinned_rdf_publications()?;
        let quotas = self
            .query(
                "SELECT count(*) AS receipts,
                count(*) FILTER (WHERE version IS NULL) AS open,
                count(*) FILTER (WHERE version IS NULL AND owner = ?1) AS owned
             FROM rdf_stages WHERE expires_at>?2",
                &[json!(self.req.principal), json!(self.req.now)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        if quotas["open"].as_i64().unwrap_or(MAX_OPEN_PER_PROJECT) >= MAX_OPEN_PER_PROJECT
            || quotas["owned"].as_i64().unwrap_or(MAX_OPEN_PER_OWNER) >= MAX_OPEN_PER_OWNER
            || quotas["receipts"]
                .as_i64()
                .unwrap_or(MAX_RECEIPTS_PER_PROJECT)
                >= MAX_RECEIPTS_PER_PROJECT
        {
            return Err(Failure::new(429, "RDF staging quota exhausted"));
        }
        let expires = self
            .req
            .now
            .checked_add(TTL)
            .ok_or_else(Failure::internal)?;
        self.query(
            "INSERT INTO rdf_stages (id,owner,intent,automatic,destination,source,expected_version,manifest,policy,updated_at,bytes,expires_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            &[json!(id),json!(self.req.principal),
                json!(intent),
                json!(u8::from(automatic)),json!(input.destination),json!(input.source),
              json!(input.expected_version),json!(input.manifest),json!(serde_json::to_string(&policy)
                  .map_err(|_|Failure::internal())?),json!(updated_at),json!(transport_bytes(&parsed)),json!(expires)],
        )?;
        self.rdf_stage_status(&id)
    }

    pub(crate) fn put_rdf_stage_part(&self, id: &str, part: &str) -> Result<Value, Failure> {
        let stage = self.owned_stage(id)?;
        let parsed = manifest(&stage.manifest)?;
        let index = part
            .parse::<usize>()
            .ok()
            .filter(|index| index.to_string() == part)
            .filter(|index| *index < parsed.parts().len())
            .ok_or_else(|| Failure::bad_request("invalid RDF part index"))?;
        let descriptor = &parsed.parts()[index];
        let digest: [u8; 32] = Sha256::digest(&self.req.body).into();
        if self.req.body.len() != descriptor.byte_length as usize || digest != descriptor.digest {
            return Err(conflict(&stage.source, "RDF part does not match manifest"));
        }
        let content = std::str::from_utf8(&self.req.body)
            .map_err(|_| Failure::bad_request("RDF part is not UTF-8"))?;
        if stage.version.is_none() {
            let count_mismatch =
                || Failure::bad_request("RDF part statement count does not match manifest");
            let declared = descriptor.statements as usize;
            let mut count = 0;
            for statement in NTriplesParser::new().for_slice(content.as_bytes()) {
                statement.map_err(|_| Failure::bad_request("invalid staged N-Triples part"))?;
                count += 1;
                if count > declared {
                    return Err(count_mismatch());
                }
            }
            if count != declared {
                return Err(count_mismatch());
            }
            self.query(
                "INSERT INTO rdf_stage_parts(stage_id,part,turtle) VALUES(?1,?2,?3)
                ON CONFLICT(stage_id,part) DO NOTHING",
                &[json!(id), json!(index), json!(content)],
            )?;
        }
        self.stage_response(&stage)
    }

    pub(crate) fn commit_rdf_stage(&self, id: &str) -> Result<Value, Failure> {
        self.parse_empty()?;
        let stage = self.owned_stage(id)?;
        let active = self.import_version(&stage.destination, &stage.source)?;
        if let Some(version) = stage.version {
            if version != active {
                return Err(conflict(
                    &stage.source,
                    "RDF publication receipt is no longer active",
                ));
            }
            return self.stage_response(&stage);
        }
        if active != stage.expected_version {
            return Err(conflict(&stage.source, "RDF source version changed"));
        }

        let expected = manifest(&stage.manifest)?;
        let uploads = self.query(
            "SELECT turtle FROM rdf_stage_parts WHERE stage_id = ?1 ORDER BY part",
            &[json!(id)],
        )?;
        if uploads.len() != expected.parts().len() {
            return Err(conflict(&stage.source, "RDF publication has missing parts"));
        }
        let mut document = String::with_capacity(transport_bytes(&expected));
        for part in uploads {
            document.push_str(part["turtle"].as_str().ok_or_else(Failure::internal)?);
        }
        let verified = pack_v1(&document, expected.base(), |_| Ok(()))
            .map_err(|_| Failure::bad_request("invalid staged RDF transport document"))?;
        if verified != expected {
            return Err(Failure::bad_request(
                "noncanonical staged RDF transport document",
            ));
        }
        let graph = read_graph(&document)?;
        let result = self.apply_import_graph(
            Import {
                destination: stage.destination.clone(),
                source: stage.source.clone(),
                content: String::new(),
                policy: serde_json::from_str(&stage.policy).map_err(|_| Failure::internal())?,
                updated_at: stage.updated_at,
            },
            &graph,
            true,
        )?;
        let version = self.import_version(&stage.destination, &stage.source)?;
        if version != stage.expected_version {
            self.archive_rdf_publication(&stage, id, version, &expected, &document)?;
        }
        self.query(
            "UPDATE rdf_stages SET version=?2,result=?3 WHERE id=?1",
            &[json!(id), json!(version), json!(result.to_string())],
        )?;
        self.query(
            "DELETE FROM rdf_stage_parts WHERE stage_id=?1",
            &[json!(id)],
        )?;
        self.rdf_stage_status(id)
    }

    fn archive_rdf_publication(
        &self,
        stage: &Stage,
        id: &str,
        version: i64,
        manifest: &ManifestV1,
        document: &str,
    ) -> Result<(), Failure> {
        let bytes = transport_bytes(manifest);
        let links = self.rdf_spec_links(document)?;
        if links.len() > MAX_LINKS {
            return Err(Failure::new(
                413,
                "RDF publication has too many local specification links",
            ));
        }
        self.query(
            "INSERT INTO rdf_publications(destination,source,version,bytes,parts,links,published_at)
            VALUES(?1,?2,?3,?4,?5,?6,?7)",
            &[
                json!(stage.destination),
                json!(stage.source),
                json!(version),
                json!(bytes),
                json!(manifest.parts().len()),
                json!(json!(links).to_string()),
                json!(self.req.now),
            ],
        )?;
        self.query(
            "INSERT INTO rdf_publication_parts(destination,source,version,part,turtle)
          SELECT ?2,?3,?4,part,turtle FROM rdf_stage_parts WHERE stage_id=?1",
            &[
                json!(id),
                json!(stage.destination),
                json!(stage.source),
                json!(version),
            ],
        )?;
        Ok(())
    }

    fn reap_unpinned_rdf_publications(&self) -> Result<(), Failure> {
        let cutoff = self.req.now.saturating_sub(ARCHIVE_GRACE);
        self.query(
            "DELETE FROM rdf_publications WHERE (destination,source,version) IN (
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
                ORDER BY archived.superseded_at,archived.destination,archived.source,archived.version LIMIT ?2
            )",
            &[json!(cutoff),json!(ARCHIVE_GC_BATCH)],
        )?;
        Ok(())
    }

    pub(crate) fn abort_rdf_stage(&self, id: &str) -> Result<Value, Failure> {
        self.parse_empty()?;
        let stage = self.owned_stage(id)?;
        if stage.version.is_some() {
            return Err(conflict(
                &stage.source,
                "committed RDF staging cannot be cancelled",
            ));
        }
        self.query("DELETE FROM rdf_stages WHERE id=?1", &[json!(id)])?;
        Ok(json!({"id":id,"state":"aborted"}))
    }

    pub(crate) fn read_rdf_publication_part(&self) -> Result<Value, Failure> {
        let read: PartRead = self.parse()?;
        self.stage_scope(&read.destination, &read.source, false)?;
        if !(1..=9_007_199_254_740_991).contains(&read.version) || read.part >= MAX_PARTS {
            return Err(Failure::bad_request("invalid published RDF part selector"));
        }
        let row=self.query(
            "SELECT data.turtle, publication.parts
             FROM rdf_publication_parts data JOIN rdf_publications publication USING(destination,source,version)
             WHERE destination=?1 AND source=?2 AND version=?3 AND part=?4",
            &[json!(read.destination),json!(read.source),json!(read.version),json!(read.part)],
        )?.pop().ok_or_else(not_found)?;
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
