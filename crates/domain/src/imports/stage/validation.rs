use std::collections::{BTreeSet, HashMap};
use std::fmt::Write;

use oxttl::NTriplesParser;
use tixology::rdf::{encode_v1_statement, packing::MAX_PART_STATEMENTS};

use super::*;
use crate::imports::rdf::{
    MAX_BLANK_NODES, MAX_LOCAL_REFERENCES, blank_nodes, equivalent_blank_components, iris,
    rdf_limit, read_graph,
};

const MATCH_STEPS: usize = 1024;

#[derive(Clone, Copy, Deserialize, Serialize)]
enum Phase {
    Reset,
    Incoming,
    Current,
    Compare,
    CompareBlank,
    Clean,
    Ready,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Validation {
    generation: i64,
    deadline: i64,
    evidence: String,
    phase: Phase,
    cursor: usize,
    offset: usize,
    compared_key: i64,
    next_blank: usize,
    old_labels: BTreeSet<String>,
    references: [BTreeSet<String>; 2],
    blank_statements: [BTreeSet<String>; 2],
    blank_bytes: usize,
    previous_part_bytes: usize,
    pub(super) links: BTreeSet<(String, String)>,
    pub(super) same: bool,
}

#[derive(Deserialize)]
pub(super) struct Head {
    pub(super) updated_at: Option<i64>,
    staged: i64,
    parts: Option<usize>,
}

impl Operation<'_> {
    pub(super) fn validation_head(&self, stage: &Stage) -> Result<Option<Head>, Failure> {
        self.query(
            "SELECT head.updated_at, head.staged, publication.parts
             FROM import_graphs head LEFT JOIN rdf_publications publication
               ON publication.destination=head.destination AND publication.source=head.source
               AND publication.version=head.version
             WHERE head.destination=?1 AND head.source=?2",
            &[json!(stage.destination), json!(stage.source)],
        )?
        .pop()
        .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
        .transpose()
    }

    fn validation_generation(&self) -> Result<i64, Failure> {
        self.query(
            "SELECT generation FROM rdf_validation_generation WHERE id=1",
            &[],
        )?
        .pop()
        .and_then(|row| row["generation"].as_i64())
        .ok_or_else(Failure::internal)
    }

    fn validation_evidence(&self) -> Result<String, Failure> {
        let bytes = serde_json::to_vec(&self.evidence).map_err(|_| Failure::internal())?;
        Ok(format!("{:x}", Sha256::digest(bytes)))
    }

    fn load_validation(&self, stage: &Stage) -> Result<Option<Validation>, Failure> {
        let Some(row) = self
            .query(
                "SELECT progress FROM rdf_stage_validation WHERE stage_id=?1",
                &[json!(stage.id)],
            )?
            .pop()
        else {
            return Ok(None);
        };
        let progress: Validation =
            serde_json::from_str(row["progress"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        if progress.generation != self.validation_generation()?
            || self.req.now >= progress.deadline
            || progress.evidence != self.validation_evidence()?
        {
            return Ok(None);
        }
        Ok(Some(progress))
    }

    pub(super) fn require_rdf_validation(&self, stage: &Stage) -> Result<Validation, Failure> {
        self.load_validation(stage)?
            .filter(|progress| matches!(progress.phase, Phase::Ready))
            .ok_or_else(|| conflict(&stage.source, "RDF validation required; advance the upload"))
    }

    pub(super) fn validate_rdf_stage(
        &self,
        stage: &Stage,
        expected: &ManifestV1,
    ) -> Result<bool, Failure> {
        let head = self.validation_head(stage)?;
        let mut progress = match self.load_validation(stage)? {
            Some(progress) => progress,
            None => Validation {
                generation: self.validation_generation()?,
                deadline: self.req.valid_until.saturating_add(1),
                evidence: self.validation_evidence()?,
                phase: Phase::Reset,
                cursor: 0,
                offset: 0,
                compared_key: 0,
                next_blank: 0,
                old_labels: BTreeSet::new(),
                references: Default::default(),
                blank_statements: Default::default(),
                blank_bytes: 0,
                previous_part_bytes: 0,
                links: BTreeSet::new(),
                same: head.is_some(),
            },
        };
        if matches!(progress.phase, Phase::Ready) {
            return Ok(true);
        }
        let tree = tree(&stage.destination);
        let action = if tree == "history" { APPEND } else { WRITE };
        for permission in [READ, action] {
            if !self.check_rdf_validation_permission(
                tree,
                &stage.destination,
                permission,
                false,
                &mut progress.deadline,
            )? {
                return Err(not_found());
            }
        }

        match progress.phase {
            Phase::Reset => {
                if !self.cleanup_validation_slice(stage)? {
                    progress.phase = Phase::Incoming;
                }
            }
            Phase::Incoming => {
                if progress.cursor == expected.parts().len() {
                    progress.phase = if head.is_some() {
                        Phase::Current
                    } else {
                        Phase::Ready
                    };
                    progress.cursor = 0;
                } else {
                    let content = self.validation_incoming_part(stage, progress.cursor)?;
                    let descriptor = &expected.parts()[progress.cursor];
                    self.validate_rdf_slice(stage, &mut progress, 0, &content, head.is_some())?;
                    progress.previous_part_bytes =
                        if descriptor.statements as usize == MAX_PART_STATEMENTS {
                            MAX_PART_BYTES
                        } else {
                            content.len()
                        };
                    progress.cursor += 1;
                }
            }
            Phase::Current => {
                let head = head.as_ref().ok_or_else(Failure::internal)?;
                if let Some(content) = self.validation_current_slice(stage, head, &mut progress)? {
                    self.validate_rdf_slice(stage, &mut progress, 1, &content, true)?;
                    progress.cursor += 1;
                } else {
                    progress.phase = Phase::Compare;
                }
            }
            Phase::Compare => {
                let left = self.validation_named_page(stage, progress.compared_key, false)?;
                let right = self.validation_named_page(stage, progress.compared_key, true)?;
                if left != right {
                    progress.same = false;
                    progress.phase = Phase::Clean;
                } else if left.len() < MAX_PART_STATEMENTS / 2 {
                    progress.phase = Phase::CompareBlank;
                } else {
                    progress.compared_key = *left.last().ok_or_else(Failure::internal)?;
                }
            }
            Phase::CompareBlank => {
                let [left, right] = &progress.blank_statements;
                progress.same = equivalent_blank_components(
                    &read_graph(&left.iter().cloned().collect::<String>())?,
                    &read_graph(&right.iter().cloned().collect::<String>())?,
                    MATCH_STEPS,
                )?;
                progress.phase = Phase::Clean;
            }
            Phase::Clean => {
                if !self.cleanup_validation_slice(stage)? {
                    progress.phase = Phase::Ready;
                }
            }
            Phase::Ready => unreachable!(),
        }
        self.query(
            "INSERT INTO rdf_stage_validation(stage_id,progress) VALUES(?1,?2)
             ON CONFLICT(stage_id) DO UPDATE SET progress=excluded.progress",
            &[
                json!(stage.id),
                json!(serde_json::to_string(&progress).map_err(|_| Failure::internal())?),
            ],
        )?;
        Ok(matches!(progress.phase, Phase::Ready))
    }

    fn cleanup_validation_slice(&self, stage: &Stage) -> Result<bool, Failure> {
        Ok(!self
            .query(
                "DELETE FROM rdf_validation_named WHERE stage_id=?1 AND slice=(
                 SELECT slice FROM rdf_validation_named
                 WHERE stage_id=?1 ORDER BY slice LIMIT 1
             ) RETURNING 1 AS removed",
                &[json!(stage.id)],
            )?
            .is_empty())
    }

    fn validation_incoming_part(&self, stage: &Stage, part: usize) -> Result<String, Failure> {
        self.query(
            "SELECT coalesce(
                 (SELECT content.turtle FROM rdf_index_revisions revision
                  JOIN rdf_index_parts part ON part.revision=revision.id
                  JOIN rdf_part_content content USING(digest)
                  WHERE revision.stage_id=?1 AND part.part=?2),
                 (SELECT turtle FROM rdf_stage_parts WHERE stage_id=?1 AND part=?2)
             ) AS turtle",
            &[json!(stage.id), json!(part)],
        )?
        .pop()
        .and_then(|row| row["turtle"].as_str().map(str::to_owned))
        .ok_or_else(Failure::internal)
    }

    fn validation_current_slice(
        &self,
        stage: &Stage,
        head: &Head,
        progress: &mut Validation,
    ) -> Result<Option<String>, Failure> {
        let binding = [
            json!(stage.destination),
            json!(stage.source),
            json!(stage.expected_version),
        ];
        if head.staged != 0 {
            if progress.cursor == head.parts.ok_or_else(Failure::internal)? {
                return Ok(None);
            }
            let [destination, source, version] = binding;
            let row = self
                .query(
                    "SELECT coalesce(
                     (SELECT content.turtle FROM rdf_index_revisions revision
                      JOIN rdf_index_parts part ON part.revision=revision.id
                      JOIN rdf_part_content content USING(digest)
                      WHERE revision.destination=?1 AND revision.source=?2 AND revision.version=?3
                        AND revision.transport_ready=1 AND part.part=?4),
                     (SELECT turtle FROM rdf_publication_parts
                      WHERE destination=?1 AND source=?2 AND version=?3 AND part=?4)
                 ) AS turtle",
                    &[destination, source, version, json!(progress.cursor)],
                )?
                .pop()
                .ok_or_else(Failure::internal)?;
            return row["turtle"]
                .as_str()
                .map(|text| Some(text.to_owned()))
                .ok_or_else(Failure::internal);
        }

        let [destination, source, version] = binding;
        // The byte slice can end inside a character. The next slice starts
        // after the last complete statement and its newline.
        let row = self
            .query(
                "SELECT lower(hex(substr(CAST(document AS BLOB),?4,?5))) AS raw
             FROM import_graphs WHERE destination=?1 AND source=?2 AND version=?3",
                &[
                    destination,
                    source,
                    version,
                    json!(progress.offset + 1),
                    json!(MAX_PART_BYTES),
                ],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let text = row["raw"].as_str().ok_or_else(Failure::internal)?;
        let raw = text
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                std::str::from_utf8(pair)
                    .ok()
                    .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                    .ok_or_else(Failure::internal)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if raw.is_empty() {
            return Ok(None);
        }
        let end = raw
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'\n')
            .take(MAX_PART_STATEMENTS)
            .last()
            .map(|(index, _)| index + 1)
            .ok_or_else(rdf_limit)?;
        progress.offset += end;
        String::from_utf8(raw[..end].to_vec())
            .map(Some)
            .map_err(|_| Failure::internal())
    }

    fn validate_rdf_slice(
        &self,
        stage: &Stage,
        progress: &mut Validation,
        side: usize,
        content: &str,
        compare: bool,
    ) -> Result<(), Failure> {
        let mut named = Vec::new();
        let mut paths = HashMap::new();
        let mut subjects = BTreeSet::new();
        let prefix = format!("urn:tixology:node:{}:", self.project);
        let mut lines = content.split_inclusive('\n');
        for (index, triple) in NTriplesParser::new()
            .for_slice(content.as_bytes())
            .enumerate()
        {
            if index >= MAX_PART_STATEMENTS {
                return Err(rdf_limit());
            }
            let triple = triple.map_err(|_| invalid_transport())?;
            if side == 0 {
                let line = lines.next().ok_or_else(invalid_transport)?;
                let canonical = encode_v1_statement(&triple, |output, node| {
                    let number = node
                        .as_str()
                        .strip_prefix('b')
                        .and_then(|text| text.parse::<usize>().ok())
                        .filter(|number| {
                            *number <= progress.next_blank && *number < MAX_BLANK_NODES
                        })
                        .ok_or_else(invalid_transport)?;
                    if number == progress.next_blank {
                        progress.next_blank += 1;
                    }
                    write!(output, "_:b{number}").unwrap();
                    Ok::<_, Failure>(())
                })?;
                if canonical != line
                    || (index == 0
                        && progress.cursor != 0
                        && progress.previous_part_bytes + line.len() <= MAX_PART_BYTES)
                {
                    return Err(invalid_transport());
                }
            }
            for (iri, subject) in iris(triple.as_ref()) {
                if !iri.starts_with("urn:tixology:node:") {
                    continue;
                }
                let id = iri
                    .strip_prefix(&prefix)
                    .ok_or_else(|| Failure::bad_request("foreign project node IRI"))?;
                crate::validate_id(id)?;
                if !paths.contains_key(id) {
                    if !progress.references[side].contains(id)
                        && progress.references[side].len() == MAX_LOCAL_REFERENCES
                    {
                        return Err(rdf_limit());
                    }
                    progress.references[side].insert(id.to_owned());
                    let node = self.load_node(id)?;
                    if !self.check_rdf_validation_permission(
                        tree(&node.path),
                        &node.path,
                        READ,
                        false,
                        &mut progress.deadline,
                    )? {
                        return Err(not_found());
                    }
                    paths.insert(id.to_owned(), node.path);
                }
                if subject {
                    let path = &paths[id];
                    if !path.starts_with(&stage.destination) {
                        return Err(Failure::forbidden());
                    }
                    subjects.insert(path.clone());
                }
            }
            if side == 0
                && triple.predicate.as_str() == "urn:tixology:relation:references"
                && let (oxrdf::NamedOrBlankNode::NamedNode(subject), oxrdf::Term::NamedNode(object)) =
                    (&triple.subject, &triple.object)
                && let (Some(subject), Some(object)) = (
                    subject.as_str().strip_prefix(&prefix),
                    object.as_str().strip_prefix(&prefix),
                )
            {
                progress
                    .links
                    .insert((subject.to_owned(), object.to_owned()));
                if progress.links.len() > MAX_LINKS {
                    return Err(Failure::new(
                        413,
                        "RDF publication has too many local specification links",
                    ));
                }
            }
            let mut blanks = blank_nodes(triple.as_ref()).peekable();
            if blanks.peek().is_some() {
                if side == 1 {
                    progress
                        .old_labels
                        .extend(blanks.map(|label| label.as_str().to_owned()));
                    if progress.old_labels.len() > MAX_BLANK_NODES {
                        return Err(rdf_limit());
                    }
                }
                if compare {
                    let statement = format!("{triple} .\n");
                    let bytes = statement.len();
                    if progress.blank_statements[side].insert(statement) {
                        progress.blank_bytes += bytes;
                    }
                    let rows = progress
                        .blank_statements
                        .iter()
                        .map(BTreeSet::len)
                        .sum::<usize>();
                    if rows > MAX_PART_STATEMENTS || progress.blank_bytes > MAX_PART_BYTES {
                        return Err(rdf_limit());
                    }
                }
            } else if compare {
                named.push(triple.to_string());
            }
        }
        if side == 0 && lines.next().is_some() {
            return Err(invalid_transport());
        }
        for path in subjects {
            let tree = tree(&path);
            let action = if tree == "history" { APPEND } else { WRITE };
            if !self.check_rdf_validation_permission(
                tree,
                &path,
                action,
                false,
                &mut progress.deadline,
            )? {
                return Err(Failure::forbidden());
            }
        }
        if !named.is_empty() {
            self.query(
                "INSERT INTO rdf_validation_named(stage_id,statement,slice,sides)
                 SELECT ?1,value,?2,?3 FROM json_each(?4) WHERE true
                 ON CONFLICT(stage_id,statement) DO UPDATE SET sides=sides|excluded.sides
                 WHERE (sides & excluded.sides)=0",
                &[
                    json!(stage.id),
                    json!((progress.cursor * 2) + side),
                    json!(1 << side),
                    json!(json!(named).to_string()),
                ],
            )?;
        }
        Ok(())
    }

    fn validation_named_page(
        &self,
        stage: &Stage,
        after: i64,
        current: bool,
    ) -> Result<Vec<i64>, Failure> {
        let side = if current { 2 } else { 1 };
        self.query(
            &format!(
                "SELECT key FROM rdf_validation_named
                 WHERE stage_id=?1 AND key>?2 AND (sides & {side})={side}
                 ORDER BY key LIMIT ?3"
            ),
            &[
                json!(stage.id),
                json!(after),
                json!(MAX_PART_STATEMENTS / 2),
            ],
        )?
        .into_iter()
        .map(|row| row["key"].as_i64().ok_or_else(Failure::internal))
        .collect()
    }
}

fn invalid_transport() -> Failure {
    Failure::bad_request("noncanonical staged RDF transport document")
}
