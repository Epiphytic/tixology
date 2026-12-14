use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;

use oxttl::NTriplesParser;
use tixology::rdf::{encode_v1_statement, packing::MAX_PART_STATEMENTS};

use super::*;
use crate::imports::rdf::{
    MAX_BLANK_NODES, MAX_LOCAL_REFERENCES, blank_nodes, check_external_reference_owner, iris,
    rdf_limit,
};

mod blank;
mod schema;
use blank::BlankProgress;

#[derive(Clone, Copy, Deserialize, Serialize)]
enum Phase {
    Reset,
    Incoming,
    Current,
    Compare,
    CompareExactBlank,
    IndexBlank,
    CompareBlank,
    Clean,
    Promote,
    Archive,
    Ready,
}

#[derive(Deserialize, Serialize)]
pub(super) struct Validation {
    generation: i64,
    deadline: i64,
    evidence: String,
    phase: Phase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    schema: Option<schema::Scan>,
    cursor: usize,
    offset: usize,
    #[serde(default)]
    legacy_scan: Option<usize>,
    #[serde(default, skip_serializing)]
    legacy_statement: String,
    compared_key: i64,
    next_blank: usize,
    pub(super) references: [BTreeSet<String>; 2],
    #[serde(default)]
    checksummed_transport: bool,
    #[serde(default)]
    blank: BlankProgress,
    previous_part_bytes: usize,
    pub(super) links: BTreeSet<(String, String)>,
    pub(super) same: bool,
    #[serde(default)]
    prepared: bool,
    #[serde(default)]
    pub(super) index: Option<String>,
    #[serde(default)]
    pub(super) archive: bool,
    #[serde(default)]
    adjacency_proof: bool,
    #[serde(default)]
    pub(super) proposal_references: BTreeMap<String, String>,
    #[serde(default)]
    pub(super) proposal_subjects: BTreeSet<String>,
}

#[derive(Deserialize)]
pub(super) struct Head {
    pub(super) updated_at: Option<i64>,
    staged: i64,
    parts: Option<usize>,
}

fn decode_rdf_window(row: &Value) -> Result<Vec<u8>, Failure> {
    let text = row["raw"].as_str().ok_or_else(Failure::internal)?;
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|digits| u8::from_str_radix(digits, 16).ok())
                .ok_or_else(Failure::internal)
        })
        .collect()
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
        // Restart any saved scan that predates the ownership check.
        let bytes = serde_json::to_vec(&(
            "external-reference-ownership-v1",
            self.mechanism,
            self.evidence,
        ))
        .map_err(|_| Failure::internal())?;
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
        let mut progress: Validation =
            serde_json::from_str(row["progress"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        if !progress.checksummed_transport
            || progress.generation != self.validation_generation()?
            || self.req.now >= progress.deadline
            || progress.evidence != self.validation_evidence()?
            || (matches!(progress.phase, Phase::Ready) && !progress.prepared)
            || (!progress.adjacency_proof
                && (progress.archive || matches!(progress.phase, Phase::Archive))
                && self.has_rdf_adjacency()?)
        {
            return Ok(None);
        }
        // Earlier schema 55 code stored the consumed prefix in progress.
        if !progress.legacy_statement.is_empty() {
            progress.legacy_scan = Some(progress.offset);
            progress.offset = progress
                .offset
                .checked_sub(progress.legacy_statement.len())
                .ok_or_else(Failure::internal)?;
            progress.legacy_statement.clear();
        }
        Ok(Some(progress))
    }

    pub(super) fn require_rdf_validation(&self, stage: &Stage) -> Result<Validation, Failure> {
        self.load_validation(stage)?
            .filter(|progress| matches!(progress.phase, Phase::Ready))
            .ok_or_else(|| {
                conflict(
                    &stage.source,
                    "RDF validation required; advance the upload with a current tix CLI",
                )
            })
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
                deadline: i64::MAX,
                evidence: self.validation_evidence()?,
                phase: Phase::Reset,
                schema: None,
                cursor: 0,
                offset: 0,
                legacy_scan: None,
                legacy_statement: String::new(),
                compared_key: 0,
                next_blank: 0,
                references: Default::default(),
                checksummed_transport: true,
                blank: BlankProgress::default(),
                previous_part_bytes: 0,
                links: BTreeSet::new(),
                same: head.is_some(),
                prepared: false,
                index: None,
                archive: false,
                adjacency_proof: self.has_rdf_adjacency()?,
                proposal_references: BTreeMap::new(),
                proposal_subjects: BTreeSet::new(),
            },
        };
        let prior = matches!(progress.phase, Phase::Ready).then(|| progress.schema.clone());
        if let Some(expiry) = self.credential_expires_at {
            progress.deadline = progress.deadline.min(expiry);
        }
        let tree = tree(&stage.destination);
        let action = stage.mutation();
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
                if !self.cleanup_validation_batch(stage)? {
                    progress.phase = Phase::Incoming;
                }
            }
            Phase::Incoming => {
                if progress.cursor == expected.parts().len() {
                    if head.is_some() {
                        progress.phase = Phase::Current;
                    } else {
                        self.prepare_rdf_payload(stage, &mut progress)?;
                    }
                    progress.cursor = 0;
                } else {
                    let content = self.validation_incoming_part(stage, progress.cursor)?;
                    let descriptor = &expected.parts()[progress.cursor];
                    verify_rdf_transport_part(&stage.source, content.as_bytes(), descriptor)?;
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
                } else if progress.legacy_scan.is_none() {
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
                    progress.phase = Phase::CompareExactBlank;
                } else {
                    progress.compared_key = *left.last().ok_or_else(Failure::internal)?;
                }
            }
            Phase::CompareExactBlank | Phase::IndexBlank | Phase::CompareBlank
                if progress.blank.different_row_counts() =>
            {
                progress.same = false;
                progress.blank = BlankProgress::default();
                progress.phase = Phase::Clean;
            }
            Phase::CompareExactBlank => {
                match self.compare_exact_blank_slice(stage, &mut progress.blank)? {
                    None => {}
                    Some(true) => {
                        progress.blank = BlankProgress::default();
                        progress.phase = Phase::Clean;
                    }
                    Some(false) => progress.phase = Phase::IndexBlank,
                }
            }
            // A pending comparison from an older build has no interned index.
            Phase::CompareBlank if !progress.blank.comparison_started() => {
                progress.phase = Phase::IndexBlank;
            }
            Phase::IndexBlank => {
                progress.phase = if self.index_blank_components(stage, &mut progress.blank)? {
                    Phase::CompareBlank
                } else {
                    Phase::IndexBlank
                };
            }
            Phase::CompareBlank => {
                if let Some(same) = self.compare_blank_components(stage, &mut progress.blank)? {
                    progress.same = same;
                    progress.blank = BlankProgress::default();
                    progress.phase = Phase::Clean;
                }
            }
            Phase::Clean => {
                if !self.cleanup_validation_batch(stage)? {
                    self.prepare_rdf_payload(stage, &mut progress)?;
                }
            }
            Phase::Promote => self.promote_legacy_rdf_part(stage, expected, &mut progress)?,
            Phase::Archive => {
                if progress.cursor == expected.parts().len() {
                    progress.archive = true;
                    progress.prepared = true;
                    progress.phase = Phase::Ready;
                } else {
                    self.archive_rdf_part(
                        stage,
                        progress.cursor,
                        &expected.parts()[progress.cursor],
                    )?;
                    progress.cursor += 1;
                }
            }
            Phase::Ready => (),
        }
        let done = matches!(progress.phase, Phase::Ready)
            && self.check_publication_schema(stage, &mut progress, head.as_ref(), false)?;
        if done && prior.as_ref() == Some(&progress.schema) {
            return Ok(true);
        }
        self.query(
            "INSERT INTO rdf_stage_validation(stage_id,progress) VALUES(?1,?2)
             ON CONFLICT(stage_id) DO UPDATE SET progress=excluded.progress",
            &[
                json!(stage.id),
                json!(serde_json::to_string(&progress).map_err(|_| Failure::internal())?),
            ],
        )?;
        Ok(done)
    }

    fn prepare_rdf_payload(&self, stage: &Stage, progress: &mut Validation) -> Result<(), Failure> {
        progress.cursor = 0;
        if !progress.same {
            let work = self.query(
                "SELECT EXISTS(SELECT 1 FROM rdf_transfer_payload_parts WHERE stage_id=?1) AS archived,
                        EXISTS(SELECT 1 FROM rdf_stage_parts WHERE stage_id=?1) AS legacy",
                &[json!(stage.id)],
            )?.pop().ok_or_else(Failure::internal)?;
            if work["archived"] == 1 {
                if stage.mode == Mode::Proposal {
                    return Err(Failure::new(429, "RDF proposal requires index capacity"));
                }
                progress.phase = Phase::Archive;
                return Ok(());
            }
            if work["legacy"] == 1 {
                progress.phase = Phase::Promote;
                return Ok(());
            }
            progress.index = self.find_stage_index(&stage.id)?;
        }
        progress.prepared = true;
        progress.phase = Phase::Ready;
        Ok(())
    }

    fn promote_legacy_rdf_part(
        &self,
        stage: &Stage,
        expected: &ManifestV1,
        progress: &mut Validation,
    ) -> Result<(), Failure> {
        let Some(row) = self
            .query(
                "SELECT part,turtle FROM rdf_stage_parts WHERE stage_id=?1 ORDER BY part LIMIT 1",
                &[json!(stage.id)],
            )?
            .pop()
        else {
            progress.index = self.find_stage_index(&stage.id)?;
            progress.prepared = true;
            progress.phase = Phase::Ready;
            return Ok(());
        };
        let part = row["part"].as_u64().ok_or_else(Failure::internal)? as usize;
        let turtle = row["turtle"].as_str().ok_or_else(Failure::internal)?;
        let descriptor = expected.parts().get(part).ok_or_else(Failure::internal)?;
        verify_rdf_transport_part(&stage.source, turtle.as_bytes(), descriptor)?;
        let statements = descriptor.statements as usize;
        let index = self.find_stage_index(&stage.id)?;
        if !self.rdf_index_has_capacity(
            IndexBudget::Normal,
            index.is_none(),
            turtle.len(),
            statements,
        )? {
            if stage.mode == Mode::Proposal {
                return Err(Failure::new(429, "RDF proposal requires index capacity"));
            }
            progress.phase = Phase::Archive;
            return Ok(());
        }
        let index = match index {
            Some(index) => index,
            None => self.create_stage_index(stage)?,
        };
        let triples = parse_rdf_part(turtle, statements)?;
        self.store_rdf_index_part(&index, part, turtle, &triples)?;
        self.delete_legacy_rdf_part(stage, part)
    }

    fn archive_rdf_part(
        &self,
        stage: &Stage,
        part: usize,
        descriptor: &PartV1,
    ) -> Result<(), Failure> {
        let turtle = self.validation_incoming_part(stage, part)?;
        verify_rdf_transport_part(&stage.source, turtle.as_bytes(), descriptor)?;
        if self.has_rdf_adjacency()? {
            let triples = parse_rdf_part(&turtle, descriptor.statements as usize)?;
            self.prove_archived_rdf_adjacency(&stage.id, part, &triples)?;
        }
        self.query(
            "INSERT INTO rdf_transfer_payload_parts(stage_id,part,turtle) VALUES(?1,?2,?3)
             ON CONFLICT(stage_id,part) DO NOTHING",
            &[json!(stage.id), json!(part), json!(turtle)],
        )?;
        let archived = self.query(
            "SELECT 1 FROM rdf_transfer_payload_parts WHERE stage_id=?1 AND part=?2 AND turtle=?3",
            &[json!(stage.id), json!(part), json!(turtle)],
        )?;
        if archived.is_empty() {
            return Err(conflict(
                &stage.source,
                "stored RDF part does not match manifest",
            ));
        }
        self.delete_legacy_rdf_part(stage, part)
    }

    fn delete_legacy_rdf_part(&self, stage: &Stage, part: usize) -> Result<(), Failure> {
        self.query(
            "DELETE FROM rdf_stage_parts WHERE stage_id=?1 AND part=?2",
            &[json!(stage.id), json!(part)],
        )?;
        Ok(())
    }

    // Neither Reset nor Clean uses the work rows again. Delete by key so a
    // batch can span slices without making the number of deletions unbounded.
    fn cleanup_validation_batch(&self, stage: &Stage) -> Result<bool, Failure> {
        let args = [json!(stage.id), json!(MAX_PART_STATEMENTS / 2)];
        self.query(
            "DELETE FROM rdf_validation_named WHERE key IN (
                 SELECT key FROM rdf_validation_named
                  WHERE stage_id=?1 ORDER BY slice,key LIMIT ?2
             )",
            &args,
        )?;
        self.query(
            "DELETE FROM rdf_validation_blank WHERE (stage_id,side,node,statement) IN (
                 SELECT stage_id,side,node,statement FROM rdf_validation_blank
                  WHERE stage_id=?1 ORDER BY side,node,statement LIMIT ?2
             )",
            &args,
        )?;
        let row = self
            .query(
                "SELECT (EXISTS(SELECT 1 FROM rdf_validation_named WHERE stage_id=?1)
                      OR EXISTS(SELECT 1 FROM rdf_validation_blank WHERE stage_id=?1)) AS pending",
                &[json!(stage.id)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        Ok(row["pending"] == 1)
    }

    fn validation_incoming_part(&self, stage: &Stage, part: usize) -> Result<String, Failure> {
        self.query(
            "SELECT coalesce(
                 (SELECT content.turtle FROM rdf_index_revisions revision
                  JOIN rdf_index_parts part ON part.revision=revision.id
                  JOIN rdf_part_content content USING(digest)
                  WHERE revision.stage_id=?1 AND part.part=?2),
                 (SELECT turtle FROM rdf_stage_parts WHERE stage_id=?1 AND part=?2),
                 (SELECT turtle FROM rdf_transfer_payload_parts WHERE stage_id=?1 AND part=?2)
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
                      WHERE destination=?1 AND source=?2 AND version=?3 AND part=?4),
                     (SELECT prepared.turtle FROM rdf_publications publication
                      JOIN rdf_transfer_payload_parts prepared ON prepared.stage_id=publication.payload_stage
                      WHERE publication.destination=?1 AND publication.source=?2
                        AND publication.version=?3 AND prepared.part=?4)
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

        let start = progress.legacy_scan.unwrap_or(progress.offset);
        let raw = self.legacy_document_window(&binding, start, MAX_PART_BYTES)?;
        if raw.is_empty() {
            return if progress.legacy_scan.is_none() {
                Ok(None)
            } else {
                Err(Failure::internal())
            };
        }

        if progress.legacy_scan.is_none() {
            let end = raw
                .iter()
                .enumerate()
                .filter(|(_, byte)| **byte == b'\n')
                .take(MAX_PART_STATEMENTS)
                .last()
                .map(|(index, _)| index + 1);
            if let Some(end) = end {
                progress.offset += end;
                return String::from_utf8(raw[..end].to_vec())
                    .map(Some)
                    .map_err(|_| Failure::internal());
            }
        } else if let Some(end) = raw.iter().position(|byte| *byte == b'\n') {
            // The legacy route admits individual statements larger than a
            // staged part. Read only this line, in windows, to validate it.
            let mut offset = progress.offset;
            let mut statement = Vec::with_capacity(start - offset + end + 1);
            while offset < start {
                let size = (start - offset).min(MAX_PART_BYTES);
                let chunk = self.legacy_document_window(&binding, offset, size)?;
                if chunk.len() != size {
                    return Err(Failure::internal());
                }
                statement.extend(chunk);
                offset += size;
            }
            statement.extend(&raw[..=end]);
            progress.offset = start + end + 1;
            progress.legacy_scan = None;
            return String::from_utf8(statement)
                .map(Some)
                .map_err(|_| Failure::internal());
        }

        // Only the position is durable. UTF-8 is decoded once the line ends.
        progress.legacy_scan = Some(start + raw.len());
        Ok(None)
    }

    fn legacy_document_window(
        &self,
        binding: &[Value; 3],
        start: usize,
        size: usize,
    ) -> Result<Vec<u8>, Failure> {
        let [destination, source, version] = binding;
        let row = self
            .query(
                "SELECT lower(hex(substr(CAST(document AS BLOB),?4,?5))) AS raw
               FROM import_graphs WHERE destination=?1 AND source=?2 AND version=?3",
                &[
                    destination.clone(),
                    source.clone(),
                    version.clone(),
                    json!(start + 1),
                    json!(size),
                ],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        decode_rdf_window(&row)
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
        let mut blank = Vec::new();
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
                check_external_reference_owner(triple.as_ref())?;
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
                    if stage.mode == Mode::Proposal {
                        progress
                            .proposal_references
                            .insert(id.to_owned(), node.path.clone());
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
            if compare {
                if let Some(row) =
                    progress
                        .blank
                        .statement(side, &triple, blank_nodes(triple.as_ref()))?
                {
                    blank.push(row);
                } else {
                    named.push(triple.to_string());
                }
            }
        }
        if side == 0 && lines.next().is_some() {
            return Err(invalid_transport());
        }
        if stage.mode == Mode::Proposal {
            progress.proposal_subjects.extend(subjects.iter().cloned());
        }
        for path in subjects {
            let tree = tree(&path);
            let action = stage.mutation();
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
        if !blank.is_empty() {
            let inserted = self.query(
                "INSERT INTO rdf_validation_blank(stage_id,side,node,statement,bytes,slice)
                 SELECT ?1,?2,value->>0,value->>1,value->>2,?3 FROM json_each(?4) WHERE true
                 ON CONFLICT DO NOTHING RETURNING 1 AS inserted",
                &[
                    json!(stage.id),
                    json!(side),
                    json!((progress.cursor * 2) + side),
                    json!(json!(blank).to_string()),
                ],
            )?;
            progress.blank.add_rows(side, inserted.len());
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
